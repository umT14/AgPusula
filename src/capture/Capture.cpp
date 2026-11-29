#include "capture/Capture.h"

#include "session/Tools.h"

#include <QCoreApplication>
#include <QDir>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QRegularExpression>
#include <QSignalBlocker>
#include <QStorageInfo>
#include <QTimer>
#include <algorithm>
#include <atomic>
#include <memory>
#ifdef Q_OS_UNIX
#include <signal.h>
#endif

namespace agp {
namespace {

template<class Consumer>
void consumeLines(QByteArray &partial, const QByteArray &bytes, Consumer consume)
{
    partial.append(bytes);
    qsizetype begin = 0;
    for (auto end = partial.indexOf('\n'); end >= 0; end = partial.indexOf('\n', begin)) {
        if (end - begin <= 8192)
            consume(partial.mid(begin, end - begin).trimmed());
        begin = end + 1;
    }
    partial.remove(0, begin);
    if (partial.size() > 8192)
        partial.clear();
}

QList<Interface> parseInterfaces(const QByteArray &json)
{
    QList<Interface> interfaces;
    for (const auto &value : QJsonDocument::fromJson(json).array()) {
        const auto entries = value.toObject();
        for (auto entry = entries.begin(); entry != entries.end(); ++entry) {
            const auto properties = entry.value().toObject();
            if (entry.key().isEmpty() || entry.key().contains(QStringLiteral("://"))
                || !properties.value(QStringLiteral("extcap")).toString().isEmpty())
                continue;
            auto name = properties.value(QStringLiteral("friendly_name")).toString();
            if (name.isEmpty())
                name = properties.value(QStringLiteral("vendor_description")).toString();
            Interface interface{entry.key(), name, {}, properties.value(QStringLiteral("loopback")).toBool()};
            for (const auto &address : properties.value(QStringLiteral("addrs")).toArray())
                interface.addresses.append(address.toString());
            interfaces.append(std::move(interface));
        }
    }
    return interfaces;
}

CaptureError processError(const QByteArray &diagnostic)
{
    const auto text = diagnostic.toLower();
    if (text.contains("no space left") || text.contains("disk full") || text.contains("quota exceeded"))
        return CaptureError::DiskFull;
    if (text.contains("permission denied") || text.contains("operation not permitted")
        || text.contains("don't have permission") || text.contains("access is denied"))
        return CaptureError::Permission;
    return CaptureError::Failed;
}

void interrupt(QProcess &process)
{
#ifdef Q_OS_UNIX
    if (process.processId() > 0)
        ::kill(static_cast<pid_t>(process.processId()), SIGINT);
#else
    process.terminate();
#endif
}

} // namespace

class CaptureWorker final : public QObject {
public:
    CaptureWorker(Capture *owner, QString dumpcap)
        : owner_(owner), dumpcap_(std::move(dumpcap)), process_(new QProcess(this)),
          listing_(new QProcess(this)), monitor_(new QTimer(this)), startup_(new QTimer(this)),
          stoppingTimer_(new QTimer(this)), listingTimer_(new QTimer(this))
    {
        monitor_->setInterval(200);
        startup_->setSingleShot(true);
        stoppingTimer_->setSingleShot(true);
        listingTimer_->setSingleShot(true);
        connect(monitor_, &QTimer::timeout, this, &CaptureWorker::tick);
        connect(startup_, &QTimer::timeout, this, [this] { requestStop(CaptureError::Timeout); });
        connect(stoppingTimer_, &QTimer::timeout, this, [this] {
            if (sentTerminate_) {
                if (forced_ == CaptureError::None)
                    forced_ = CaptureError::Timeout;
                process_->kill();
            } else {
                sentTerminate_ = true;
                process_->terminate();
                stoppingTimer_->start(1000);
            }
        });
        connect(process_, &QProcess::started, this, [this] {
            ring_.processId = process_->processId();
            if (stopping_)
                interrupt(*process_);
        });
        connect(process_, &QProcess::readyReadStandardOutput, this, &CaptureWorker::readOutput);
        connect(process_, &QProcess::readyReadStandardError, this, &CaptureWorker::readError);
        connect(process_, &QProcess::finished, this, &CaptureWorker::finished);
        connect(process_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
            if (error == QProcess::FailedToStart)
                complete(CaptureError::MissingTool);
        });
        connect(listing_, &QProcess::readyReadStandardOutput, this, &CaptureWorker::readListing);
        connect(listing_, &QProcess::readyReadStandardError, this, [this] {
            appendDiagnostic(listingError_, listing_->readAllStandardError());
        });
        connect(listing_, &QProcess::finished, this, [this](int code, QProcess::ExitStatus status) {
            readListing();
            appendDiagnostic(listingError_, listing_->readAllStandardError());
            const auto interfaces = parseInterfaces(listingOutput_);
            const auto error = code || status != QProcess::NormalExit || interfaces.isEmpty()
                ? processError(listingError_) : CaptureError::None;
            sendInterfaces(interfaces, error);
        });
        connect(listing_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
            if (error == QProcess::FailedToStart)
                sendInterfaces({}, CaptureError::MissingTool);
        });
        connect(listingTimer_, &QTimer::timeout, listing_, &QProcess::kill);
    }

    void list()
    {
        if (listing_->state() != QProcess::NotRunning)
            return;
        if (dumpcap_.isEmpty()) {
            sendInterfaces({}, CaptureError::MissingTool);
            return;
        }
        listingOutput_.clear();
        listingError_.clear();
        configureTool(*listing_, dumpcap_);
        listing_->setArguments({QStringLiteral("-D"), QStringLiteral("-M")});
        listingTimer_->start(8000);
        listing_->start(QIODevice::ReadOnly);
    }

    void start(quint64 id, const QString &device, const QString &directory, const CaptureOptions &options)
    {
        if (id_ || process_->state() != QProcess::NotRunning)
            return;
        id_ = id;
        directory_ = QDir(directory);
        options_ = options;
        ring_ = {};
        storage_ = QStorageInfo(directory);
        lastClosed_ = 0;
        latestSeen_ = 0;
        forced_ = CaptureError::None;
        stopping_ = sentTerminate_ = false;
        outputPartial_.clear();
        errorPartial_.clear();
        diagnostic_.clear();
        pendingUpdate_ = std::make_shared<std::atomic_bool>(false);
        if (dumpcap_.isEmpty()) {
            complete(CaptureError::MissingTool);
            return;
        }
        if (!directory_.exists() || options.files < 2 || options.files > SegmentCountLimit
            || options.kilobytes < 1 || options.kilobytes > 900 || options.seconds < 1) {
            complete(CaptureError::Directory);
            return;
        }
        if (lowSpace()) {
            complete(CaptureError::DiskFull);
            return;
        }
        const bool synthetic = !options.syntheticInput.isEmpty();
        process_->setStandardInputFile(synthetic ? options.syntheticInput : QProcess::nullDevice());
        QStringList args{
            QStringLiteral("-i"), synthetic ? QStringLiteral("-") : device,
            QStringLiteral("-p"), QStringLiteral("-s"), QStringLiteral("65535"),
            QStringLiteral("-b"), QStringLiteral("duration:%1").arg(options.seconds),
            QStringLiteral("-b"), QStringLiteral("filesize:%1").arg(options.kilobytes),
            QStringLiteral("-b"), QStringLiteral("files:%1").arg(options.files),
            QStringLiteral("-b"), QStringLiteral("printname:stdout"),
            QStringLiteral("-w"), directory_.filePath(QStringLiteral("yakalama.pcapng"))
        };
        if (!options.captureFilter.isEmpty())
            args << QStringLiteral("-f") << options.captureFilter;
        configureTool(*process_, dumpcap_);
        process_->setArguments(args);
        monitor_->start();
        startup_->start(8000);
        process_->start(QIODevice::ReadOnly);
    }

    void requestStop(CaptureError reason = CaptureError::None)
    {
        if (!id_ || stopping_)
            return;
        stopping_ = true;
        forced_ = reason;
        startup_->stop();
        if (process_->state() == QProcess::Running)
            interrupt(*process_);
        stoppingTimer_->start(2000);
    }

    void shutdown()
    {
        monitor_->stop();
        startup_->stop();
        stoppingTimer_->stop();
        listingTimer_->stop();
        if (process_->state() != QProcess::NotRunning) {
            const QSignalBlocker blocker(process_);
            interrupt(*process_);
            if (!process_->waitForFinished(1200)) {
                process_->kill();
                process_->waitForFinished(1000);
            }
        }
        if (listing_->state() != QProcess::NotRunning) {
            const QSignalBlocker blocker(listing_);
            listing_->kill();
            listing_->waitForFinished(1000);
        }
    }

private:
    void readListing()
    {
        constexpr qsizetype limit = 512 * 1024;
        const auto bytes = listing_->readAllStandardOutput();
        if (listingOutput_.size() < limit)
            listingOutput_.append(bytes.left(limit - listingOutput_.size()));
    }

    void sendInterfaces(const QList<Interface> &interfaces, CaptureError error)
    {
        listingTimer_->stop();
        QMetaObject::invokeMethod(owner_, [owner = owner_, interfaces, error] {
            emit owner->interfacesReady(interfaces, error);
        }, Qt::QueuedConnection);
    }

    Segment ownedSegment(const QByteArray &line) const
    {
        const auto path = QString::fromUtf8(line);
        if (QFileInfo(path).absolutePath() != directory_.absolutePath())
            return {};
        return ringSegment(path, latestSeen_);
    }

    void readOutput()
    {
        consumeLines(outputPartial_, process_->readAllStandardOutput(), [this](const QByteArray &line) {
            const auto segment = ownedSegment(line);
            lastClosed_ = std::max(lastClosed_, segment.rotation);
            latestSeen_ = std::max(latestSeen_, lastClosed_);
            ring_.peakSegmentBytes = std::max(ring_.peakSegmentBytes, segment.bytes);
        });
    }

    void readError()
    {
        auto bytes = process_->readAllStandardError();
        appendDiagnostic(diagnostic_, bytes);
        const auto consume = [this](const QByteArray &line) {
            if (line.startsWith("File: ")) {
                const auto segment = ownedSegment(line.mid(6));
                if (segment.rotation) {
                    latestSeen_ = std::max(latestSeen_, segment.rotation);
                    ring_.started = true;
                    startup_->stop();
                }
            } else if (line.startsWith("Packets:") || line.startsWith("Packets captured:")) {
                bool ok = false;
                const auto count = line.mid(line.indexOf(':') + 1).trimmed().toULongLong(&ok);
                if (ok)
                    ring_.captured = count;
            } else if (line.startsWith("Packets received/dropped on interface ")) {
                static const QRegularExpression drops(QStringLiteral(": \\d+/(\\d+) "));
                ring_.gap |= drops.match(QString::fromUtf8(line)).captured(1).toULongLong() > 0;
            }
        };
        consumeLines(errorPartial_, bytes.replace('\r', '\n'), consume);
        // The current progress line ends in a space until the next carriage return.
        if (errorPartial_.startsWith("Packets: ") && errorPartial_.endsWith(' '))
            consume(errorPartial_.trimmed());
    }

    bool lowSpace()
    {
        constexpr qint64 reserve = 8 * SegmentByteLimit;
        storage_.refresh();
        return storage_.isValid() && storage_.bytesAvailable() >= 0 && storage_.bytesAvailable() < reserve;
    }

    void scan(bool final, bool mayRepair)
    {
        const auto entries = directory_.entryInfoList({QStringLiteral("yakalama_*.pcapng")},
            QDir::Files | QDir::NoSymLinks, QDir::NoSort);
        QList<Segment> disk;
        qint64 bytes = 0;
        for (const auto &file : entries) {
            auto segment = ringSegment(file.absoluteFilePath(), latestSeen_);
            if (!segment.rotation)
                continue;
            bytes += segment.bytes;
            ring_.peakSegmentBytes = std::max(ring_.peakSegmentBytes, segment.bytes);
            disk.append(std::move(segment));
        }
        std::sort(disk.begin(), disk.end(), [](const Segment &a, const Segment &b) {
            return a.rotation < b.rotation;
        });
        ring_.files = static_cast<int>(disk.size());
        ring_.peakFiles = std::max(ring_.peakFiles, ring_.files);
        ring_.peakBytes = std::max(ring_.peakBytes, bytes);
        ring_.latestRotation = disk.isEmpty() ? latestSeen_ : std::max(latestSeen_, disk.constLast().rotation);
        ring_.oldest = disk.isEmpty() ? QDateTime{} : disk.constFirst().opened;
        ring_.oldestRotation = disk.isEmpty() ? 0 : disk.constFirst().rotation;
        ring_.closed.clear();

        const quint64 fileLimit = options_.files;
        const auto expectedFirst = ring_.latestRotation > fileLimit ? ring_.latestRotation - fileLimit + 1 : 1;
        if (final && ring_.latestRotation) {
            ring_.gap |= disk.isEmpty() || disk.constFirst().rotation > expectedFirst
                || disk.constLast().rotation != ring_.latestRotation;
        }
        quint64 previous = 0;
        for (auto &segment : disk) {
            if (previous && segment.rotation != previous + 1)
                ring_.gap |= final;
            previous = segment.rotation;
            bool repaired = false;
            if (final && !validateSegment(segment, mayRepair && previous == disk.constLast().rotation, repaired)) {
                ring_.gap = true;
                continue;
            }
            ring_.gap |= repaired;
            if (final || segment.rotation <= lastClosed_)
                ring_.closed.append(std::move(segment));
        }
        if (ring_.files > options_.files || ring_.peakSegmentBytes > SegmentByteLimit
            || bytes > options_.files * SegmentByteLimit) {
            if (final && forced_ == CaptureError::None)
                forced_ = CaptureError::Budget;
            else if (!final)
                requestStop(CaptureError::Budget);
        }
    }

    void tick()
    {
        scan(false, false);
        if (lowSpace())
            requestStop(CaptureError::DiskFull);
        if (!pendingUpdate_->exchange(true)) {
            QMetaObject::invokeMethod(owner_, [owner = owner_, id = id_, ring = ring_, pending = pendingUpdate_] {
                emit owner->preview(id, ring);
                pending->store(false);
            }, Qt::QueuedConnection);
        }
    }

    void finished(int code, QProcess::ExitStatus status)
    {
        readOutput();
        readError();
        auto error = forced_;
        if (error == CaptureError::None && !(stopping_ && !ring_.started)) {
            if (status == QProcess::CrashExit)
                error = CaptureError::Crashed;
            else if (code)
                error = processError(diagnostic_);
            else if (!stopping_ && options_.syntheticInput.isEmpty())
                error = CaptureError::Failed;
        }
        scan(true, error != CaptureError::None);
        if (error == CaptureError::None)
            error = forced_;
        complete(error);
    }

    void complete(CaptureError error)
    {
        monitor_->stop();
        startup_->stop();
        stoppingTimer_->stop();
        ring_.processId = 0;
        QMetaObject::invokeMethod(owner_, [owner = owner_, id = id_, result = CaptureResult{ring_, error}] {
            emit owner->stopped(id, result);
        }, Qt::QueuedConnection);
        id_ = 0;
    }

    Capture *owner_;
    QString dumpcap_;
    QProcess *process_;
    QProcess *listing_;
    QTimer *monitor_;
    QTimer *startup_;
    QTimer *stoppingTimer_;
    QTimer *listingTimer_;
    QDir directory_;
    QStorageInfo storage_;
    CaptureOptions options_;
    RingSnapshot ring_;
    quint64 id_ = 0;
    quint64 lastClosed_ = 0;
    quint64 latestSeen_ = 0;
    bool stopping_ = false;
    bool sentTerminate_ = false;
    CaptureError forced_ = CaptureError::None;
    QByteArray outputPartial_;
    QByteArray errorPartial_;
    QByteArray diagnostic_;
    QByteArray listingOutput_;
    QByteArray listingError_;
    std::shared_ptr<std::atomic_bool> pendingUpdate_;
};

Capture::Capture(QString dumpcap, QObject *parent)
    : QObject(parent), worker_(new CaptureWorker(this, std::move(dumpcap)))
{
    worker_->moveToThread(&thread_);
    connect(&thread_, &QThread::finished, worker_, &QObject::deleteLater);
    thread_.start();
}

Capture::~Capture()
{
    QMetaObject::invokeMethod(worker_, [worker = worker_] { worker->shutdown(); }, Qt::BlockingQueuedConnection);
    thread_.quit();
    thread_.wait();
}

void Capture::listInterfaces()
{
    QMetaObject::invokeMethod(worker_, [worker = worker_] { worker->list(); }, Qt::QueuedConnection);
}

void Capture::start(quint64 session, const QString &interface, const QString &directory,
                    const CaptureOptions &options)
{
    QMetaObject::invokeMethod(worker_, [worker = worker_, session, interface, directory, options] {
        worker->start(session, interface, directory, options);
    }, Qt::QueuedConnection);
}

void Capture::stop()
{
    QMetaObject::invokeMethod(worker_, [worker = worker_] { worker->requestStop(); }, Qt::QueuedConnection);
}

QString permissionHelp()
{
#ifdef Q_OS_MACOS
    return QCoreApplication::translate("Capture", "Wireshark ile gelen ChmodBPF paketini kurun ve oturumunuzu yeniden açın.");
#else
    return QCoreApplication::translate("Capture",
        "Yöneticinizden Wireshark paketinin dumpcap yakalama iznini ve wireshark grubu üyeliğini ayarlamasını isteyin. "
        "Oturumunuzu yeniden açın.");
#endif
}

} // namespace agp
