#include "capture/Capture.h"

#include "capture/CaptureProtocol.h"

#include <QCoreApplication>
#include <QDir>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QSignalBlocker>
#include <QStorageInfo>
#include <QTimer>
#include <algorithm>
#include <atomic>
#include <memory>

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
        const auto entry = value.toObject();
        Interface interface{entry.value(QStringLiteral("id")).toString(),
            entry.value(QStringLiteral("name")).toString(), {}, entry.value(QStringLiteral("loopback")).toBool()};
        if (interface.id.isEmpty())
            continue;
        for (const auto &address : entry.value(QStringLiteral("addresses")).toArray())
            interface.addresses.append(address.toString());
        interfaces.append(std::move(interface));
    }
    return interfaces;
}

CaptureError processError(int code)
{
    switch (static_cast<CaptureExit>(code)) {
    case CaptureExit::Success: return CaptureError::None;
    case CaptureExit::Permission: return CaptureError::Permission;
    case CaptureExit::DiskFull: return CaptureError::DiskFull;
    case CaptureExit::Directory: return CaptureError::Directory;
    case CaptureExit::BackendUnavailable: return CaptureError::BackendUnavailable;
    case CaptureExit::Failed: return CaptureError::Failed;
    }
    return CaptureError::Failed;
}

CaptureError launchError(const QProcess &process)
{
    return QFileInfo(process.program()).isFile() ? CaptureError::HelperLaunch : CaptureError::MissingTool;
}

QString helperDiagnostic(const QString &program, const QString &detail)
{
    return detail.isEmpty() ? QString{} : QCoreApplication::translate("Capture", "Yardımcı dosyası %1\n%2")
        .arg(QDir::toNativeSeparators(program), detail);
}

} // namespace

class CaptureWorker final : public QObject {
public:
    CaptureWorker(Capture *owner, QString helper)
        : owner_(owner), helper_(std::move(helper)), process_(new QProcess(this)),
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
                process_->closeWriteChannel();
        });
        connect(process_, &QProcess::readyReadStandardOutput, this, &CaptureWorker::readOutput);
        connect(process_, &QProcess::readyReadStandardError, this, &CaptureWorker::readError);
        connect(process_, &QProcess::finished, this, &CaptureWorker::finished);
        connect(process_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
            if (error == QProcess::FailedToStart) {
                diagnostic_ = process_->errorString();
                complete(launchError(*process_));
            }
        });
        connect(listing_, &QProcess::readyReadStandardOutput, this, &CaptureWorker::readListing);
        connect(listing_, &QProcess::finished, this, [this](int code, QProcess::ExitStatus status) {
            readListing();
            const auto diagnostic = QString::fromUtf8(listing_->readAllStandardError().right(2048)).trimmed();
            sendInterfaces(parseInterfaces(listingOutput_), status == QProcess::NormalExit
                ? processError(code) : CaptureError::Failed, diagnostic);
        });
        connect(listing_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
            if (error == QProcess::FailedToStart)
                sendInterfaces({}, launchError(*listing_), listing_->errorString());
        });
        connect(listingTimer_, &QTimer::timeout, listing_, &QProcess::kill);
    }

    void list()
    {
        if (listing_->state() != QProcess::NotRunning)
            return;
        if (helper_.isEmpty()) {
            sendInterfaces({}, CaptureError::MissingTool);
            return;
        }
        listingOutput_.clear();
        listing_->setProgram(helper_);
        listing_->setArguments({QStringLiteral("--list")});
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
        if (helper_.isEmpty()) {
            complete(CaptureError::MissingTool);
            return;
        }
        if (!directory_.exists() || options.files < 2 || options.files > SegmentCountLimit
            || options.kilobytes < 1 || options.kilobytes > 900 || options.seconds < 1
            || options.syntheticIntervalMs < 0) {
            complete(CaptureError::Directory);
            return;
        }
        if (lowSpace()) {
            complete(CaptureError::DiskFull);
            return;
        }
        QStringList args{
            QStringLiteral("--interface"), device,
            QStringLiteral("--directory"), directory_.absolutePath(),
            QStringLiteral("--seconds"), QString::number(options.seconds),
            QStringLiteral("--kilobytes"), QString::number(options.kilobytes),
            QStringLiteral("--files"), QString::number(options.files)
        };
        if (!options.syntheticInput.isEmpty())
            args << QStringLiteral("--input") << options.syntheticInput
                 << QStringLiteral("--interval") << QString::number(options.syntheticIntervalMs);
        if (!options.captureFilter.isEmpty())
            args << QStringLiteral("--filter") << options.captureFilter;
        process_->setProgram(helper_);
        process_->setArguments(args);
        monitor_->start();
        startup_->start(8000);
        process_->start(QIODevice::ReadWrite);
    }

    void requestStop(CaptureError reason = CaptureError::None)
    {
        if (!id_ || stopping_)
            return;
        stopping_ = true;
        forced_ = reason;
        startup_->stop();
        if (process_->state() == QProcess::Running)
            process_->closeWriteChannel();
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
            process_->closeWriteChannel();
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

    void sendInterfaces(const QList<Interface> &interfaces, CaptureError error, const QString &diagnostic = {})
    {
        listingTimer_->stop();
        const auto detail = error == CaptureError::None ? QString{} : helperDiagnostic(helper_, diagnostic);
        QMetaObject::invokeMethod(owner_, [owner = owner_, interfaces, error, detail] {
            emit owner->interfacesReady(interfaces, error, detail);
        }, Qt::QueuedConnection);
    }

    Segment ownedSegment(const QByteArray &line) const
    {
        const auto path = QString::fromUtf8(line);
        if (QFileInfo(path).absolutePath() != directory_.absolutePath())
            return {};
        return ringSegment(path);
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
        consumeLines(errorPartial_, process_->readAllStandardError(), [this](const QByteArray &line) {
            if (line.startsWith("File: ")) {
                const auto segment = ownedSegment(line.mid(6));
                if (segment.rotation) {
                    latestSeen_ = std::max(latestSeen_, segment.rotation);
                    ring_.started = true;
                    startup_->stop();
                }
            } else if (line.startsWith("Packets:")) {
                bool ok = false;
                const auto count = line.mid(line.indexOf(':') + 1).trimmed().toULongLong(&ok);
                if (ok)
                    ring_.captured = count;
            } else if (line == "Drops") {
                ring_.gap = true;
            } else if (line.startsWith("Peak: ")) {
                const auto fields = line.mid(6).split(' ');
                if (fields.size() == 3) {
                    ring_.peakFiles = std::max(ring_.peakFiles, fields.at(0).toInt());
                    ring_.peakBytes = std::max(ring_.peakBytes, fields.at(1).toLongLong());
                    ring_.peakSegmentBytes = std::max(ring_.peakSegmentBytes, fields.at(2).toLongLong());
                }
            } else if (!line.isEmpty()) {
                diagnostic_ = QString::fromUtf8(line.left(2048));
            }
        });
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
            auto segment = ringSegment(file.absoluteFilePath());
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
        if (ring_.peakFiles > options_.files || ring_.peakSegmentBytes > SegmentByteLimit
            || ring_.peakBytes > options_.files * SegmentByteLimit) {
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
        if (!errorPartial_.trimmed().isEmpty())
            diagnostic_ = QString::fromUtf8(errorPartial_.left(2048)).trimmed();
        auto error = forced_;
        if (error == CaptureError::None && !(stopping_ && !ring_.started)) {
            if (status == QProcess::CrashExit)
                error = CaptureError::Crashed;
            else if (code)
                error = processError(code);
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
        const auto detail = error == CaptureError::None ? QString{} : helperDiagnostic(helper_, diagnostic_);
        QMetaObject::invokeMethod(owner_, [owner = owner_, id = id_, result = CaptureResult{ring_, error, detail}] {
            emit owner->stopped(id, result);
        }, Qt::QueuedConnection);
        id_ = 0;
    }

    Capture *owner_;
    QString helper_;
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
    QByteArray listingOutput_;
    QString diagnostic_;
    std::shared_ptr<std::atomic_bool> pendingUpdate_;
};

Capture::Capture(QString helper, QObject *parent)
    : QObject(parent), worker_(new CaptureWorker(this, std::move(helper)))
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
    return QCoreApplication::translate("Capture", "Yöneticinizden hesabınıza BPF aygıtlarında yakalama izni vermesini isteyin.");
#elif defined(Q_OS_WIN)
    return QCoreApplication::translate("Capture", "Yöneticinizden Npcap sürücüsünün yakalama erişimini kontrol etmesini isteyin.");
#else
    return QCoreApplication::translate("Capture",
        "Yöneticinizden agpusula-capture dosyasındaki CAP_NET_RAW yetkisini ve dosyanın grubuna üyeliğinizi kontrol etmesini isteyin.");
#endif
}

} // namespace agp
