#include "analysis/Decoder.h"

#include "analysis/Fields.h"
#include "session/Tools.h"

#include <QProcess>
#include <QSemaphore>
#include <QSet>
#include <QSignalBlocker>
#include <QTimer>
#include <algorithm>
#include <atomic>

namespace agp {

struct DecodeFlow {
    std::atomic<bool> cancelled{false};
    QSemaphore credit{1};
};

class DecodeWorker final : public QObject {
public:
    DecodeWorker(Decoder *owner, QString tshark)
        : owner_(owner), tshark_(std::move(tshark)), process_(new QProcess(this)),
          idleTimer_(new QTimer(this)), batchTimer_(new QTimer(this))
    {
        idleTimer_->setSingleShot(true);
        idleTimer_->setInterval(20000);
        batchTimer_->setSingleShot(true);
        batchTimer_->setInterval(75);
        connect(idleTimer_, &QTimer::timeout, this, [this] {
            forcedError_ = DecodeError::Timeout;
            process_->kill();
        });
        connect(batchTimer_, &QTimer::timeout, this, [this] { publish(); });
        connect(process_, &QProcess::readyReadStandardOutput, this, [this] { readOutput(); });
        connect(process_, &QProcess::readyReadStandardError, this, [this] { readError(); });
        connect(process_, &QProcess::finished, this, &DecodeWorker::processFinished);
        connect(process_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
            if (error == QProcess::FailedToStart)
                finish(DecodeError::MissingTool);
        });
    }

    void start(DecodeRequest request, std::shared_ptr<DecodeFlow> flow)
    {
        discard();
        request_ = std::move(request);
        flow_ = std::move(flow);
        progress_ = {};
        rules_ = {};
        forcedError_ = DecodeError::None;
        versionRecognized_ = false;
        unverifiedFields_.clear();
        if (flow_->cancelled) {
            finish(DecodeError::Cancelled);
        } else if (tshark_.isEmpty()) {
            finish(DecodeError::MissingTool);
        } else if (verified_) {
            decode();
        } else {
            launch(Phase::Version, {QStringLiteral("--version")});
        }
    }

    void cancel(const std::shared_ptr<DecodeFlow> &flow)
    {
        if (flow_ == flow && flow_ && process_->state() != QProcess::NotRunning)
            process_->kill();
    }

    void discard()
    {
        idleTimer_->stop();
        batchTimer_->stop();
        flow_.reset();
        pending_.clear();
        if (process_->state() != QProcess::NotRunning) {
            const QSignalBlocker blocker(process_);
            process_->kill();
            process_->waitForFinished(1000);
        }
    }

private:
    enum class Phase { Version, Fields, Decode };
    static constexpr int BatchSize = 128;
    static constexpr qsizetype ReadChunk = 16384;
    static constexpr qsizetype MaxLineSize = 131072;

    void launch(Phase phase, const QStringList &arguments)
    {
        phase_ = phase;
        partial_.clear();
        diagnostic_.clear();
        skippingLine_ = false;
        configureTool(*process_, tshark_);
        process_->setArguments(arguments);
        idleTimer_->start();
        process_->start(QIODevice::ReadOnly);
    }

    void decode()
    {
        launch(Phase::Decode, decodeArguments(request_.path));
    }

    void readOutput()
    {
        idleTimer_->start();
        while (flow_ && !flow_->cancelled && process_->bytesAvailable()) {
            partial_.append(process_->read(ReadChunk));
            qsizetype begin = 0;
            for (qsizetype end = partial_.indexOf('\n'); end >= 0; end = partial_.indexOf('\n', begin)) {
                if (!skippingLine_ && end - begin <= MaxLineSize) {
                    auto line = partial_.mid(begin, end - begin);
                    if (line.endsWith('\r'))
                        line.chop(1);
                    consume(line);
                } else if (phase_ == Phase::Decode) {
                    progress_.missingRows = true;
                }
                skippingLine_ = false;
                begin = end + 1;
                if (flow_->cancelled)
                    break;
            }
            partial_.remove(0, begin);
            if (partial_.size() > MaxLineSize) {
                partial_.clear();
                skippingLine_ = true;
            }
        }
    }

    void readError()
    {
        appendDiagnostic(diagnostic_, process_->readAllStandardError());
    }

    void consume(const QByteArray &line)
    {
        if (phase_ == Phase::Version) {
            if (line.startsWith("TShark "))
                versionRecognized_ = true;
            return;
        }
        if (phase_ == Phase::Fields) {
            if (line.startsWith("F\t")) {
                const auto start = line.indexOf('\t', 2) + 1;
                const auto end = line.indexOf('\t', start);
                if (start > 0 && end > start)
                    unverifiedFields_.remove(line.mid(start, end - start));
            }
            return;
        }

        auto decoded = parseFields(line);
        if (!decoded || decoded->packet.frame <= progress_.frames) {
            progress_.missingRows = true;
            return;
        }
        auto &packet = decoded->packet;
        progress_.missingRows |= packet.frame != progress_.frames + 1;
        progress_.frames = packet.frame;
        progress_.truncatedFrames += packet.capturedLength < packet.length;
        progress_.time.include(packet.epochNanoseconds);
        if (request_.collectFindings)
            rules_.consume(*decoded);
        if (!request_.window.contains(packet.frame))
            return;
        pending_.append(std::move(packet));
        if (pending_.size() == BatchSize)
            publish();
        else if (!batchTimer_->isActive())
            batchTimer_->start();
    }

    void publish()
    {
        batchTimer_->stop();
        if (!flow_ || pending_.isEmpty())
            return;
        // One queued delivery provides backpressure when the GUI is busy.
        while (!flow_->cancelled) {
            if (flow_->credit.tryAcquire(1, 25)) {
                QMetaObject::invokeMethod(owner_, [owner = owner_, id = request_.id, flow = flow_,
                                                    rows = std::move(pending_), progress = progress_]() mutable {
                    if (!flow->cancelled)
                        emit owner->batchReady(id, std::move(rows), progress);
                    flow->credit.release();
                }, Qt::QueuedConnection);
                break;
            }
        }
        pending_.clear();
    }

    void processFinished(int exitCode, QProcess::ExitStatus exitStatus)
    {
        if (!flow_)
            return;
        readOutput();
        readError();
        if (forcedError_ != DecodeError::None) {
            finish(forcedError_);
        } else if (flow_->cancelled) {
            finish(DecodeError::Cancelled);
        } else if (exitStatus == QProcess::CrashExit) {
            finish(DecodeError::Crashed);
        } else if (phase_ == Phase::Version && !exitCode && versionRecognized_) {
            for (const auto &name : fieldNames())
                unverifiedFields_.insert(name.toLatin1());
            launch(Phase::Fields, {QStringLiteral("-G"), QStringLiteral("fields")});
        } else if (phase_ == Phase::Fields && !exitCode && unverifiedFields_.isEmpty()) {
            verified_ = true;
            decode();
        } else if (phase_ != Phase::Decode) {
            versionRecognized_ = false;
            unverifiedFields_.clear();
            finish(DecodeError::UnsupportedTool);
        } else {
            const auto error = diagnostic_.toLower();
            const bool corrupt = progress_.missingRows || skippingLine_ || !partial_.isEmpty()
                || error.contains("cut short") || error.contains("truncated") || error.contains("corrupt");
            finish(corrupt || (exitCode && progress_.frames) ? DecodeError::Damaged :
                   exitCode ? DecodeError::OpenFailed : DecodeError::None);
        }
    }

    void finish(DecodeError error)
    {
        idleTimer_->stop();
        publish();
        if (flow_->cancelled)
            error = DecodeError::Cancelled;
        const bool complete = error == DecodeError::None && !progress_.truncatedFrames;
        auto findings = rules_.finish(complete);
        rules_ = {};
        QMetaObject::invokeMethod(owner_, [owner = owner_, id = request_.id,
                                          result = DecodeResult{progress_, error, std::move(findings)}] {
            emit owner->completed(id, result);
        }, Qt::QueuedConnection);
        flow_.reset();
    }

    Decoder *owner_;
    QString tshark_;
    QProcess *process_;
    QTimer *idleTimer_;
    QTimer *batchTimer_;
    DecodeRequest request_;
    DecodeProgress progress_;
    Rules rules_;
    std::shared_ptr<DecodeFlow> flow_;
    QList<Packet> pending_;
    QByteArray partial_;
    QByteArray diagnostic_;
    QSet<QByteArray> unverifiedFields_;
    Phase phase_ = Phase::Version;
    DecodeError forcedError_ = DecodeError::None;
    bool versionRecognized_ = false;
    bool verified_ = false;
    bool skippingLine_ = false;
};

void TimeRange::include(qint64 time)
{
    if (valid) {
        first = std::min(first, time);
        last = std::max(last, time);
    } else {
        valid = true;
        first = last = time;
    }
}

Decoder::Decoder(QString tshark, QObject *parent)
    : QObject(parent), worker_(new DecodeWorker(this, std::move(tshark)))
{
    worker_->moveToThread(&thread_);
    connect(&thread_, &QThread::finished, worker_, &QObject::deleteLater);
    thread_.start();
}

Decoder::~Decoder()
{
    cancel();
    QMetaObject::invokeMethod(worker_, [worker = worker_] { worker->discard(); }, Qt::BlockingQueuedConnection);
    thread_.quit();
    thread_.wait();
}

void Decoder::start(DecodeRequest request)
{
    cancel();
    flow_ = std::make_shared<DecodeFlow>();
    QMetaObject::invokeMethod(worker_, [worker = worker_, request = std::move(request), flow = flow_] {
        worker->start(request, flow);
    }, Qt::QueuedConnection);
}

void Decoder::cancel()
{
    if (flow_) {
        flow_->cancelled = true;
        QMetaObject::invokeMethod(worker_, [worker = worker_, flow = flow_] { worker->cancel(flow); },
                                  Qt::QueuedConnection);
        flow_.reset();
    }
}

} // namespace agp
