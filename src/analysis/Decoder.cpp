#include "analysis/Decoder.h"

#include "capture/CaptureFile.h"

#include <QElapsedTimer>
#include <QSemaphore>
#include <algorithm>
#include <atomic>

namespace agp {

struct DecodeFlow {
    std::atomic_bool cancelled{false};
    QSemaphore credit{1};
};

class DecodeWorker final : public QObject {
public:
    explicit DecodeWorker(Decoder *owner) : owner_(owner) {}

    void run(const DecodeRequest &request, const std::shared_ptr<DecodeFlow> &flow)
    {
        constexpr int batchSize = 128;
        constexpr int batchIntervalMs = 75;
        DecodeResult result;
        Dissector dissector;
        Rules rules;
        CaptureFileReader reader;
        RawFrame raw;
        QList<Packet> pending;
        QElapsedTimer sinceDelivery;
        sinceDelivery.start();

        const auto publish = [&] {
            if (pending.isEmpty())
                return;
            // Keep at most one pending GUI delivery even when the event loop is busy.
            while (!flow->cancelled) {
                if (flow->credit.tryAcquire(1, 25)) {
                    QMetaObject::invokeMethod(owner_,
                        [owner = owner_, id = request.id, flow, rows = std::move(pending),
                         progress = result.progress]() mutable {
                            if (!flow->cancelled)
                                emit owner->batchReady(id, std::move(rows), progress);
                            flow->credit.release();
                        }, Qt::QueuedConnection);
                    break;
                }
            }
            pending.clear();
            sinceDelivery.restart();
        };

        const auto sources = request.segments.isEmpty() ? QStringList{request.path} : request.segments;
        for (const auto &path : sources) {
            if (flow->cancelled)
                break;
            const auto opened = reader.open(path);
            if (opened != CaptureRead::Ready) {
                result.error = opened == CaptureRead::Damaged ? DecodeError::Damaged : DecodeError::OpenFailed;
                break;
            }
            while (!flow->cancelled) {
                const auto status = reader.next(raw);
                if (status == CaptureRead::End)
                    break;
                if (status != CaptureRead::Frame) {
                    result.error = DecodeError::Damaged;
                    break;
                }
                auto decoded = dissector.decode(raw, ++result.progress.frames);
                auto &packet = decoded.packet;
                result.progress.truncatedFrames += packet.capturedLength < packet.length;
                if (packet.hasTime)
                    result.progress.time.include(packet.epochNanoseconds);
                if (request.collectFindings)
                    rules.consume(decoded);
                if (request.window.contains(packet.frame))
                    pending.append(std::move(packet));
                if (pending.size() >= batchSize || sinceDelivery.elapsed() >= batchIntervalMs)
                    publish();
            }
            if (result.error != DecodeError::None)
                break;
        }
        if (result.error == DecodeError::None && request.expectedFrames
            && result.progress.frames != *request.expectedFrames)
            result.error = DecodeError::Damaged;
        publish();

        if (flow->cancelled)
            result.error = DecodeError::Cancelled;
        const bool complete = result.error == DecodeError::None && request.completeScope
            && !result.progress.truncatedFrames && !dissector.incompleteDns();
        if (request.collectFindings)
            result.findings = rules.finish(complete);
        QMetaObject::invokeMethod(owner_, [owner = owner_, id = request.id, flow,
                                          result = std::move(result)]() mutable {
            if (flow->cancelled) {
                result.error = DecodeError::Cancelled;
                result.findings.dnsCoverage = DnsCoverage::Incomplete;
                result.findings.dns.clear();
            }
            emit owner->completed(id, result);
        }, Qt::QueuedConnection);
    }

private:
    Decoder *owner_;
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

Decoder::Decoder(QObject *parent) : QObject(parent), worker_(new DecodeWorker(this))
{
    worker_->moveToThread(&thread_);
    connect(&thread_, &QThread::finished, worker_, &QObject::deleteLater);
    thread_.start();
}

Decoder::~Decoder()
{
    cancel();
    thread_.quit();
    thread_.wait();
}

void Decoder::start(DecodeRequest request)
{
    cancel();
    flow_ = std::make_shared<DecodeFlow>();
    QMetaObject::invokeMethod(worker_, [worker = worker_, request = std::move(request), flow = flow_] {
        worker->run(request, flow);
    }, Qt::QueuedConnection);
}

void Decoder::cancel()
{
    if (flow_) {
        flow_->cancelled = true;
        flow_.reset();
    }
}

} // namespace agp
