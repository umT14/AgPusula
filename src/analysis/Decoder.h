#pragma once

#include "analysis/Rules.h"

#include <QList>
#include <QObject>
#include <QThread>
#include <memory>

namespace agp {

struct TimeRange {
    bool valid = false;
    qint64 first = 0;
    qint64 last = 0;

    void include(qint64 time);
};

struct FrameRange {
    quint64 first = 1;
    quint64 last = 0;

    bool contains(quint64 frame) const { return frame >= first && (!last || frame <= last); }
};

struct DecodeRequest {
    quint64 id = 0;
    QString path;
    FrameRange window;
    bool collectFindings = true;
    QStringList segments;
    bool completeScope = true;
    std::optional<quint64> expectedFrames;
};

struct DecodeProgress {
    quint64 frames = 0;
    quint64 truncatedFrames = 0;
    bool missingRows = false;
    TimeRange time;
};

enum class DecodeError { None, Cancelled, MissingTool, UnsupportedTool, OpenFailed, Damaged, Crashed, Timeout, MergeFailed };

struct DecodeResult {
    DecodeProgress progress;
    DecodeError error = DecodeError::None;
    Findings findings;
};

class DecodeWorker;
struct DecodeFlow;

class Decoder final : public QObject {
    Q_OBJECT

public:
    explicit Decoder(QString tshark, QString mergecap = {}, QObject *parent = nullptr);
    ~Decoder() override;

    void start(DecodeRequest request);
    void cancel();

signals:
    void batchReady(quint64 id, QList<agp::Packet> packets, const agp::DecodeProgress &progress);
    void completed(quint64 id, const agp::DecodeResult &result);

private:
    QThread thread_;
    DecodeWorker *worker_;
    std::shared_ptr<DecodeFlow> flow_;
};

} // namespace agp
