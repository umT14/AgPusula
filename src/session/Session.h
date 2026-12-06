#pragma once

#include "analysis/Decoder.h"
#include "capture/Capture.h"
#include "export/SaveCapture.h"
#include "model/PacketTableModel.h"
#include "session/Tools.h"

#include <QElapsedTimer>
#include <QTemporaryDir>
#include <optional>

namespace agp {

class Session final : public QObject {
    Q_OBJECT

public:
    enum class State { Empty, Reading, Starting, Capturing, Stopping, Review, Saving };

    explicit Session(Tools tools, QObject *parent = nullptr);
    State state() const { return state_; }
    const Tools &tools() const { return tools_; }
    PacketTableModel &model() { return model_; }
    const QString &path() const { return path_; }
    const QString &interface() const { return interface_; }
    const DecodeProgress &progress() const { return progress_; }
    std::optional<qint64> firstPacketTime() const { return firstPacketTime_; }
    const Findings &findings() const { return findings_; }
    DecodeError error() const { return error_; }
    CaptureError captureError() const { return captureError_; }
    const RingSnapshot &ring() const { return ring_; }
    int peakPreviewQueue() const { return peakPreviewQueue_; }
    bool hasPreviewGap() const { return previewGap_; }
    bool isRecording() const;
    bool hasRecording() const { return !retained_.isEmpty(); }
    bool unsaved() const { return unsaved_; }
    quint64 retainedFrames() const;
    QString status() const;
    QString retentionStatus() const;

    void openFile(const QString &path);
    void loadWindow(FrameRange range);
    void cancel();
    void listInterfaces();
    void startCapture(const QString &device, const CaptureOptions &options = {});
    void stopCapture();
    bool saveCapture(const QString &path);
    void discardRecording() { unsaved_ = false; }

signals:
    void changed();
    void findingsChanged(bool available);
    void interfacesReady(const QList<agp::Interface> &interfaces, agp::CaptureError error);
    void saveFinished(agp::SaveError error);

private:
    enum class ReadKind { File, Window, Preview, Final };

    void clear();
    void read(FrameRange range, ReadKind kind);
    void onBatch(quint64 id, QList<Packet> packets, const DecodeProgress &progress);
    void onDecoded(quint64 id, const DecodeResult &result);
    void onPreview(quint64 id, const RingSnapshot &ring);
    void onStopped(quint64 id, const CaptureResult &result);
    void startNextPreview();
    QString captureStatus() const;

    Tools tools_;
    PacketTableModel model_;
    std::unique_ptr<QTemporaryDir> captureDirectory_;
    Capture capture_;
    Decoder decoder_;
    std::unique_ptr<SaveCapture> save_;
    QString path_;
    QString interface_;
    quint64 job_ = 0;
    quint64 captureId_ = 0;
    State state_ = State::Empty;
    ReadKind kind_ = ReadKind::File;
    DecodeProgress progress_;
    std::optional<qint64> firstPacketTime_;
    Findings findings_;
    DecodeError error_ = DecodeError::None;
    CaptureError captureError_ = CaptureError::None;
    bool receivedRows_ = false;
    bool unsaved_ = false;
    QList<Segment> retained_;
    RingSnapshot ring_;
    QElapsedTimer previewAge_;
    quint64 previewFrames_ = 0;
    quint64 previewedRotation_ = 0;
    quint64 activePreview_ = 0;
    int peakPreviewQueue_ = 0;
    bool previewGap_ = false;
};

} // namespace agp
