#pragma once

#include "analysis/Decoder.h"
#include "model/PacketTableModel.h"
#include "session/Tools.h"

namespace agp {

class Session final : public QObject {
    Q_OBJECT

public:
    enum class State { Empty, Reading, Review };

    explicit Session(Tools tools, QObject *parent = nullptr);
    State state() const { return state_; }
    const Tools &tools() const { return tools_; }
    PacketTableModel &model() { return model_; }
    const QString &path() const { return path_; }
    const DecodeProgress &progress() const { return progress_; }
    const Findings &findings() const { return findings_; }
    DecodeError error() const { return error_; }
    QString status() const;

    void openFile(const QString &path);
    void loadWindow(FrameRange range);
    void cancel();

signals:
    void changed();
    void findingsChanged(bool available);

private:
    void read(FrameRange range, bool initial);

    Tools tools_;
    PacketTableModel model_;
    Decoder decoder_;
    QString path_;
    quint64 job_ = 0;
    State state_ = State::Empty;
    DecodeProgress progress_;
    Findings findings_;
    DecodeError error_ = DecodeError::None;
    bool initial_ = true;
    bool receivedRows_ = false;
};

} // namespace agp
