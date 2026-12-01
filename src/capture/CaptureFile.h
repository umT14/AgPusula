#pragma once

#include <QByteArray>
#include <QFile>
#include <QHash>
#include <QList>
#include <optional>

namespace agp {

struct RawFrame {
    QByteArray bytes;
    std::optional<qint64> time;
    quint32 wireLength = 0;
    quint16 linkType = 0;
};

enum class CaptureRead { Ready, Frame, End, OpenFailed, Invalid, Damaged };

class CaptureFileReader final {
public:
    CaptureRead open(const QString &path);
    CaptureRead next(RawFrame &frame);

private:
    struct InterfaceFormat {
        quint16 linkType;
        quint32 snapshot;
        quint8 resolution = 6;
        qint64 offset = 0;
    };

    quint16 number16(const char *data) const;
    quint32 number32(const char *data) const;
    quint64 number64(const char *data) const;
    CaptureRead nextPcap(RawFrame &frame);
    CaptureRead nextPcapng(RawFrame &frame);
    bool readInterface(qint64 end);
    bool readPacket(quint32 blockType, qint64 end, RawFrame &frame);

    QFile file_;
    qint64 size_ = 0;
    bool pcapng_ = false;
    bool little_ = true;
    bool nanosecondPcap_ = false;
    bool section_ = false;
    quint16 pcapLinkType_ = 0;
    quint32 pcapSnapshot_ = 0;
    QList<InterfaceFormat> interfaces_;
};

class PcapngWriter final {
public:
    explicit PcapngWriter(QIODevice &output, quint32 snapshot = 65535);
    bool begin();
    bool append(const RawFrame &frame);

private:
    bool writeBlock(quint32 type, const QByteArray &payload);
    QIODevice &output_;
    quint32 snapshot_;
    QHash<quint32, quint32> interfaces_;
};

} // namespace agp
