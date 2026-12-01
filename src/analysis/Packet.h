#pragma once

#include <QFlags>
#include <QString>

namespace agp {

enum class Protocol {
    Other = 0,
    Dns = 1 << 0,
    Http = 1 << 1,
    Tls = 1 << 2,
    Icmp = 1 << 3,
    Tcp = 1 << 4,
    Udp = 1 << 5
};
Q_DECLARE_FLAGS(Protocols, Protocol)

struct Packet {
    quint64 frame = 0;
    qint64 epochNanoseconds = 0;
    QString source;
    QString destination;
    Protocols protocols;
    Protocol primary = Protocol::Other;
    quint32 length = 0;
    quint32 capturedLength = 0;
    QString description;
    quint16 sourcePort = 0;
    quint16 destinationPort = 0;
    quint64 rotation = 0;
    quint64 segmentFrame = 0;
    bool hasTime = true;
};

QString protocolLabel(Protocol protocol);
QString timeLabel(qint64 epochNanoseconds);
QString timeLabel(const Packet &packet);
QString protocolExplanation(Protocol protocol);

} // namespace agp

Q_DECLARE_OPERATORS_FOR_FLAGS(agp::Protocols)
