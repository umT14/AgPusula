#pragma once

#include "analysis/Packet.h"

#include <QStringList>
#include <optional>

namespace agp {

struct DnsMessage {
    bool response = false;
    quint16 transaction = 0;
    QByteArray question;
    quint16 type = 0;
    quint16 queryClass = 0;
    quint64 responseTo = 0;
};

struct DecodedFrame {
    Packet packet;
    std::optional<DnsMessage> dns;
    std::optional<quint32> tcpStream;
    bool ambiguousDns = false;
    bool retransmission = false;
};

QStringList fieldNames();
QStringList decodeArguments(const QString &path);
std::optional<DecodedFrame> parseFields(const QByteArray &line);

} // namespace agp
