#pragma once

#include "analysis/Packet.h"
#include "capture/CaptureFile.h"

#include <QList>
#include <memory>
#include <optional>

namespace agp {

struct DnsMessage {
    bool response = false;
    quint16 transaction = 0;
    QByteArray question;
    quint16 type = 0;
    quint16 queryClass = 0;
};

struct DecodedFrame {
    Packet packet;
    QList<DnsMessage> dns;
    std::optional<quint32> tcpStream;
    bool ambiguousDns = false;
    bool retransmission = false;
};

class Dissector final {
public:
    Dissector();
    ~Dissector();

    DecodedFrame decode(const RawFrame &raw, quint64 number);
    bool incompleteDns() const;

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace agp
