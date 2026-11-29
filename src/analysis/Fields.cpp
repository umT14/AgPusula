#include "analysis/Fields.h"

#include <QCoreApplication>
#include <limits>

namespace agp {
namespace {

enum Field {
    Frame, Timestamp, WireLength, CapturedLength, Layers,
    IpSource, IpDestination, Ipv6Source, Ipv6Destination, MacSource, MacDestination,
    TcpSource, TcpDestination, UdpSource, UdpDestination, DnsResponse, DnsName, DnsCode, FieldCount
};

constexpr const char *names[FieldCount]{
    "frame.number", "frame.time_epoch", "frame.len", "frame.cap_len", "frame.protocols",
    "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "eth.src", "eth.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "dns.flags.response", "dns.qry.name", "dns.flags.rcode"
};

std::optional<qint64> nanoseconds(const QByteArray &value)
{
    constexpr quint64 nanosPerSecond = 1000000000;
    const bool negative = value.startsWith('-');
    const auto absolute = negative ? value.mid(1) : value;
    const auto parts = absolute.split('.');
    if (parts.size() > 2 || parts.front().isEmpty())
        return {};
    bool secondsOk = false;
    const quint64 seconds = parts.front().toULongLong(&secondsOk);
    quint64 fraction = 0;
    if (parts.size() == 2) {
        const auto digits = parts.at(1);
        bool fractionOk = false;
        fraction = digits.left(9).leftJustified(9, '0').toULongLong(&fractionOk);
        if (digits.isEmpty() || !fractionOk || fraction >= nanosPerSecond)
            return {};
    }
    const auto limit = static_cast<quint64>(std::numeric_limits<qint64>::max()) + negative;
    if (!secondsOk || seconds > (limit - fraction) / nanosPerSecond)
        return {};
    const quint64 magnitude = seconds * nanosPerSecond + fraction;
    if (negative && magnitude == limit)
        return std::numeric_limits<qint64>::min();
    const auto result = static_cast<qint64>(magnitude);
    return negative ? -result : result;
}

QByteArray first(const QByteArray &field)
{
    const auto comma = field.indexOf(',');
    return comma < 0 ? field : field.left(comma);
}

QString endpoint(const QList<QByteArray> &fields, Field ipv4, Field ipv6, Field mac)
{
    for (const auto field : {ipv4, ipv6, mac}) {
        if (!fields.at(field).isEmpty())
            return QString::fromLatin1(first(fields.at(field)));
    }
    return QStringLiteral("—");
}

QString unescape(const QByteArray &value)
{
    QByteArray result;
    result.reserve(value.size());
    for (qsizetype i = 0; i < value.size(); ++i) {
        const char ch = value.at(i);
        if (ch != '\\' || i + 1 == value.size()) {
            result.append(ch);
            continue;
        }
        switch (value.at(++i)) {
        case '\\': result.append('\\'); break;
        case 't': result.append('\t'); break;
        case 'r': result.append('\r'); break;
        case 'n': result.append('\n'); break;
        case 'v': result.append('\v'); break;
        case 'f': result.append('\f'); break;
        case 'b': result.append('\b'); break;
        default: result.append('\\'); result.append(value.at(i)); break;
        }
    }
    return QString::fromUtf8(result);
}

QString packetText(const char *text)
{
    return QCoreApplication::translate("Packet", text);
}

QString describe(Protocol protocol, const QList<QByteArray> &fields)
{
    switch (protocol) {
    case Protocol::Dns: {
        const auto flag = first(fields.at(DnsResponse)).toLower();
        const auto question = unescape(fields.at(DnsName)).left(512);
        QString message = packetText("DNS iletisi");
        if (flag == "true" || flag == "1")
            message = first(fields.at(DnsCode)) == "3" ? packetText("DNS yanıtı (NXDOMAIN)")
                                                        : packetText("DNS yanıtı");
        else if (flag == "false" || flag == "0")
            message = packetText("DNS sorgusu");
        return question.isEmpty() ? message : packetText("%1 · %2").arg(message, question);
    }
    case Protocol::Http: return packetText("HTTP web iletisi");
    case Protocol::Tls: return packetText("TLS bağlantı iletisi");
    case Protocol::Icmp: return packetText("ICMP denetim iletisi");
    case Protocol::Tcp: return packetText("TCP bağlantı bölümü");
    case Protocol::Udp: return packetText("UDP veri iletisi");
    case Protocol::Other:
        return fields.at(Layers).split(':').contains("arp") ? packetText("ARP adres iletisi")
                                                             : packetText("Diğer ağ çerçevesi");
    }
    return {};
}

} // namespace

QStringList fieldNames()
{
    QStringList fields;
    for (const auto *name : names)
        fields.append(QString::fromLatin1(name));
    return fields;
}

QStringList decodeArguments(const QString &path)
{
    QStringList arguments{QStringLiteral("-n"), QStringLiteral("-l"), QStringLiteral("-r"), path,
                          QStringLiteral("-o"), QStringLiteral("tcp.analyze_sequence_numbers:TRUE"),
                          QStringLiteral("-T"), QStringLiteral("fields"),
                          QStringLiteral("-E"), QStringLiteral("separator=/t"),
                          QStringLiteral("-E"), QStringLiteral("escape=y"),
                          QStringLiteral("-E"), QStringLiteral("quote=n"),
                          QStringLiteral("-E"), QStringLiteral("occurrence=a"),
                          QStringLiteral("-E"), QStringLiteral("aggregator=,")};
    for (const auto &name : fieldNames())
        arguments << QStringLiteral("-e") << name;
    return arguments;
}

std::optional<Packet> parseFields(const QByteArray &line)
{
    const auto fields = line.split('\t');
    if (fields.size() != FieldCount)
        return {};
    Packet packet;
    bool frameOk = false;
    bool wireOk = false;
    bool captureOk = false;
    const auto time = nanoseconds(fields.at(Timestamp));
    packet.frame = fields.at(Frame).toULongLong(&frameOk);
    packet.length = fields.at(WireLength).toUInt(&wireOk);
    packet.capturedLength = fields.at(CapturedLength).toUInt(&captureOk);
    if (!frameOk || !packet.frame || !time || !wireOk || !captureOk)
        return {};
    packet.epochNanoseconds = *time;
    packet.source = endpoint(fields, IpSource, Ipv6Source, MacSource);
    packet.destination = endpoint(fields, IpDestination, Ipv6Destination, MacDestination);
    const auto layers = fields.at(Layers).split(':');
    if (layers.contains("dns") || layers.contains("mdns") || layers.contains("llmnr"))
        packet.protocols |= Protocol::Dns;
    if (layers.contains("http") || layers.contains("http2") || layers.contains("http3"))
        packet.protocols |= Protocol::Http;
    if (layers.contains("tls") || layers.contains("dtls"))
        packet.protocols |= Protocol::Tls;
    if (layers.contains("icmp") || layers.contains("icmpv6"))
        packet.protocols |= Protocol::Icmp;
    if (layers.contains("tcp"))
        packet.protocols |= Protocol::Tcp;
    if (layers.contains("udp"))
        packet.protocols |= Protocol::Udp;
    for (const auto protocol : {Protocol::Dns, Protocol::Http, Protocol::Tls, Protocol::Icmp,
                                Protocol::Tcp, Protocol::Udp}) {
        if (packet.protocols.testFlag(protocol)) {
            packet.primary = protocol;
            break;
        }
    }
    const bool tcp = packet.protocols.testFlag(Protocol::Tcp);
    packet.sourcePort = first(fields.at(tcp ? TcpSource : UdpSource)).toUShort();
    packet.destinationPort = first(fields.at(tcp ? TcpDestination : UdpDestination)).toUShort();
    packet.description = describe(packet.primary, fields);
    return packet;
}

} // namespace agp
