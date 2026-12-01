#include "analysis/Dissector.h"

#include <QBitArray>
#include <QCoreApplication>
#include <QHostAddress>
#include <QMap>
#include <QtEndian>
#include <algorithm>
#include <array>

namespace agp {
namespace {

using View = QByteArrayView;

quint8 byte(View data, qsizetype offset)
{
    return static_cast<quint8>(data.at(offset));
}

quint16 big16(View data, qsizetype offset)
{
    return qFromBigEndian<quint16>(data.data() + offset);
}

quint32 big32(View data, qsizetype offset)
{
    return qFromBigEndian<quint32>(data.data() + offset);
}

void appendNumber(QByteArray &key, quint32 number)
{
    char bytes[4];
    qToBigEndian(number, bytes);
    key.append(bytes, sizeof(bytes));
}

QString words(const char *text)
{
    return QCoreApplication::translate("Packet", text);
}

void label(Packet &packet, Protocol protocol, const char *description)
{
    packet.protocols |= protocol;
    packet.primary = protocol;
    packet.description = words(description);
}

QString ipAddress(View bytes)
{
    if (bytes.size() == 4)
        return QHostAddress(big32(bytes, 0)).toString();
    Q_IPV6ADDR address{};
    std::copy_n(bytes.data(), 16, address.c);
    return QHostAddress(address).toString();
}

bool vlan(quint16 type)
{
    return type == 0x8100 || type == 0x88a8 || type == 0x9100;
}

quint16 rawIpType(View data)
{
    if (data.isEmpty())
        return 0;
    switch (byte(data, 0) >> 4) {
    case 4: return 0x0800;
    case 6: return 0x86dd;
    default: return 0;
    }
}

bool decodeLink(quint16 link, View &data, quint16 &type, Packet &packet)
{
    qsizetype header = 0;
    switch (link) {
    case 1:  // Ethernet
        if (data.size() < 14)
            return false;
        packet.destination = QString::fromLatin1(data.first(6).toByteArray().toHex(':'));
        packet.source = QString::fromLatin1(data.sliced(6, 6).toByteArray().toHex(':'));
        header = 14;
        type = big16(data, 12);
        break;
    case 113: // Linux cooked
        if (data.size() < 16)
            return false;
        if (big16(data, 4) == 6)
            packet.source = QString::fromLatin1(data.sliced(6, 6).toByteArray().toHex(':'));
        header = 16;
        type = big16(data, 14);
        break;
    case 276: // Linux cooked v2
        if (data.size() < 20)
            return false;
        if (byte(data, 11) == 6)
            packet.source = QString::fromLatin1(data.sliced(12, 6).toByteArray().toHex(':'));
        header = 20;
        type = big16(data, 0);
        break;
    case 0:   // BSD null/loopback, followed by the IP version on the wire
    case 108:
        if (data.size() < 4)
            return false;
        header = 4;
        type = rawIpType(data.sliced(header));
        break;
    case 12:  // Legacy BSD raw
    case 101: // LINKTYPE_RAW
        type = rawIpType(data);
        break;
    case 228:
        type = 0x0800;
        break;
    case 229:
        type = 0x86dd;
        break;
    default:
        return false;
    }
    data = data.sliced(header);
    while (vlan(type)) {
        if (data.size() < 4)
            return false;
        type = big16(data, 2);
        data = data.sliced(4);
    }
    return true;
}

struct Network {
    View payload;
    QByteArray source;
    QByteArray destination;
    quint8 protocol = 0;
    bool ipv6 = false;
    bool complete = true;
};

bool ipv4(Network &network, View bytes)
{
    if (bytes.size() < 20 || byte(bytes, 0) >> 4 != 4)
        return false;
    const int header = (byte(bytes, 0) & 0xf) * 4;
    const auto length = big16(bytes, 2);
    if (header < 20 || header > bytes.size() || length < header)
        return false;
    network.source = bytes.sliced(12, 4).toByteArray();
    network.destination = bytes.sliced(16, 4).toByteArray();
    network.protocol = byte(bytes, 9);
    network.complete = bytes.size() >= length;
    network.payload = bytes.first(std::min<qsizetype>(length, bytes.size())).sliced(header);
    return true;
}

bool ipv6(Network &network, View bytes)
{
    if (bytes.size() < 40 || byte(bytes, 0) >> 4 != 6)
        return false;
    const auto length = big16(bytes, 4);
    network.ipv6 = true;
    network.source = bytes.sliced(8, 16).toByteArray();
    network.destination = bytes.sliced(24, 16).toByteArray();
    network.protocol = byte(bytes, 6);
    network.complete = bytes.size() >= length + 40;
    network.payload = bytes.sliced(40, std::min<qsizetype>(length, bytes.size() - 40));
    return true;
}

bool extension(quint8 type)
{
    return type == 0 || type == 43 || type == 51 || type == 60 || type == 135;
}

bool skipExtensions(Network &network)
{
    for (int depth = 0; network.ipv6 && extension(network.protocol); ++depth) {
        if (depth == 16 || network.payload.size() < 2)
            return false;
        const int units = byte(network.payload, 1);
        const int length = network.protocol == 51 ? (units + 2) * 4 : (units + 1) * 8;
        if (network.payload.size() < length)
            return false;
        network.protocol = byte(network.payload, 0);
        network.payload = network.payload.sliced(length);
    }
    return true;
}

struct Fragment {
    QByteArray data;
    QBitArray received;
    int count = 0;
    int total = -1;
    quint64 last = 0;
};

struct Range {
    qint64 first;
    qint64 end;
};

qint64 signedDifference(quint32 value, quint32 base)
{
    const quint64 distance = quint32(value - base);
    return distance < (quint64(1) << 31) ? qint64(distance) : qint64(distance) - (qint64(1) << 32);
}

struct Direction {
    QList<Range> ranges;
    std::optional<qint64> high;
    std::optional<qint64> acknowledged;
    std::optional<qint64> nextPayload;
    QMap<qint64, QByteArray> future;
    QByteArray prefix;
    bool disabled = false;

    qint64 unwrap(quint32 value) const
    {
        return high ? *high + signedDifference(value, quint32(*high)) : qint64(value);
    }

    bool record(qint64 first, qint64 end)
    {
        bool overlap = false;
        auto position = ranges.begin();
        while (position != ranges.end() && position->end < first)
            ++position;
        while (position != ranges.end() && position->first <= end) {
            overlap |= position->first < end && first < position->end;
            first = std::min(first, position->first);
            end = std::max(end, position->end);
            position = ranges.erase(position);
        }
        ranges.insert(position, {first, end});
        if (ranges.size() > 32)
            ranges.removeFirst();
        high = high ? std::max(*high, end) : end;
        return overlap;
    }
};

struct TcpFlow {
    std::array<Direction, 2> direction;
    std::optional<quint32> openingSyn;
    quint32 number = 0;
    Protocol web = Protocol::Other;
    bool reset = false;
    bool dns = false;
};

QByteArray dnsName(View wire, qsizetype &position)
{
    QByteArray name;
    qsizetype cursor = position;
    int total = 1;
    bool jumped = false;
    for (int steps = 0; steps < 128 && cursor < wire.size(); ++steps) {
        const auto length = byte(wire, cursor);
        if (!length) {
            if (!jumped)
                position = cursor + 1;
            return name.isEmpty() ? QByteArray(".") : name.toLower();
        }
        if ((length & 0xc0) == 0xc0) {
            if (wire.size() - cursor < 2)
                return {};
            const auto target = big16(wire, cursor) & 0x3fff;
            if (target < 12 || target >= cursor)
                return {};
            if (!jumped)
                position = cursor + 2;
            cursor = target;
            jumped = true;
            continue;
        }
        total += length + 1;
        if (length > 63 || total > 255 || wire.size() - cursor - 1 < length)
            return {};
        if (!name.isEmpty())
            name.append('.');
        for (int i = 1; i <= length; ++i) {
            const auto character = byte(wire, cursor + i);
            if (character < 33 || character > 126 || character == '.' || character == '\\') {
                constexpr char hex[] = "0123456789abcdef";
                name.append('\\');
                name.append(hex[character >> 4]);
                name.append(hex[character & 0xf]);
            } else {
                name.append(char(character));
            }
        }
        cursor += length + 1;
    }
    return {};
}

void decodeDns(View wire, bool ordinary, DecodedFrame &frame)
{
    if (wire.size() < 12) {
        frame.ambiguousDns |= ordinary;
        return;
    }
    const auto flags = big16(wire, 2);
    const auto count = big16(wire, 4);
    DnsMessage message;
    message.transaction = big16(wire, 0);
    message.response = flags & 0x8000;
    if (count) {
        qsizetype position = 12;
        message.question = dnsName(wire, position);
        if (message.question.isEmpty() || wire.size() - position < 4) {
            frame.ambiguousDns |= ordinary;
            return;
        }
        message.type = big16(wire, position);
        message.queryClass = big16(wire, position + 2) & (ordinary ? 0xffff : 0x7fff);
    }
    const auto text = message.response ? ((flags & 0xf) == 3 ? "DNS yanıtı (NXDOMAIN)" : "DNS yanıtı")
                                       : "DNS sorgusu";
    label(frame.packet, Protocol::Dns, text);
    if (!message.question.isEmpty())
        frame.packet.description += words(" · %1").arg(QString::fromLatin1(message.question));

    if (ordinary && !(flags & 0x7800)) {
        if (count > 1 || (!count && !message.response) || frame.dns.size() >= 1024)
            frame.ambiguousDns = true;
        else
            frame.dns.append(std::move(message));
    }
}

bool dnsPort(const Packet &packet, quint16 port)
{
    return packet.sourcePort == port || packet.destinationPort == port;
}

constexpr View http2Preface("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");

bool http(View data)
{
    const auto end = data.indexOf("\r\n");
    if (end < 0)
        return false;
    const auto line = data.first(end);
    if (line.startsWith("HTTP/1.0 ") || line.startsWith("HTTP/1.1 "))
        return line.size() >= 12 && byte(line, 9) >= '1' && byte(line, 9) <= '5'
            && byte(line, 10) >= '0' && byte(line, 10) <= '9'
            && byte(line, 11) >= '0' && byte(line, 11) <= '9';
    if (line == View("PRI * HTTP/2.0"))
        return data.startsWith(http2Preface);
    const auto separator = line.indexOf(' ');
    if (separator < 1 || separator > 20 || line.size() <= separator + 9)
        return false;
    const auto method = line.first(separator);
    return std::all_of(method.begin(), method.end(), [](char ch) { return ch >= 'A' && ch <= 'Z'; })
        && (line.endsWith(" HTTP/1.1") || line.endsWith(" HTTP/1.0"));
}

bool tls(View data, bool udp)
{
    const int header = udp ? 13 : 5;
    if (data.size() < header || byte(data, 0) < 20 || byte(data, 0) > 25)
        return false;
    const auto version = big16(data, 1);
    if (udp ? (version != 0xfeff && version != 0xfefd && version != 0xfefc)
            : (version < 0x0300 || version > 0x0304))
        return false;
    const auto length = big16(data, header - 2);
    return length && length <= 18432 && (!udp || length <= data.size() - header);
}

} // namespace

struct Dissector::State {
    static constexpr qsizetype bufferLimit = 4 * 1024 * 1024;
    QHash<QByteArray, Fragment> fragments;
    QHash<QByteArray, TcpFlow> flows;
    qsizetype buffered = 0;
    quint32 nextStream = 0;
    bool incomplete = false;

    std::optional<QByteArray> reassemble(const Network &network, quint32 identifier,
                                        int offset, bool more, quint64 number)
    {
        auto key = network.source + network.destination;
        key.append(char(network.protocol));
        appendNumber(key, identifier);
        const qsizetype end = offset + network.payload.size();
        if (!network.complete || network.payload.isEmpty() || end > 65535
            || (more && network.payload.size() % 8)) {
            incomplete = true;
            fragments.remove(key);
            return {};
        }
        if (!fragments.contains(key) && fragments.size() == 64) {
            fragments.clear();
            incomplete = true;
        }
        auto &fragment = fragments[key];
        if (fragment.last && number - fragment.last > 4096) {
            fragment = {};
            incomplete = true;
        }
        fragment.last = number;
        if ((!more && (fragment.data.size() > end || (fragment.total >= 0 && fragment.total != end)))
            || (fragment.total >= 0 && end > fragment.total)) {
            fragments.remove(key);
            incomplete = true;
            return {};
        }
        if (!more)
            fragment.total = static_cast<int>(end);
        if (fragment.data.size() < end) {
            fragment.data.resize(end);
            fragment.received.resize(end);
        }
        for (qsizetype i = offset; i < end; ++i) {
            const auto value = network.payload.at(i - offset);
            if (fragment.received.testBit(i)) {
                if (fragment.data.at(i) != value) {
                    fragments.remove(key);
                    incomplete = true;
                    return {};
                }
            } else {
                fragment.data[i] = value;
                fragment.received.setBit(i);
                ++fragment.count;
            }
        }
        if (fragment.count != fragment.total)
            return {};
        auto result = std::move(fragment.data);
        fragments.remove(key);
        return result;
    }

    void clear(Direction &direction)
    {
        buffered -= direction.prefix.size();
        direction.prefix.clear();
        for (const auto &bytes : std::as_const(direction.future))
            buffered -= bytes.size();
        direction.future.clear();
    }

    bool pending(const TcpFlow &flow) const
    {
        return flow.dns && std::any_of(flow.direction.begin(), flow.direction.end(), [](const auto &direction) {
            return !direction.prefix.isEmpty() || !direction.future.isEmpty();
        });
    }

    void abandon(TcpFlow &flow)
    {
        incomplete |= pending(flow);
        for (auto &direction : flow.direction)
            clear(direction);
    }

    void markWeb(Packet &packet, Protocol web)
    {
        label(packet, web, web == Protocol::Http ? "HTTP web iletisi" : "TLS bağlantı iletisi");
    }

    void appendPayload(TcpFlow &flow, Direction &direction, View data, DecodedFrame &frame)
    {
        if (flow.web != Protocol::Other)
            return;
        if (!flow.dns)
            data = data.first(std::min<qsizetype>(data.size(), 1024 - direction.prefix.size()));
        if (data.size() > bufferLimit - buffered) {
            incomplete |= flow.dns;
            clear(direction);
            direction.disabled = true;
            return;
        }
        direction.prefix.append(data.data(), data.size());
        buffered += data.size();
        if (flow.dns) {
            qsizetype consumed = 0;
            while (direction.prefix.size() - consumed >= 2) {
                const View message = View(direction.prefix).sliced(consumed);
                const auto length = big16(message, 0);
                if (length < 12) {
                    incomplete = frame.ambiguousDns = true;
                    clear(direction);
                    direction.disabled = true;
                    return;
                }
                if (message.size() < length + 2)
                    break;
                decodeDns(message.sliced(2, length), true, frame);
                consumed += length + 2;
            }
            direction.prefix.remove(0, consumed);
            buffered -= consumed;
        } else {
            const auto prefix = View(direction.prefix);
            const bool isHttp = http(prefix);
            if (isHttp || tls(prefix, false)) {
                flow.web = isHttp ? Protocol::Http : Protocol::Tls;
                markWeb(frame.packet, flow.web);
                for (auto &entry : flow.direction)
                    clear(entry);
            } else if (prefix.size() == 1024 || (prefix.indexOf("\r\n") >= 0 && !http2Preface.startsWith(prefix))) {
                buffered -= prefix.size();
                direction.prefix.clear();
            }
        }
    }

    void assembleTcp(TcpFlow &flow, Direction &direction, qint64 sequence, View bytes, DecodedFrame &frame)
    {
        if (direction.disabled || bytes.isEmpty())
            return;
        if (!direction.nextPayload)
            direction.nextPayload = sequence;
        if (sequence > *direction.nextPayload) {
            auto previous = direction.future.find(sequence);
            const auto oldSize = previous == direction.future.end() ? 0 : previous->size();
            if (oldSize >= bytes.size())
                return;
            if (bytes.size() - oldSize > bufferLimit - buffered
                || (oldSize == 0 && direction.future.size() >= 32)) {
                incomplete |= flow.dns;
                clear(direction);
                direction.disabled = true;
            } else {
                buffered += bytes.size() - oldSize;
                direction.future.insert(sequence, bytes.toByteArray());
            }
            return;
        }
        const auto consume = [&](qint64 start, View data) {
            const auto skip = *direction.nextPayload - start;
            if (skip < data.size()) {
                direction.nextPayload = start + data.size();
                appendPayload(flow, direction, data.sliced(skip), frame);
            }
        };
        consume(sequence, bytes);
        while (!direction.disabled && !direction.future.isEmpty()
               && direction.future.firstKey() <= *direction.nextPayload) {
            const auto start = direction.future.firstKey();
            const auto chunk = direction.future.take(start);
            buffered -= chunk.size();
            consume(start, chunk);
        }
    }

    void tcp(const Network &network, DecodedFrame &frame)
    {
        auto &packet = frame.packet;
        const auto data = network.payload;
        if (data.size() < 20) {
            incomplete = true;
            return;
        }
        const int header = (byte(data, 12) >> 4) * 4;
        if (header < 20 || header > data.size()) {
            incomplete = true;
            return;
        }
        packet.sourcePort = big16(data, 0);
        packet.destinationPort = big16(data, 2);
        label(packet, Protocol::Tcp, "TCP bağlantı bölümü");
        auto source = network.source;
        auto destination = network.destination;
        appendNumber(source, packet.sourcePort);
        appendNumber(destination, packet.destinationPort);
        const bool reverse = destination < source;
        const auto key = reverse ? destination + source : source + destination;
        if (!flows.contains(key) && flows.size() >= 4096) {
            for (auto &entry : flows) {
                incomplete |= entry.dns;
                for (auto &direction : entry.direction)
                    clear(direction);
            }
            flows.clear();
        }
        auto found = flows.find(key);
        if (found == flows.end())
            found = flows.insert(key, TcpFlow{});
        auto &flow = found.value();
        const auto rawSequence = big32(data, 4);
        const auto flags = byte(data, 13);
        const bool syn = flags & 0x02;
        const bool fin = flags & 0x01;
        const bool ack = flags & 0x10;
        if (!flow.number || (syn && !ack && (flow.reset || flow.openingSyn != rawSequence))) {
            abandon(flow);
            flow = {};
            flow.number = ++nextStream;
            flow.dns = dnsPort(packet, 53);
        }
        if (syn && !ack)
            flow.openingSyn = rawSequence;
        frame.tcpStream = flow.number - 1;
        auto &direction = flow.direction[reverse];
        auto &opposite = flow.direction[!reverse];
        if (ack && opposite.high) {
            const auto received = opposite.unwrap(big32(data, 8));
            if (!opposite.acknowledged || received > *opposite.acknowledged)
                opposite.acknowledged = received;
        }

        const auto sequence = direction.unwrap(rawSequence);
        const auto payload = data.sliced(header);
        const auto end = sequence + payload.size() + syn + fin;
        const bool keepAlive = payload.size() <= 1 && !(flags & 0x07)
            && direction.high && sequence == *direction.high - 1;
        if (end > sequence && !keepAlive && network.complete) {
            const bool overlap = direction.record(sequence, end);
            frame.retransmission = overlap && (!direction.acknowledged || end > *direction.acknowledged || syn || fin);
        }
        if (syn && !direction.nextPayload)
            direction.nextPayload = sequence + 1;
        if (!network.complete) {
            frame.ambiguousDns |= flow.dns;
            incomplete |= flow.dns;
        } else if (!payload.isEmpty() && !keepAlive) {
            if (flow.web != Protocol::Other)
                markWeb(packet, flow.web);
            else
                assembleTcp(flow, direction, sequence + syn, payload, frame);
        }
        flow.reset |= bool(flags & 0x04);
    }

    void udp(const Network &network, DecodedFrame &frame)
    {
        const auto data = network.payload;
        if (data.size() < 8) {
            incomplete = true;
            return;
        }
        auto &packet = frame.packet;
        packet.sourcePort = big16(data, 0);
        packet.destinationPort = big16(data, 2);
        label(packet, Protocol::Udp, "UDP veri iletisi");
        const auto length = big16(data, 4);
        const bool ordinary = dnsPort(packet, 53);
        if (length < 8 || length > data.size()) {
            frame.ambiguousDns |= ordinary;
            return;
        }
        const auto payload = data.sliced(8, length - 8);
        if (ordinary || dnsPort(packet, 5353) || dnsPort(packet, 5355))
            decodeDns(payload, ordinary, frame);
        else if (tls(payload, true))
            markWeb(packet, Protocol::Tls);
    }
};

Dissector::Dissector() : state_(std::make_unique<State>()) {}
Dissector::~Dissector() = default;

DecodedFrame Dissector::decode(const RawFrame &raw, quint64 number)
{
    DecodedFrame result;
    auto &packet = result.packet;
    packet.frame = number;
    packet.epochNanoseconds = raw.time.value_or(0);
    packet.hasTime = raw.time.has_value();
    packet.length = raw.wireLength;
    packet.capturedLength = static_cast<quint32>(raw.bytes.size());
    packet.source = packet.destination = QStringLiteral("—");
    packet.description = words("Diğer ağ çerçevesi");

    View bytes(raw.bytes);
    quint16 type = 0;
    if (!decodeLink(raw.linkType, bytes, type, packet)) {
        state_->incomplete = true;
        return result;
    }
    if (type == 0x0806)
        packet.description = words("ARP adres iletisi");
    if (type != 0x0800 && type != 0x86dd)
        return result;

    Network network;
    if (!(type == 0x0800 ? ipv4(network, bytes) : ipv6(network, bytes)) || !skipExtensions(network)) {
        state_->incomplete = true;
        return result;
    }
    packet.source = ipAddress(network.source);
    packet.destination = ipAddress(network.destination);

    std::optional<QByteArray> assembled;
    if (!network.ipv6 && (big16(bytes, 6) & 0x3fff)) {
        const auto flags = big16(bytes, 6);
        assembled = state_->reassemble(network, big16(bytes, 4), (flags & 0x1fff) * 8, flags & 0x2000, number);
        if (!assembled)
            return result;
    } else if (network.ipv6 && network.protocol == 44) {
        if (network.payload.size() < 8) {
            state_->incomplete = true;
            return result;
        }
        const auto flags = big16(network.payload, 2);
        const auto identifier = big32(network.payload, 4);
        network.protocol = byte(network.payload, 0);
        network.payload = network.payload.sliced(8);
        if (flags & 0xfff9) {
            assembled = state_->reassemble(network, identifier, flags & 0xfff8, flags & 1, number);
            if (!assembled)
                return result;
        }
    }
    if (assembled)
        network.payload = *assembled;
    if (!skipExtensions(network)) {
        state_->incomplete = true;
        return result;
    }
    switch (network.protocol) {
    case 1:
    case 58:
        label(packet, Protocol::Icmp, "ICMP denetim iletisi");
        break;
    case 6: state_->tcp(network, result); break;
    case 17: state_->udp(network, result); break;
    }
    return result;
}

bool Dissector::incompleteDns() const
{
    return state_->incomplete || !state_->fragments.isEmpty()
        || std::any_of(state_->flows.cbegin(), state_->flows.cend(),
                       [this](const auto &flow) { return state_->pending(flow); });
}

} // namespace agp
