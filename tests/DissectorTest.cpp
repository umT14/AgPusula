#include "analysis/Dissector.h"
#include "analysis/Rules.h"

#include <QtEndian>
#include <QtTest>

using namespace agp;

namespace {

const auto dnsQuery = QByteArray::fromHex("123401000001000000000000056f726e656b04746573740000010001");

RawFrame frame(QByteArray bytes, quint16 link = 101)
{
    const auto wire = static_cast<quint32>(bytes.size());
    return {std::move(bytes), 1000000000, wire, link};
}

QByteArray udp(const QByteArray &data)
{
    auto header = QByteArray::fromHex("c000003500000000");
    qToBigEndian<quint16>(header.size() + data.size(), header.data() + 4);
    return header + data;
}

QByteArray ipv4(const QByteArray &payload, quint8 protocol, quint16 fragment = 0, bool reply = false)
{
    QByteArray header = QByteArray::fromHex("450000001234000040000000c0000201c6336435");
    qToBigEndian<quint16>(header.size() + payload.size(), header.data() + 2);
    qToBigEndian(fragment, header.data() + 6);
    header[9] = char(protocol);
    if (reply)
        for (int i = 12; i < 16; ++i)
            std::swap(header.data()[i], header.data()[i + 4]);
    return header + payload;
}

RawFrame tcp(quint32 seq, quint8 flags, quint16 service, const QByteArray &payload = {}, bool reply = false)
{
    QByteArray header = QByteArray::fromHex("c000000000000000000000005000200000000000");
    qToBigEndian(service, header.data() + 2);
    qToBigEndian(seq, header.data() + 4);
    header[13] = char(flags);
    if (reply)
        for (int i = 0; i < 2; ++i)
            std::swap(header.data()[i], header.data()[i + 2]);
    return frame(ipv4(header + payload, 6, 0, reply));
}

QByteArray framedDns(const QByteArray &dns)
{
    QByteArray length(2, '\0');
    qToBigEndian<quint16>(dns.size(), length.data());
    return length + dns;
}

} // namespace

class DissectorTest : public QObject {
    Q_OBJECT

private slots:
    void vlanIpv6WithExtension();
    void fragmentedDns();
    void reorderedTcpDnsAcrossSequenceWrap();
    void splitHttp2Preface();
    void malformedDnsIsNotEvidence();
};

void DissectorTest::vlanIpv6WithExtension()
{
    const auto transport = QByteArray::fromHex("1100000000000000") + udp(dnsQuery);
    auto ip = QByteArray::fromHex("600000000000004020010db8000000000000000000000001"
                                  "20010db8000000000000000000000053");
    qToBigEndian<quint16>(transport.size(), ip.data() + 4);
    const auto ethernet = QByteArray::fromHex("0200000000020200000000018100000786dd");
    Dissector dissector;
    const auto decoded = dissector.decode(frame(ethernet + ip + transport, 1), 1);
    QCOMPARE(decoded.packet.source, QStringLiteral("2001:db8::1"));
    QCOMPARE(decoded.packet.destination, QStringLiteral("2001:db8::53"));
    QCOMPARE(decoded.packet.primary, Protocol::Dns);
    QVERIFY(decoded.packet.protocols.testFlag(Protocol::Udp));
    QCOMPARE(decoded.dns.size(), 1);
    QCOMPARE(decoded.dns.first().question, QByteArray("ornek.test"));
    QVERIFY(!dissector.incompleteDns());
}

void DissectorTest::fragmentedDns()
{
    const auto datagram = udp(dnsQuery);
    Dissector dissector;
    const auto later = dissector.decode(frame(ipv4(datagram.mid(16), 17, 2)), 1);
    QCOMPARE(later.packet.primary, Protocol::Other);
    QVERIFY(dissector.incompleteDns());
    const auto assembled = dissector.decode(frame(ipv4(datagram.first(16), 17, 0x2000)), 2);
    QCOMPARE(assembled.packet.primary, Protocol::Dns);
    QCOMPARE(assembled.dns.size(), 1);
    QCOMPARE(assembled.dns.first().transaction, 0x1234);
    QVERIFY(!dissector.incompleteDns());
}

void DissectorTest::reorderedTcpDnsAcrossSequenceWrap()
{
    Dissector dissector;
    Rules rules;
    auto second = dnsQuery;
    second[1] = '\x35';
    const auto bytes = framedDns(dnsQuery) + framedDns(second);
    constexpr quint32 syn = 0xfffffff0u;
    const auto opening = dissector.decode(tcp(syn, 0x02, 53), 1);
    const auto later = dissector.decode(tcp(syn + 17, 0x18, 53, bytes.mid(16)), 2);
    QCOMPARE(later.packet.primary, Protocol::Tcp);
    QCOMPARE(later.tcpStream, opening.tcpStream);
    QVERIFY(!later.retransmission);
    QVERIFY(dissector.incompleteDns());
    const auto queries = dissector.decode(tcp(syn + 1, 0x18, 53, bytes.first(16)), 3);
    QCOMPARE(queries.packet.primary, Protocol::Dns);
    QCOMPARE(queries.dns.size(), 2);
    QCOMPARE(queries.dns.first().transaction, 0x1234);
    QCOMPARE(queries.dns.last().transaction, 0x1235);
    QVERIFY(!queries.retransmission);
    QVERIFY(!dissector.incompleteDns());
    rules.consume(queries);

    auto reply = second;
    reply[2] = char(0x81);
    reply[3] = char(0x83);
    const auto response = dissector.decode(tcp(901, 0x18, 53, framedDns(reply), true), 4);
    QCOMPARE(response.dns.size(), 1);
    QVERIFY(response.dns.first().response);
    QVERIFY(response.packet.description.contains(QStringLiteral("NXDOMAIN")));
    rules.consume(response);

    const auto repeated = dissector.decode(tcp(syn + 17, 0x18, 53, bytes.mid(16)), 5);
    QVERIFY(repeated.retransmission);
    QVERIFY(repeated.dns.isEmpty());
    rules.consume(repeated);
    const auto report = rules.finish(!dissector.incompleteDns());
    QCOMPARE(report.dns.size(), 1);
    QCOMPARE(report.dns.first().query.frame, 3);
    QCOMPARE(report.tcp.size(), 1);
    QCOMPARE(report.tcp.first().frames.first().frame, 5);
}

void DissectorTest::splitHttp2Preface()
{
    Dissector dissector;
    const QByteArray beginning("PRI * HTTP/2.0\r\n\r\n");
    QCOMPARE(dissector.decode(tcp(101, 0x18, 8080, beginning), 1).packet.primary, Protocol::Tcp);
    QCOMPARE(dissector.decode(tcp(101 + beginning.size(), 0x18, 8080, QByteArray("SM\r\n\r\n")), 2).packet.primary,
        Protocol::Http);
}

void DissectorTest::malformedDnsIsNotEvidence()
{
    auto invalid = dnsQuery.first(12) + QByteArray::fromHex("c00c00010001");
    Dissector dissector;
    const auto decoded = dissector.decode(frame(ipv4(udp(invalid), 17)), 1);
    QVERIFY(decoded.ambiguousDns);
    QVERIFY(decoded.dns.isEmpty());
    Rules rules;
    rules.consume(decoded);
    QCOMPARE(rules.finish(true).dnsCoverage, DnsCoverage::Ambiguous);
}

QTEST_GUILESS_MAIN(DissectorTest)
#include "DissectorTest.moc"
