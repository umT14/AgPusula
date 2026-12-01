#include "analysis/Dissector.h"
#include "session/Session.h"

#include <QNetworkDatagram>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QTimer>
#include <QUdpSocket>
#include <QtTest>
#include <algorithm>

using namespace agp;

namespace {

Tools captureTools()
{
    return {qEnvironmentVariable("AGPUSULA_TEST_CAPTURE_HELPER", QStringLiteral(CAPTURE_HELPER))};
}

} // namespace

class LiveCheck : public QObject {
    Q_OBJECT

private slots:
    void controlledLoopback();
    void deniedLoopback();
};

void LiveCheck::controlledLoopback()
{
    const auto device = qEnvironmentVariable("AGPUSULA_TEST_LOOPBACK");
    if (device.isEmpty())
        QSKIP("Bu kontrol için yetkili geri döngü arayüzünü AGPUSULA_TEST_LOOPBACK ile belirtin.");

    const auto loopback = QHostAddress::LocalHost;
    QUdpSocket dnsServer;
    QUdpSocket dnsClient;
    QTcpServer httpServer;
    QTcpSocket httpClient;
    QVERIFY(dnsServer.bind(loopback, 0));
    QVERIFY(dnsClient.bind(loopback, 0));
    QVERIFY(httpServer.listen(loopback, 8080) || httpServer.listen(loopback, 8088));
    QVERIFY(httpClient.bind(loopback, 0));
    int dnsReplies = 0;
    int httpReplies = 0;
    connect(&dnsServer, &QUdpSocket::readyRead, this, [&] {
        while (dnsServer.hasPendingDatagrams()) {
            const auto query = dnsServer.receiveDatagram();
            auto reply = query.data();
            if (reply.size() < 12)
                continue;
            reply[2] = char(0x81);
            reply[3] = char(0x83);
            dnsServer.writeDatagram(reply, query.senderAddress(), query.senderPort());
        }
    });
    connect(&dnsClient, &QUdpSocket::readyRead, this, [&] {
        while (dnsClient.hasPendingDatagrams()) {
            dnsClient.receiveDatagram();
            ++dnsReplies;
        }
    });
    connect(&httpServer, &QTcpServer::newConnection, this, [&] {
        auto *peer = httpServer.nextPendingConnection();
        connect(peer, &QTcpSocket::readyRead, peer, [peer] {
            while (peer->canReadLine()) {
                const auto line = peer->readLine();
                if (line == "\r\n")
                    peer->write("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            }
        });
    });
    QByteArray httpResponse;
    connect(&httpClient, &QTcpSocket::readyRead, this, [&] {
        httpResponse.append(httpClient.readAll());
        for (auto end = httpResponse.indexOf("\r\n\r\n"); end >= 0; end = httpResponse.indexOf("\r\n\r\n")) {
            ++httpReplies;
            httpResponse.remove(0, end + 4);
        }
    });

    Session session(captureTools());
    QList<Interface> interfaces;
    bool listed = false;
    connect(&session, &Session::interfacesReady, this, [&](const QList<Interface> &result, CaptureError) {
        interfaces = result;
        listed = true;
    });
    session.listInterfaces();
    QTRY_VERIFY_WITH_TIMEOUT(listed, 9000);
    QVERIFY(std::any_of(interfaces.cbegin(), interfaces.cend(), [&device](const Interface &interface) {
        return interface.id == device && interface.loopback;
    }));
    CaptureOptions options;
    options.captureFilter = QStringLiteral("host 127.0.0.1 and ((udp and port %1 and port %2) "
                                          "or (tcp and port %3 and port %4))")
        .arg(dnsServer.localPort()).arg(dnsClient.localPort()).arg(httpServer.serverPort()).arg(httpClient.localPort());
    session.startCapture(device, options);
    QTRY_VERIFY_WITH_TIMEOUT(session.state() == Session::State::Capturing || session.state() == Session::State::Review, 7000);
    QVERIFY2(session.state() == Session::State::Capturing, qPrintable(session.status()));

    QTimer traffic;
    traffic.setInterval(500);
    const auto templateQuery = QByteArray::fromHex("000101000001000000000000056f726e656b04746573740000010001");
    quint16 transaction = 0;
    connect(&traffic, &QTimer::timeout, this, [&] {
        auto query = templateQuery;
        ++transaction;
        query[0] = static_cast<char>(transaction >> 8);
        query[1] = static_cast<char>(transaction & 0xff);
        dnsClient.writeDatagram(query, loopback, dnsServer.localPort());
        if (httpClient.state() == QAbstractSocket::ConnectedState)
            httpClient.write("GET / HTTP/1.1\r\nHost: ornek.test\r\n\r\n");
    });
    httpClient.connectToHost(loopback, httpServer.serverPort());
    QElapsedTimer elapsed;
    elapsed.start();
    traffic.start();
    QTRY_VERIFY_WITH_TIMEOUT(session.model().rowCount() > 0, 7000);
    const auto previewMs = elapsed.elapsed();
    QTRY_VERIFY_WITH_TIMEOUT(elapsed.elapsed() >= 60000 || session.state() != Session::State::Capturing, 66000);
    QVERIFY2(session.state() == Session::State::Capturing, qPrintable(session.status()));
    QVERIFY(dnsReplies >= 100);
    QVERIFY(httpReplies >= 100);
    traffic.stop();
    const auto liveMs = elapsed.elapsed();
    session.stopCapture();
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 15000);
    QCOMPARE(session.captureError(), CaptureError::None);
    QCOMPARE(session.error(), DecodeError::None);
    QVERIFY(session.ring().closed.size() >= 20);
    QVERIFY(!session.ring().gap);
    const auto count = session.progress().frames;
    QVERIFY(count > 400);
    QCOMPARE(session.ring().captured.value_or(0), count);
    qInfo() << device << "canlı süre" << liveMs << "ms, ilk önizleme" << previewMs << "ms;"
            << count << "çerçeve," << session.ring().files << "bölüm;"
            << "tepe" << session.ring().peakSegmentBytes << "bayt/dosya," << session.ring().peakBytes << "bayt";

    QTemporaryDir output;
    QVERIFY(output.isValid());
    const auto path = output.filePath(QStringLiteral("geri-dongu.pcapng"));
    QVERIFY(session.saveCapture(path));
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QVERIFY(!session.unsaved());
    CaptureFileReader reader;
    QCOMPARE(reader.open(path), CaptureRead::Ready);
    Dissector dissector;
    RawFrame frame;
    quint64 reopened = 0;
    int dnsPackets = 0;
    int httpPackets = 0;
    auto status = reader.next(frame);
    for (; status == CaptureRead::Frame; status = reader.next(frame)) {
        const auto packet = dissector.decode(frame, ++reopened).packet;
        if (packet.protocols.testFlag(Protocol::Udp) && frame.bytes.endsWith(templateQuery.mid(4))
            && (packet.sourcePort == dnsServer.localPort() || packet.destinationPort == dnsServer.localPort()))
            ++dnsPackets;
        if (packet.protocols.testFlag(Protocol::Http))
            ++httpPackets;
    }
    QCOMPARE(status, CaptureRead::End);
    QCOMPARE(reopened, count);
    QVERIFY(dnsPackets >= 2 * dnsReplies);
    QVERIFY(httpPackets >= 2 * httpReplies);
    qInfo() << "Yeniden açılan dosyada" << dnsPackets << "DNS yükü ve" << httpPackets << "HTTP çerçevesi";
    session.openFile(path);
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(session.error(), DecodeError::None);
    QCOMPARE(session.progress().frames, count);
}

void LiveCheck::deniedLoopback()
{
    const auto device = qEnvironmentVariable("AGPUSULA_TEST_DENIED_LOOPBACK");
    if (device.isEmpty())
        QSKIP("İzinsiz arayüzü AGPUSULA_TEST_DENIED_LOOPBACK ile belirtin.");
    Session session(captureTools());
    CaptureOptions options;
    options.captureFilter = QStringLiteral("host 127.0.0.1 and udp src port 1 and dst port 1");
    session.startCapture(device, options);
    QTRY_VERIFY_WITH_TIMEOUT(session.state() == Session::State::Capturing || session.state() == Session::State::Review, 10000);
    if (session.state() == Session::State::Capturing) {
        session.stopCapture();
        QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
        QFAIL("Bu hesapta yakalama izni açık.");
    }
    QCOMPARE(session.captureError(), CaptureError::Permission);
    QVERIFY(session.status().contains(QStringLiteral("yakalama izni yok")));
    QVERIFY(session.status().contains(QStringLiteral("%1 arayüzü açılamadı.").arg(device)));
    qInfo().noquote() << session.status();
    session.openFile(QStringLiteral(FIXTURE_DIR "/ornek.pcapng"));
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(session.error(), DecodeError::None);
    QCOMPARE(session.progress().frames, 7);
}

QTEST_GUILESS_MAIN(LiveCheck)
#include "LiveCheck.moc"
