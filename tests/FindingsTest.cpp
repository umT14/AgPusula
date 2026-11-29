#include "ui/MainWindow.h"

#include <QComboBox>
#include <QFile>
#include <QLabel>
#include <QListWidget>
#include <QProcess>
#include <QPushButton>
#include <QTableView>
#include <QtTest>

using namespace agp;

class FindingsTest : public QObject {
    Q_OBJECT

private slots:
    void labelsAndEvidence();
    void negativeAndIncomplete();
    void olderEvidence();
    void boundedDnsTracking();
};

void FindingsTest::labelsAndEvidence()
{
    MainWindow window;
    auto *session = window.findChild<Session *>();
    auto *findings = window.findChild<QListWidget *>(QStringLiteral("findingList"));
    auto *evidence = window.findChild<QListWidget *>(QStringLiteral("evidenceList"));
    auto *show = window.findChild<QPushButton *>(QStringLiteral("showEvidence"));
    auto *details = window.findChild<QLabel *>(QStringLiteral("packetDetails"));
    QVERIFY(session && findings && evidence && show && details);
    window.openExample();
    QTRY_COMPARE_WITH_TIMEOUT(session->state(), Session::State::Review, 10000);
    QCOMPARE(session->error(), DecodeError::None);
    QCOMPARE(session->model().rowCount(), 30);
    QFile manifest(QStringLiteral(FIXTURE_DIR "/etiketler-30.tsv"));
    QVERIFY(manifest.open(QIODevice::ReadOnly));
    manifest.readLine();
    for (int row = 0; row < session->model().rowCount(); ++row) {
        const auto cells = manifest.readLine().trimmed().split('\t');
        QCOMPARE(cells.size(), 2);
        QCOMPARE(session->model().packet(row).frame, cells.at(0).toULongLong());
        QCOMPARE(protocolLabel(session->model().packet(row).primary), QString::fromUtf8(cells.at(1)));
    }
    QVERIFY(manifest.atEnd());

    const auto &report = session->findings();
    QCOMPARE(report.dnsCoverage, DnsCoverage::Complete);
    QCOMPARE(report.dns.size(), 1);
    QCOMPARE(report.dns.constFirst().query.frame, 1);
    QCOMPARE(report.dns.constFirst().attempts, 2);
    QVERIFY(report.dns.constFirst().description.contains(QStringLiteral("yanitsiz.test")));
    QVERIFY(session->model().packet(3).description.contains(QStringLiteral("NXDOMAIN")));
    QVERIFY(session->model().packet(27).description.contains(QStringLiteral("NXDOMAIN")));
    QCOMPARE(report.tcp.size(), 1);
    QCOMPARE(report.tcp.constFirst().count, 1);
    QCOMPARE(report.tcp.constFirst().frames.constFirst().frame, 30);

    QCOMPARE(findings->count(), 2);
    findings->setCurrentRow(1);
    QCOMPARE(evidence->currentItem()->data(Qt::UserRole).toULongLong(), 30);
    show->click();
    QVERIFY(details->text().startsWith(QStringLiteral("Çerçeve 30 · TCP")));
}

void FindingsTest::negativeAndIncomplete()
{
    const auto path = QStringLiteral(FIXTURE_DIR "/bulgusuz.pcapng");
    const auto tools = Tools::discover();
    Session session(tools);
    session.openFile(path);
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(session.error(), DecodeError::None);
    QCOMPARE(session.findings().dnsCoverage, DnsCoverage::Complete);
    QVERIFY(session.findings().dns.isEmpty());
    QVERIFY(session.findings().tcp.isEmpty());

    QProcess reference;
    reference.start(tools.tshark, {QStringLiteral("-n"), QStringLiteral("-r"), path,
        QStringLiteral("-Y"), QStringLiteral("tcp.analysis.duplicate_ack"),
        QStringLiteral("-T"), QStringLiteral("fields"), QStringLiteral("-e"), QStringLiteral("frame.number")});
    QVERIFY(reference.waitForFinished(10000));
    QCOMPARE(reference.exitCode(), 0);
    QCOMPARE(reference.readAllStandardOutput().trimmed(), QByteArray("8"));

    session.openFile(QStringLiteral(FIXTURE_DIR "/kesik.pcapng"));
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(session.error(), DecodeError::Damaged);
    QCOMPARE(session.findings().dnsCoverage, DnsCoverage::Incomplete);
    QVERIFY(session.findings().dns.isEmpty());
}

void FindingsTest::olderEvidence()
{
    MainWindow window;
    auto *session = window.findChild<Session *>();
    auto *preset = window.findChild<QComboBox *>(QStringLiteral("presetFilter"));
    auto *show = window.findChild<QPushButton *>(QStringLiteral("showEvidence"));
    auto *details = window.findChild<QLabel *>(QStringLiteral("packetDetails"));
    QVERIFY(session && preset && show && details);
    window.openCapture(QStringLiteral(FIXTURE_DIR "/pencere-2001.pcapng"));
    QTRY_COMPARE_WITH_TIMEOUT(session->state(), Session::State::Review, 10000);
    QCOMPARE(session->model().packet(0).frame, 2);
    QCOMPARE(session->findings().dns.constFirst().query.frame, 1);
    preset->setCurrentIndex(2);
    show->click();
    QTRY_VERIFY_WITH_TIMEOUT(details->text().startsWith(QStringLiteral("Çerçeve 1 · DNS")), 10000);
    QCOMPARE(preset->currentIndex(), 0);
    QCOMPARE(session->model().packet(0).frame, 1);
    QCOMPARE(session->progress().frames, 2001);
}

void FindingsTest::boundedDnsTracking()
{
    Rules rules;
    DecodedFrame frame;
    frame.packet.protocols = Protocol::Udp | Protocol::Dns;
    frame.packet.source = QStringLiteral("192.0.2.10");
    frame.packet.destination = QStringLiteral("198.51.100.53");
    frame.packet.sourcePort = 55000;
    frame.packet.destinationPort = 53;
    frame.dns = DnsMessage{false, 0, QByteArray("ornek.test"), 1, 1, 0};
    for (int i = 0; i <= Rules::PendingLimit; ++i) {
        frame.packet.frame = i + 1;
        frame.dns->transaction = i;
        rules.consume(frame);
    }
    const auto report = rules.finish(true);
    QCOMPARE(report.dnsCoverage, DnsCoverage::Limit);
    QVERIFY(report.dns.isEmpty());
}

QTEST_MAIN(FindingsTest)
#include "FindingsTest.moc"
