#include "analysis/Packet.h"
#include "session/Tools.h"
#include "ui/MainWindow.h"

#include <QProcess>
#include <QTableView>
#include <QtTest>

using namespace agp;

class SmokeTest : public QObject {
    Q_OBJECT

private slots:
    void sampleMatchesProgram();
};

void SmokeTest::sampleMatchesProgram()
{
    MainWindow window;
    const auto *table = window.findChild<QTableView *>(QStringLiteral("packetTable"));
    QVERIFY(table);
    const auto *model = table->model();
    const QStringList headings{QStringLiteral("Zaman"), QStringLiteral("Kaynak"),
                               QStringLiteral("Hedef"), QStringLiteral("Protokol"),
                               QStringLiteral("Uzunluk"), QStringLiteral("Açıklama")};
    QCOMPARE(model->columnCount(), headings.size());
    for (int i = 0; i < headings.size(); ++i)
        QCOMPARE(model->headerData(i, Qt::Horizontal).toString(), headings.at(i));
    window.openCapture(QStringLiteral(FIXTURE_DIR "/ornek.pcapng"));
    QTRY_COMPARE_WITH_TIMEOUT(model->rowCount(), 7, 10000);

    const auto tools = Tools::discover();
    QVERIFY2(!tools.tshark.isEmpty(), "TShark gerekli.");
    QProcess tshark;
    tshark.start(tools.tshark, {QStringLiteral("-n"), QStringLiteral("-r"),
                 QStringLiteral(FIXTURE_DIR "/ornek.pcapng"), QStringLiteral("-T"),
                 QStringLiteral("fields"), QStringLiteral("-e"), QStringLiteral("frame.number"),
                 QStringLiteral("-e"), QStringLiteral("frame.len"), QStringLiteral("-e"),
                 QStringLiteral("frame.protocols")});
    QVERIFY(tshark.waitForFinished(10000));
    QCOMPARE(tshark.exitCode(), 0);
    const auto rows = tshark.readAllStandardOutput().trimmed().split('\n');
    const QList<QByteArray> expectedLayers{"dns", "http", "tls", "icmp", "tcp", "udp", "arp"};
    const QList<Protocol> expectedLabels{Protocol::Dns, Protocol::Http, Protocol::Tls,
                                        Protocol::Icmp, Protocol::Tcp, Protocol::Udp, Protocol::Other};
    QCOMPARE(rows.size(), expectedLayers.size());
    QCOMPARE(model->rowCount(), rows.size());
    for (int row = 0; row < rows.size(); ++row) {
        const auto fields = rows.at(row).split('\t');
        QCOMPARE(fields.size(), 3);
        QCOMPARE(fields.at(0).toInt(), row + 1);
        QCOMPARE(model->index(row, 4).data().toInt(), fields.at(1).toInt());
        QCOMPARE(model->index(row, 3).data().toString(), protocolLabel(expectedLabels.at(row)));
        QVERIFY(fields.at(2).split(':').contains(expectedLayers.at(row)));
    }
}

QTEST_MAIN(SmokeTest)
#include "SmokeTest.moc"
