#include "analysis/Packet.h"
#include "ui/MainWindow.h"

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

    const QList<int> expectedLengths{70, 92, 106, 46, 54, 45, 42};
    const QList<Protocol> expectedLabels{Protocol::Dns, Protocol::Http, Protocol::Tls,
                                        Protocol::Icmp, Protocol::Tcp, Protocol::Udp, Protocol::Other};
    auto *session = window.findChild<Session *>();
    QVERIFY(session);
    for (int row = 0; row < expectedLabels.size(); ++row) {
        QCOMPARE(session->model().packet(row).frame, row + 1);
        QCOMPARE(model->index(row, 4).data().toInt(), expectedLengths.at(row));
        QCOMPARE(model->index(row, 3).data().toString(), protocolLabel(expectedLabels.at(row)));
    }
}

QTEST_MAIN(SmokeTest)
#include "SmokeTest.moc"
