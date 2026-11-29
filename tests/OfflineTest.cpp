#include "export/Csv.h"
#include "ui/MainWindow.h"

#include <QComboBox>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLineEdit>
#include <QProcess>
#include <QPushButton>
#include <QTableView>
#include <QTemporaryDir>
#include <QtTest>

using namespace agp;

namespace {

QJsonArray readCsv(const QString &path)
{
    QProcess reader;
    reader.start(QStringLiteral(PYTHON_EXECUTABLE),
        {QStringLiteral("-c"), QStringLiteral(
            "import csv\nimport json\nimport sys\n"
            "with open(sys.argv[1], encoding='utf-8', newline='') as source:\n"
            "    print(json.dumps(list(csv.reader(source, strict=True))))\n"), path});
    if (!reader.waitForFinished(5000) || reader.exitCode())
        return {};
    return QJsonDocument::fromJson(reader.readAllStandardOutput()).array();
}

} // namespace

class OfflineTest : public QObject {
    Q_OBJECT

private slots:
    void openFilterAndExport();
    void boundedWindowAndPcap();
    void damagedInvalidAndCancelled();
    void csvEscapingAndFailure();
};

void OfflineTest::openFilterAndExport()
{
    const auto tools = Tools::discover();
    MainWindow window(tools);
    auto *session = window.findChild<Session *>();
    auto *table = window.findChild<QTableView *>(QStringLiteral("packetTable"));
    auto *preset = window.findChild<QComboBox *>(QStringLiteral("presetFilter"));
    auto *protocol = window.findChild<QComboBox *>(QStringLiteral("protocolFilter"));
    auto *search = window.findChild<QLineEdit *>(QStringLiteral("packetSearch"));
    QVERIFY(session && table && preset && protocol && search);

    const auto path = QStringLiteral(FIXTURE_DIR "/ornek-1500.pcapng");
    window.openCapture(path);
    QTRY_COMPARE_WITH_TIMEOUT(session->state(), Session::State::Review, 10000);
    QCOMPARE(session->error(), DecodeError::None);
    QCOMPARE(session->progress().frames, 1500);
    QCOMPARE(table->model()->rowCount(), 1500);

    QProcess reference;
    reference.start(tools.tshark, {QStringLiteral("-n"), QStringLiteral("-r"), path,
        QStringLiteral("-T"), QStringLiteral("fields"), QStringLiteral("-e"), QStringLiteral("frame.number")});
    QVERIFY(reference.waitForFinished(10000));
    QCOMPARE(reference.exitCode(), 0);
    QCOMPARE(reference.readAllStandardOutput().count('\n'), session->progress().frames);

    preset->setCurrentIndex(2);
    QCOMPARE(table->model()->rowCount(), 429);
    preset->setCurrentIndex(1);
    QCOMPARE(table->model()->rowCount(), 215);
    search->setText(QStringLiteral("udp"));
    QCOMPARE(table->model()->rowCount(), 215);
    protocol->setCurrentIndex(protocol->findText(QStringLiteral("TCP")));
    QCOMPARE(table->model()->rowCount(), 0);
    protocol->setCurrentIndex(0);
    search->setText(QStringLiteral("198.51.100.53"));
    QCOMPARE(table->model()->rowCount(), 215);

    QTemporaryDir output;
    QVERIFY(output.isValid());
    const auto csv = output.filePath(QStringLiteral("paketler.csv"));
    QVERIFY(window.exportVisible(csv));
    const auto rows = readCsv(csv);
    const auto *model = table->model();
    QCOMPARE(rows.size(), model->rowCount() + 1);
    QCOMPARE(rows.at(0).toArray().at(5).toString(), QStringLiteral("Açıklama"));
    for (int row = 0; row < model->rowCount(); ++row) {
        const auto cells = rows.at(row + 1).toArray();
        QCOMPARE(cells.size(), model->columnCount());
        for (int column = 0; column < model->columnCount(); ++column)
            QCOMPARE(cells.at(column).toString(), model->index(row, column).data().toString());
    }
}

void OfflineTest::boundedWindowAndPcap()
{
    MainWindow window;
    auto *session = window.findChild<Session *>();
    auto *previous = window.findChild<QPushButton *>(QStringLiteral("previousWindow"));
    auto *next = window.findChild<QPushButton *>(QStringLiteral("nextWindow"));
    QVERIFY(session && previous && next);
    QAbstractItemModelTester tester(&session->model(), QAbstractItemModelTester::FailureReportingMode::QtTest);
    window.openCapture(QStringLiteral(FIXTURE_DIR "/pencere-2001.pcapng"));
    QTRY_COMPARE_WITH_TIMEOUT(session->state(), Session::State::Review, 10000);
    QCOMPARE(session->error(), DecodeError::None);
    QCOMPARE(session->progress().frames, 2001);
    QCOMPARE(session->model().rowCount(), 2000);
    QCOMPARE(session->model().packet(0).frame, 2);
    QCOMPARE(session->model().packet(1999).frame, 2001);
    QVERIFY(previous->isEnabled());
    previous->click();
    QTRY_COMPARE_WITH_TIMEOUT(session->state(), Session::State::Review, 10000);
    QCOMPARE(session->progress().frames, 2001);
    QCOMPARE(session->model().rowCount(), 1);
    QCOMPARE(session->model().packet(0).frame, 1);
    QVERIFY(next->isEnabled());
    next->click();
    QTRY_COMPARE_WITH_TIMEOUT(session->state(), Session::State::Review, 10000);
    QCOMPARE(session->model().packet(0).frame, 2);
    QCOMPARE(session->model().packet(1999).frame, 2001);

    window.openCapture(QStringLiteral(FIXTURE_DIR "/ornek.pcap"));
    QTRY_COMPARE_WITH_TIMEOUT(session->state(), Session::State::Review, 10000);
    QCOMPARE(session->error(), DecodeError::None);
    QCOMPARE(session->model().rowCount(), 7);
    QCOMPARE(session->model().packet(6).source, QStringLiteral("02:00:00:00:00:01"));
}

void OfflineTest::damagedInvalidAndCancelled()
{
    Session session(Tools::discover());
    session.openFile(QStringLiteral(FIXTURE_DIR "/kesik.pcapng"));
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(session.error(), DecodeError::Damaged);
    QCOMPARE(session.progress().frames, 6);
    session.openFile(QStringLiteral(FIXTURE_DIR "/README.md"));
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(session.error(), DecodeError::OpenFailed);
    QVERIFY(session.model().rowCount() == 0);
    session.openFile(QStringLiteral(FIXTURE_DIR "/pencere-2001.pcapng"));
    session.cancel();
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(session.error(), DecodeError::Cancelled);
    session.openFile(QStringLiteral(FIXTURE_DIR "/pencere-2001.pcapng"));
    session.openFile(QStringLiteral(FIXTURE_DIR "/ornek.pcapng"));
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(session.error(), DecodeError::None);
    QCOMPARE(session.progress().frames, 7);
    QCOMPARE(session.model().rowCount(), 7);
}

void OfflineTest::csvEscapingAndFailure()
{
    PacketTableModel model;
    Packet packet;
    packet.description = QStringLiteral("Türkçe, \"çerçeve\"\nİkinci satır");
    model.append({packet});
    QTemporaryDir output;
    QVERIFY(output.isValid());
    const auto path = output.filePath(QStringLiteral("özet.csv"));
    QVERIFY(exportCsv(model, path));
    const auto rows = readCsv(path);
    QCOMPARE(rows.size(), 2);
    QCOMPARE(rows.at(1).toArray().at(5).toString(), packet.description);
    QVERIFY(!exportCsv(model, output.filePath(QStringLiteral("olmayan/özet.csv"))));
}

QTEST_MAIN(OfflineTest)
#include "OfflineTest.moc"
