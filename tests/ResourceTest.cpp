#include "ui/MainWindow.h"
#include "capture/CaptureFile.h"
#include "Support.h"

#include <QComboBox>
#include <QLabel>
#include <QLineEdit>
#include <QStyleHints>
#include <QTableView>
#include <QTemporaryDir>
#include <QtTest>
#include <QtEndian>

using namespace agp;

namespace {

QList<quint16> frameIds(const QString &path)
{
    CaptureFileReader reader;
    if (reader.open(path) != CaptureRead::Ready)
        return {};
    QList<quint16> ids;
    RawFrame frame;
    auto status = reader.next(frame);
    for (; status == CaptureRead::Frame; status = reader.next(frame)) {
        if (frame.linkType != 1 || frame.bytes.size() < 20)
            return {};
        ids.append(qFromBigEndian<quint16>(frame.bytes.constData() + 18));
    }
    return status == CaptureRead::End ? ids : QList<quint16>{};
}

} // namespace

class ResourceTest : public QObject {
    Q_OBJECT

private slots:
    void initTestCase();
    void packetLimitAndCsvDuringUpdates();
    void fullRing();
    void slowPreviewAndRepeatedStop();
    void keyboardFlow();

private:
    bool prepareLoadFixtures();
    QTemporaryDir files_;
    bool fixturesReady_ = false;
};

void ResourceTest::initTestCase()
{
    QVERIFY(files_.isValid());
    QApplication::setStyle(QStringLiteral("Fusion"));
    QApplication::styleHints()->setTabFocusBehavior(Qt::TabFocusAllControls);
}

bool ResourceTest::prepareLoadFixtures()
{
    if (fixturesReady_)
        return true;
    QProcess generator;
    generator.start(QStringLiteral(PYTHON_EXECUTABLE), {QStringLiteral(GENERATOR_SCRIPT),
                     QStringLiteral("--load-dir"), files_.path()});
    fixturesReady_ = generator.waitForFinished(15000) && generator.exitStatus() == QProcess::NormalExit
        && generator.exitCode() == 0;
    return fixturesReady_;
}

void ResourceTest::packetLimitAndCsvDuringUpdates()
{
    QVERIFY(prepareLoadFixtures());
    MainWindow window;
    window.show();
    auto *session = window.findChild<Session *>();
    auto *table = window.findChild<QTableView *>(QStringLiteral("packetTable"));
    auto *protocol = window.findChild<QComboBox *>(QStringLiteral("protocolFilter"));
    QVERIFY(session && table && protocol);
    protocol->setCurrentIndex(protocol->findText(QStringLiteral("UDP")));
    const auto *view = table->model();
    const auto csv = files_.filePath(QStringLiteral("anlik.csv"));
    int highWater = 0;
    quint64 exportedAt = 0;
    QJsonArray snapshot;
    bool exported = false;
    connect(&session->model(), &QAbstractItemModel::rowsInserted, this, [&] {
        highWater = std::max(highWater, session->model().rowCount());
    });
    connect(session, &Session::changed, this, [&] {
        if (exportedAt || session->state() != Session::State::Reading || session->progress().frames < 512)
            return;
        exportedAt = session->progress().frames;
        QJsonArray headings;
        for (int column = 0; column < view->columnCount(); ++column)
            headings.append(view->headerData(column, Qt::Horizontal).toString());
        snapshot.append(headings);
        for (int row = 0; row < view->rowCount(); ++row) {
            QJsonArray cells;
            for (int column = 0; column < view->columnCount(); ++column)
                cells.append(view->index(row, column).data().toString());
            snapshot.append(cells);
        }
        exported = window.exportVisible(csv);
    });
    QElapsedTimer elapsed;
    elapsed.start();
    window.openCapture(files_.filePath(QStringLiteral("yuk-12000.pcapng")));
    QTRY_COMPARE_WITH_TIMEOUT(session->state(), Session::State::Review, 15000);
    QCOMPARE(session->error(), DecodeError::None);
    QCOMPARE(session->progress().frames, 12000);
    QCOMPARE(highWater, PacketTableModel::Limit);
    QCOMPARE(session->model().packet(0).frame, 10001);
    QCOMPARE(session->model().packet(1999).frame, 12000);
    QCOMPARE(view->rowCount(), 1500);
    QVERIFY(exported && exportedAt < session->progress().frames);
    QCOMPARE(test::readCsv(csv), snapshot);
    qInfo() << session->progress().frames << "çerçeve" << elapsed.elapsed() << "ms, satır tepesi"
            << highWater << "; CSV, okuma sürerken" << exportedAt << ". çerçevede," << snapshot.size() - 1 << "satır";
}

void ResourceTest::fullRing()
{
    QVERIFY(prepareLoadFixtures());
    Session session(Tools{QStringLiteral(CAPTURE_HELPER)});
    CaptureOptions options;
    const auto source = files_.filePath(QStringLiteral("halka-yuk.pcapng"));
    options.syntheticInput = source;
    session.startCapture(QStringLiteral("sentetik"), options);
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 20000);
    QCOMPARE(session.captureError(), CaptureError::None);
    QCOMPARE(session.error(), DecodeError::None);
    const auto &ring = session.ring();
    QCOMPARE(ring.captured.value_or(0), 1005);
    QCOMPARE(ring.closed.size(), SegmentCountLimit);
    QCOMPARE(ring.peakFiles, SegmentCountLimit);
    QVERIFY(ring.latestRotation > SegmentCountLimit);
    QVERIFY(ring.peakSegmentBytes > 950000);
    QVERIFY(ring.peakSegmentBytes <= SegmentByteLimit);
    QVERIFY(ring.peakBytes > 59000000 && ring.peakBytes <= SegmentCountLimit * SegmentByteLimit);
    QVERIFY(!ring.gap);
    qint64 retainedBytes = 0;
    for (const auto &part : ring.closed) {
        QCOMPARE(QFileInfo(part.path).size(), part.bytes);
        QVERIFY(part.bytes <= SegmentByteLimit);
        retainedBytes += part.bytes;
    }
    QVERIFY(retainedBytes <= ring.peakBytes);
    const auto retained = session.retainedFrames();
    QVERIFY(retained < ring.captured.value_or(0));
    QCOMPARE(session.progress().frames, retained);
    const auto path = files_.filePath(QStringLiteral("halka-kayit.pcapng"));
    QVERIFY(session.saveCapture(path));
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 15000);
    QVERIFY(!session.unsaved());
    QCOMPARE(QFileInfo(path).size(), retainedBytes);
    const auto reference = frameIds(source);
    QCOMPARE(reference.size(), 1005);
    for (qsizetype i = 0; i < reference.size(); ++i)
        QCOMPARE(reference.at(i), i + 1);
    const auto saved = frameIds(path);
    QCOMPARE(saved, reference.last(static_cast<qsizetype>(retained)));
    qInfo() << "Varsayılan halka" << ring.latestRotation << "bölüm, tepe" << ring.peakFiles
            << "dosya," << ring.peakSegmentBytes << "bayt/dosya," << ring.peakBytes
            << "bayt; sıralı çerçeve" << retained << "IP kimliği" << saved.constFirst() << saved.constLast();
}

void ResourceTest::slowPreviewAndRepeatedStop()
{
    QVERIFY(prepareLoadFixtures());
    Session session(Tools{QStringLiteral(CAPTURE_HELPER)});
    const auto input = files_.filePath(QStringLiteral("yuk-12000.pcapng"));
    for (int cycle = 0; cycle < 2; ++cycle) {
        session.startCapture(QStringLiteral("sentetik"), {2, 1, 3, input, {}, 1});
        QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Capturing, 5000);
        QTest::qSleep(600);
        QTRY_VERIFY_WITH_TIMEOUT(session.ring().latestRotation > 12 && session.hasPreviewGap(), 5000);
        QVERIFY(session.peakPreviewQueue() > 0 && session.peakPreviewQueue() <= 3);
        const auto pid = session.ring().processId;
        QVERIFY(test::processExists(pid));
        session.stopCapture();
        QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 12000);
        QCOMPARE(session.captureError(), CaptureError::None);
        QCOMPARE(session.error(), DecodeError::None);
        QVERIFY(!test::processExists(pid));
        QVERIFY(!session.ring().gap);
        QVERIFY(session.progress().frames > 0);
        QCOMPARE(session.progress().frames, session.retainedFrames());
        QVERIFY(session.hasPreviewGap());
        qInfo() << "Geciken arayüz, döngü" << cycle + 1 << "kuyruk tepesi" << session.peakPreviewQueue()
                << "önizleme boşluğu" << session.hasPreviewGap() << "kapanan yakalama yardımcısı PID" << pid;
        session.discardRecording();
    }
}

void ResourceTest::keyboardFlow()
{
    MainWindow window;
    window.show();
    window.activateWindow();
    QTRY_VERIFY_WITH_TIMEOUT(window.isActiveWindow(), 5000);
    auto *session = window.findChild<Session *>();
    auto *preset = window.findChild<QComboBox *>(QStringLiteral("presetFilter"));
    auto *protocol = window.findChild<QComboBox *>(QStringLiteral("protocolFilter"));
    auto *search = window.findChild<QLineEdit *>(QStringLiteral("packetSearch"));
    auto *table = window.findChild<QTableView *>(QStringLiteral("packetTable"));
    auto *details = window.findChild<QLabel *>(QStringLiteral("packetDetails"));
    QVERIFY(session && preset && protocol && search && table && details);
    window.openExample();
    QTRY_COMPARE_WITH_TIMEOUT(session->state(), Session::State::Review, 10000);
    preset->setFocus(Qt::TabFocusReason);
    QCOMPARE(QApplication::focusWidget(), preset);
    QTest::keyClick(preset, Qt::Key_Down);
    QCOMPARE(preset->currentText(), QStringLiteral("DNS"));
    QTest::keyClick(preset, Qt::Key_Tab);
    QCOMPARE(QApplication::focusWidget(), protocol);
    QTest::keyClick(protocol, Qt::Key_Tab);
    QCOMPARE(QApplication::focusWidget(), search);
    QTest::keyClicks(search, "192.0.2.10");
    QCOMPARE(table->model()->rowCount(), 6);
    QTest::keyClick(search, Qt::Key_Tab);
    QCOMPARE(QApplication::focusWidget(), table);
    QTest::keyClick(table, Qt::Key_Down);
    QVERIFY2(details->text().contains(QStringLiteral("· DNS")), qPrintable(details->text()));
}

QTEST_MAIN(ResourceTest)
#include "ResourceTest.moc"
