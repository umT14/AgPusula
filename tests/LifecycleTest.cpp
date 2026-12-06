#include "ui/MainWindow.h"
#include "Support.h"

#include <QTemporaryDir>
#include <QtTest>

using namespace agp;

class LifecycleTest : public QObject {
    Q_OBJECT

private slots:
    void missingTools();
    void deniedThenOffline();
    void crashedDecoderAndClose();
    void captureFailures_data();
    void captureFailures();
    void atomicSaveRetryAndCancel();
};

void LifecycleTest::missingTools()
{
    Session missing(Tools{});
    missing.openFile(QStringLiteral(FIXTURE_DIR "/ornek.pcapng"));
    QTRY_COMPARE_WITH_TIMEOUT(missing.state(), Session::State::Review, 10000);
    QCOMPARE(missing.error(), DecodeError::MissingTool);
    QVERIFY(missing.status().contains(QStringLiteral("TShark başlatılamadı")));

    auto tools = Tools::discover();
    tools.dumpcap.clear();
    Session offline(tools);
    offline.startCapture(QStringLiteral("test0"));
    QCOMPARE(offline.captureError(), CaptureError::MissingTool);
    offline.openFile(QStringLiteral(FIXTURE_DIR "/ornek.pcapng"));
    QTRY_COMPARE_WITH_TIMEOUT(offline.state(), Session::State::Review, 10000);
    QCOMPARE(offline.progress().frames, 7);
}

void LifecycleTest::deniedThenOffline()
{
    QTemporaryDir markers;
    QVERIFY(markers.isValid());
    const test::Environment mark("AGPUSULA_TEST_MARKERS", QFile::encodeName(markers.path()));
    const test::Environment denied("AGPUSULA_FAKE_DUMP", "denied");
    auto tools = Tools::discover();
    tools.dumpcap = QStringLiteral(FAKE_TOOL);
    Session session(tools);
    session.startCapture(QStringLiteral("test0"));
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(session.captureError(), CaptureError::Permission);
    QVERIFY(session.status().contains(QStringLiteral("yakalama izni yok")));
    QVERIFY(!session.hasRecording());
    const auto pid = test::readPid(markers.filePath(QStringLiteral("dumpcap.pid")));
    QVERIFY(pid > 0);
    QVERIFY(!test::processExists(pid));
    session.openFile(QStringLiteral(FIXTURE_DIR "/ornek.pcapng"));
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(session.error(), DecodeError::None);
    QCOMPARE(session.progress().frames, 7);
    qInfo() << "İzin reddi yardım metni, dosya modu ve kapanan dumpcap PID" << pid;
}

void LifecycleTest::crashedDecoderAndClose()
{
    QTemporaryDir markers;
    QVERIFY(markers.isValid());
    auto tools = Tools::discover();
    const test::Environment mark("AGPUSULA_TEST_MARKERS", QFile::encodeName(markers.path()));
    const test::Environment realTool("AGPUSULA_REAL_TSHARK", QFile::encodeName(tools.tshark));
    tools.tshark = QStringLiteral(FAKE_TOOL);
    MainWindow window(tools);
    window.show();
    auto *session = window.findChild<Session *>();
    QVERIFY(session);
    const auto marker = markers.filePath(QStringLiteral("tshark.pid"));
    window.openCapture(markers.filePath(QStringLiteral("test-crash.pcapng")));
    QTRY_COMPARE_WITH_TIMEOUT(session->state(), Session::State::Review, 10000);
    QCOMPARE(session->error(), DecodeError::Crashed);
    QVERIFY(session->status().contains(QStringLiteral("beklenmedik biçimde")));
    const auto crashPid = test::readPid(marker);
    QVERIFY(crashPid > 0);
    QVERIFY(!test::processExists(crashPid));
    QVERIFY(QFile::remove(marker));

    window.openCapture(markers.filePath(QStringLiteral("test-wait.pcapng")));
    QTRY_VERIFY_WITH_TIMEOUT(test::readPid(marker) > 0, 10000);
    const auto active = test::readPid(marker);
    QVERIFY(test::processExists(active));
    QVERIFY(window.close());
    QTRY_VERIFY_WITH_TIMEOUT(!test::processExists(active), 5000);
    QTRY_COMPARE_WITH_TIMEOUT(session->state(), Session::State::Review, 5000);
    QCOMPARE(session->error(), DecodeError::Cancelled);

    window.openCapture(QStringLiteral(FIXTURE_DIR "/ornek.pcapng"));
    QTRY_COMPARE_WITH_TIMEOUT(session->state(), Session::State::Review, 10000);
    QCOMPARE(session->error(), DecodeError::None);
    QCOMPARE(session->progress().frames, 7);
    qInfo() << "Kapatılan TShark PID’leri" << crashPid << active;
}

void LifecycleTest::captureFailures_data()
{
    QTest::addColumn<QByteArray>("fault");
    QTest::addColumn<int>("frames");
    QTest::addColumn<int>("errorCode");
    QTest::newRow("disk-full") << QByteArray("disk") << 29 << static_cast<int>(CaptureError::DiskFull);
    QTest::newRow("lost-segment") << QByteArray("lost") << 30 << static_cast<int>(CaptureError::None);
    QTest::newRow("dumpcap-crash") << QByteArray("crash") << 15 << static_cast<int>(CaptureError::Crashed);
}

void LifecycleTest::captureFailures()
{
    QFETCH(QByteArray, fault);
    QFETCH(int, frames);
    QFETCH(int, errorCode);
    QTemporaryDir files;
    QVERIFY(files.isValid());
    const test::Environment mark("AGPUSULA_TEST_MARKERS", QFile::encodeName(files.path()));
    const test::Environment mode("AGPUSULA_FAKE_DUMP", fault);
    auto tools = Tools::discover();
    tools.dumpcap = QStringLiteral(FAKE_TOOL);
    Session session(tools);
    session.startCapture(QStringLiteral("sentetik"), {2, 900, 64, QStringLiteral(FIXTURE_DIR "/ornek.pcap")});
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(session.captureError(), static_cast<CaptureError>(errorCode));
    QCOMPARE(session.error(), DecodeError::None);
    QCOMPARE(session.progress().frames, frames);
    if (fault != "crash")
        QVERIFY(session.ring().gap);
    QVERIFY(session.unsaved());
    QCOMPARE(session.findings().dnsCoverage, DnsCoverage::Incomplete);
    QVERIFY(session.findings().dns.isEmpty());
    const auto pid = test::readPid(files.filePath(QStringLiteral("dumpcap.pid")));
    QVERIFY(pid > 0);
    QVERIFY(!test::processExists(pid));
    const auto recovered = files.filePath(QStringLiteral("kurtarilan.pcapng"));
    QVERIFY(session.saveCapture(recovered));
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QVERIFY(!session.unsaved());
    session.openFile(recovered);
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(session.progress().frames, frames);
    QCOMPARE(session.error(), DecodeError::None);
    qInfo() << "Kurtarılan çerçeve" << frames << "kapanan dumpcap PID" << pid;
}

void LifecycleTest::atomicSaveRetryAndCancel()
{
    QTemporaryDir files;
    QVERIFY(files.isValid());
    const auto marker = files.filePath(QStringLiteral("mergecap.pid"));
    auto tools = Tools::discover();
    const test::Environment mark("AGPUSULA_TEST_MARKERS", QFile::encodeName(files.path()));
    const test::Environment mergeTool("AGPUSULA_REAL_MERGECAP", QFile::encodeName(tools.mergecap));
    tools.mergecap = QStringLiteral(FAKE_TOOL);
    Session session(tools);
    session.startCapture(QStringLiteral("sentetik"), {2, 1, 8, QStringLiteral(FIXTURE_DIR "/etiketler-30.pcapng")});
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(session.error(), DecodeError::None);
    QCOMPARE(session.progress().frames, 30);
    SaveError result = SaveError::None;
    connect(&session, &Session::saveFinished, this, [&](SaveError error) { result = error; });

    const auto output = files.filePath(QStringLiteral("hedef.pcapng"));
    {
        QFile old(output);
        QVERIFY(old.open(QIODevice::WriteOnly));
        QCOMPARE(old.write("onceki"), 6);
    }
    const auto existing = [&output] {
        QFile old(output);
        return old.open(QIODevice::ReadOnly) ? old.readAll() : QByteArray{};
    };
    {
        const test::Environment fault("AGPUSULA_FAKE_MERGE", "fail");
        QVERIFY(session.saveCapture(output));
        QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
        QCOMPARE(result, SaveError::Merge);
    }
    QCOMPARE(existing(), QByteArray("onceki"));
    QVERIFY(session.unsaved());
    QVERIFY(QFile::remove(marker));
    qint64 mergePid = 0;
    {
        const test::Environment fault("AGPUSULA_FAKE_MERGE", "wait");
        QVERIFY(session.saveCapture(output));
        QTRY_VERIFY_WITH_TIMEOUT(test::readPid(marker) > 0, 5000);
        mergePid = test::readPid(marker);
        QVERIFY(test::processExists(mergePid));
        session.cancel();
        QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
        QCOMPARE(result, SaveError::Cancelled);
        QVERIFY(!test::processExists(mergePid));
    }
    QCOMPARE(existing(), QByteArray("onceki"));
    QVERIFY(session.unsaved());
    QVERIFY(session.saveCapture(files.filePath(QStringLiteral("olmayan/hedef.pcapng"))));
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(result, SaveError::Destination);
    QVERIFY(session.unsaved());

    const auto part = session.ring().closed.constFirst().path;
    const auto hidden = part + QStringLiteral(".test");
    QVERIFY(QFile::rename(part, hidden));
    QVERIFY(session.saveCapture(output));
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(result, SaveError::Source);
    QCOMPARE(existing(), QByteArray("onceki"));
    QVERIFY(QFile::rename(hidden, part));
    QVERIFY(session.saveCapture(output));
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(result, SaveError::None);
    QVERIFY(!session.unsaved());
    session.openFile(output);
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(session.progress().frames, 30);
    qInfo() << "İptal edilen mergecap PID" << mergePid << "; korunmuş hedef ve başarılı yeniden deneme";
}

QTEST_MAIN(LifecycleTest)
#include "LifecycleTest.moc"
