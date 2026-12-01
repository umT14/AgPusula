#include "ui/MainWindow.h"
#include "Support.h"

#include <QTemporaryDir>
#include <QtTest>

using namespace agp;

class LifecycleTest : public QObject {
    Q_OBJECT

private slots:
    void missingTools();
    void failedHelperLaunchShowsPath();
    void deniedThenOffline();
    void cancelledReaderAndClose();
    void captureFailures_data();
    void captureFailures();
    void atomicSaveRetryAndCancel();
};

void LifecycleTest::missingTools()
{
    Session missing(Tools{});
    missing.openFile(QStringLiteral(FIXTURE_DIR "/ornek.pcapng"));
    QTRY_COMPARE_WITH_TIMEOUT(missing.state(), Session::State::Review, 10000);
    QCOMPARE(missing.error(), DecodeError::None);
    QCOMPARE(missing.progress().frames, 7);
    missing.startCapture(QStringLiteral("test0"));
    QCOMPARE(missing.captureError(), CaptureError::MissingTool);
}

void LifecycleTest::failedHelperLaunchShowsPath()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const auto path = directory.filePath(QStringLiteral("agpusula-capture.exe"));
    QFile file(path);
    QVERIFY(file.open(QIODevice::WriteOnly));
    QVERIFY(file.write("#!/agpusula-var-olmayan-yorumlayici\n") > 0);
    file.close();
    QVERIFY(file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner));

    Session session(Tools{path});
    auto listingError = CaptureError::None;
    QString listingDiagnostic;
    connect(&session, &Session::interfacesReady, this, [&](const QList<Interface> &, CaptureError error,
                                                         const QString &diagnostic) {
        listingError = error;
        listingDiagnostic = diagnostic;
    });
    session.listInterfaces();
    QTRY_COMPARE(listingError, CaptureError::HelperLaunch);
    QVERIFY(listingDiagnostic.startsWith(QStringLiteral("Yardımcı dosyası ") + QDir::toNativeSeparators(path)));
    QVERIFY(!listingDiagnostic.section(QLatin1Char('\n'), 1).isEmpty());

    session.startCapture(QStringLiteral("test0"));
    QTRY_COMPARE(session.state(), Session::State::Review);
    QCOMPARE(session.captureError(), CaptureError::HelperLaunch);
    QVERIFY(session.status().contains(listingDiagnostic));
}

void LifecycleTest::deniedThenOffline()
{
    QTemporaryDir markers;
    QVERIFY(markers.isValid());
    const test::Environment mark("AGPUSULA_TEST_MARKERS", QFile::encodeName(markers.path()));
    const test::Environment denied("AGPUSULA_TEST_CAPTURE_FAULT", "denied");
    Session session(Tools{QStringLiteral(FAKE_TOOL)});
    session.startCapture(QStringLiteral("test0"));
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(session.captureError(), CaptureError::Permission);
    QVERIFY(session.status().contains(QStringLiteral("yakalama izni yok")));
    QVERIFY(!session.hasRecording());
    const auto pid = test::readPid(markers.filePath(QStringLiteral("yakalama.pid")));
    QVERIFY(pid > 0);
    QVERIFY(!test::processExists(pid));
    session.openFile(QStringLiteral(FIXTURE_DIR "/ornek.pcapng"));
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(session.error(), DecodeError::None);
    QCOMPARE(session.progress().frames, 7);
    qInfo() << "İzin reddi yardım metni, dosya modu ve kapanan yakalama yardımcısı PID" << pid;
}

void LifecycleTest::cancelledReaderAndClose()
{
    MainWindow window(Tools{});
    window.show();
    auto *session = window.findChild<Session *>();
    QVERIFY(session);
    window.openCapture(QStringLiteral(FIXTURE_DIR "/pencere-2001.pcapng"));
    QCOMPARE(session->state(), Session::State::Reading);
    QVERIFY(window.close());
    QTRY_COMPARE_WITH_TIMEOUT(session->state(), Session::State::Review, 5000);
    QCOMPARE(session->error(), DecodeError::Cancelled);

    window.openCapture(QStringLiteral(FIXTURE_DIR "/ornek.pcapng"));
    QTRY_COMPARE_WITH_TIMEOUT(session->state(), Session::State::Review, 10000);
    QCOMPARE(session->error(), DecodeError::None);
    QCOMPARE(session->progress().frames, 7);
}

void LifecycleTest::captureFailures_data()
{
    QTest::addColumn<QByteArray>("fault");
    QTest::addColumn<int>("frames");
    QTest::addColumn<int>("errorCode");
    QTest::newRow("disk-full") << QByteArray("disk") << 29 << static_cast<int>(CaptureError::DiskFull);
    QTest::newRow("lost-segment") << QByteArray("lost") << 30 << static_cast<int>(CaptureError::None);
    QTest::newRow("capture-crash") << QByteArray("crash") << 15 << static_cast<int>(CaptureError::Crashed);
}

void LifecycleTest::captureFailures()
{
    QFETCH(QByteArray, fault);
    QFETCH(int, frames);
    QFETCH(int, errorCode);
    QTemporaryDir files;
    QVERIFY(files.isValid());
    const test::Environment mark("AGPUSULA_TEST_MARKERS", QFile::encodeName(files.path()));
    const test::Environment mode("AGPUSULA_TEST_CAPTURE_FAULT", fault);
    Session session(Tools{QStringLiteral(FAKE_TOOL)});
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
    const auto pid = test::readPid(files.filePath(QStringLiteral("yakalama.pid")));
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
    qInfo() << "Kurtarılan çerçeve" << frames << "kapanan yakalama yardımcısı PID" << pid;
}

void LifecycleTest::atomicSaveRetryAndCancel()
{
    QTemporaryDir files;
    QVERIFY(files.isValid());
    Session session(Tools{QStringLiteral(CAPTURE_HELPER)});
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
    SaveCapture cancelled(segmentPaths(session.ring().closed), output);
    cancelled.cancel();
    cancelled.start();
    QVERIFY(cancelled.wait(5000));
    QCOMPARE(cancelled.result(), SaveError::Cancelled);
    QCOMPARE(existing(), QByteArray("onceki"));
    QVERIFY(session.unsaved());
    QVERIFY(session.saveCapture(files.filePath(QStringLiteral("olmayan/hedef.pcapng"))));
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(result, SaveError::Destination);
    QVERIFY(session.unsaved());

    QVERIFY(session.ring().closed.size() > 1);
    const auto part = session.ring().closed.constLast().path;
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
}

QTEST_MAIN(LifecycleTest)
#include "LifecycleTest.moc"
