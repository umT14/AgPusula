#include "session/Session.h"
#include "Support.h"

#include <QFileInfo>
#include <QProcess>
#include <QTemporaryDir>
#include <QtTest>
#ifdef Q_OS_UNIX
#include <sys/stat.h>
#endif

using namespace agp;

namespace {

QList<QByteArray> rawFrames(const QString &path)
{
    QProcess tool;
    tool.start(Tools::discover().tshark, {QStringLiteral("-n"), QStringLiteral("-r"), path,
        QStringLiteral("-T"), QStringLiteral("fields"), QStringLiteral("-e"), QStringLiteral("frame.time_epoch"),
        QStringLiteral("-e"), QStringLiteral("frame.len"), QStringLiteral("-e"), QStringLiteral("@frame")});
    if (!tool.waitForFinished(10000) || tool.exitCode())
        return {};
    return tool.readAllStandardOutput().trimmed().split('\n');
}

} // namespace

class CaptureTest : public QObject {
    Q_OBJECT

private slots:
    void listLocalInterfaces();
    void realRingAndSave();
    void findingsAcrossRealRotations();
    void mergePreservesInputOrder();
    void timedPreviewAndStop();
};

void CaptureTest::listLocalInterfaces()
{
    Session session(Tools::discover());
    QList<Interface> interfaces;
    auto error = CaptureError::Failed;
    connect(&session, &Session::interfacesReady, this, [&](const QList<Interface> &values, CaptureError status) {
        interfaces = values;
        error = status;
    });
    session.listInterfaces();
    QTRY_VERIFY_WITH_TIMEOUT(!interfaces.isEmpty(), 10000);
    QCOMPARE(error, CaptureError::None);
    QVERIFY(std::any_of(interfaces.cbegin(), interfaces.cend(), [](const Interface &interface) {
        return interface.loopback && !interface.id.isEmpty();
    }));
}

void CaptureTest::realRingAndSave()
{
    const auto source = QStringLiteral(FIXTURE_DIR "/ornek-1500.pcapng");
    const auto reference = rawFrames(source);
    QCOMPARE(reference.size(), 1500);
    QVERIFY(!reference.constFirst().split('\t').last().isEmpty());
    QTemporaryDir output;
    QVERIFY(output.isValid());
    Session session(Tools::discover());
    session.startCapture(QStringLiteral("sentetik"), {2, 4, 3, source});
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(session.captureError(), CaptureError::None);
    QCOMPARE(session.error(), DecodeError::None);
    auto ring = session.ring();
    QCOMPARE(ring.closed.size(), 3);
    QVERIFY(ring.latestRotation > 3);
    QCOMPARE(ring.captured.value_or(0), 1500);
    QCOMPARE(ring.peakFiles, 3);
    QVERIFY(!ring.gap);
    QVERIFY(ring.peakSegmentBytes >= 4000 && ring.peakSegmentBytes < 4200);
    QVERIFY(ring.peakBytes <= ring.peakFiles * ring.peakSegmentBytes);
    QVERIFY(session.unsaved());
    QVERIFY(session.progress().time.valid);
    const auto count = session.progress().frames;
    QVERIFY(count > 0 && count < 1500);
    QCOMPARE(session.firstPacketTime().value_or(-1), session.model().packet(0).epochNanoseconds);
    qInfo() << "Küçük halka" << ring.latestRotation << "bölüm, diskte" << count << "çerçeve;"
            << ring.peakFiles << "dosya," << ring.peakSegmentBytes << "bayt/dosya,"
            << ring.peakBytes << "toplam bayt";

    const auto path = output.filePath(QStringLiteral("kayıt.pcapng"));
    SaveError result = SaveError::Source;
    connect(&session, &Session::saveFinished, this, [&](SaveError error) { result = error; });
    QVERIFY(session.saveCapture(path));
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(result, SaveError::None);
    QVERIFY(!session.unsaved());
    QCOMPARE(rawFrames(path), reference.last(static_cast<qsizetype>(count)));
    session.openFile(path);
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(session.error(), DecodeError::None);
    QCOMPARE(session.progress().frames, count);
    QVERIFY(!QFileInfo::exists(ring.closed.constFirst().path));
}

void CaptureTest::findingsAcrossRealRotations()
{
    QTemporaryDir output;
    QVERIFY(output.isValid());
    const auto source = QStringLiteral(FIXTURE_DIR "/etiketler-30.pcapng");
    Session session(Tools::discover());
    session.startCapture(QStringLiteral("sentetik"), {2, 1, 8, source});
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(session.captureError(), CaptureError::None);
    QCOMPARE(session.error(), DecodeError::None);
    QVERIFY(session.ring().closed.size() >= 3);
    QVERIFY(session.ring().closed.constFirst().frames >= 5);
    QVERIFY(session.ring().closed.constFirst().frames < 28);
    QCOMPARE(session.progress().frames, 30);
    QCOMPARE(session.findings().dnsCoverage, DnsCoverage::Complete);
    QCOMPARE(session.findings().dns.size(), 1);
    QCOMPARE(session.findings().dns.constFirst().query.frame, 1);
    QCOMPARE(session.findings().tcp.size(), 1);
    QCOMPARE(session.findings().tcp.constFirst().frames.constFirst().frame, 30);
    const auto path = output.filePath(QStringLiteral("bölümler.pcapng"));
    QVERIFY(session.saveCapture(path));
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(rawFrames(path), rawFrames(source));
    session.openFile(path);
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 10000);
    QCOMPARE(session.progress().frames, 30);
    QCOMPARE(session.findings().dns.constFirst().query.frame, 1);
    QCOMPARE(session.findings().tcp.constFirst().frames.constFirst().frame, 30);
}

void CaptureTest::mergePreservesInputOrder()
{
    QTemporaryDir output;
    QVERIFY(output.isValid());
    const auto path = output.filePath(QStringLiteral("ters-zaman.pcapng"));
    const auto a = QStringLiteral(FIXTURE_DIR "/sinir-a.pcapng");
    const auto b = QStringLiteral(FIXTURE_DIR "/sinir-b.pcapng");
    SaveCapture job(Tools::discover().mergecap, {b, a}, path);
    job.start();
    QVERIFY(job.wait(10000));
    QCOMPARE(job.result(), SaveError::None);
    const auto result = rawFrames(path);
    QCOMPARE(result.size(), 30);
    QCOMPARE(result, rawFrames(b) + rawFrames(a));
}

void CaptureTest::timedPreviewAndStop()
{
#ifdef Q_OS_UNIX
    QTemporaryDir pipes;
    QVERIFY(pipes.isValid());
    const auto pipe = pipes.filePath(QStringLiteral("yakalama.giris"));
    QCOMPARE(::mkfifo(QFile::encodeName(pipe).constData(), 0600), 0);
    QProcess feeder;
    feeder.start(QStringLiteral(PYTHON_EXECUTABLE), {QStringLiteral("-c"), QStringLiteral(
        "import sys, time\n"
        "with open(sys.argv[1], 'rb') as source, open(sys.argv[2], 'wb', buffering=0) as pipe:\n"
        "    pipe.write(source.read(110))\n"
        "    time.sleep(2.3)\n"
        "    pipe.write(source.read())\n"
        "    time.sleep(8)\n"), QStringLiteral(FIXTURE_DIR "/ornek.pcap"), pipe});
    QVERIFY(feeder.waitForStarted());
    Session session(Tools::discover());
    QElapsedTimer elapsed;
    elapsed.start();
    session.startCapture(QStringLiteral("sentetik"), {2, 900, 64, pipe});
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Capturing, 5000);
    QTRY_VERIFY_WITH_TIMEOUT(session.model().rowCount() > 0, 7000);
    const auto previewMs = elapsed.elapsed();
    QVERIFY(session.model().packet(0).rotation > 0);
    QVERIFY(session.model().packet(0).segmentFrame > 0);
    QCOMPARE(session.firstPacketTime().value_or(-1), session.model().packet(0).epochNanoseconds);
    QTRY_COMPARE_WITH_TIMEOUT(session.ring().captured.value_or(0), 7, 5000);
    const auto pid = session.ring().processId;
    QVERIFY(pid > 0);
    session.stopCapture();
    QTRY_COMPARE_WITH_TIMEOUT(session.state(), Session::State::Review, 7000);
    feeder.kill();
    QVERIFY(feeder.waitForFinished());
    QCOMPARE(session.captureError(), CaptureError::None);
    QCOMPARE(session.error(), DecodeError::None);
    QCOMPARE(session.ring().processId, 0);
    QVERIFY(!test::processExists(pid));
    QVERIFY(session.ring().closed.size() >= 2);
    QCOMPARE(session.progress().frames, 7);
    qInfo() << "İlk önizleme" << previewMs << "ms; Durdur ile diskte" << session.progress().frames << "çerçeve";
#else
    QSKIP("Bu sınama UNIX adlandırılmış borusu gerektirir.");
#endif
}

QTEST_GUILESS_MAIN(CaptureTest)
#include "CaptureTest.moc"
