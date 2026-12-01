#include "capture/CaptureFile.h"
#include "export/SaveCapture.h"

#include <QTemporaryDir>
#include <QtEndian>
#include <QtTest>
#include <limits>

using namespace agp;

namespace {

template<typename T>
void appendBig(QByteArray &output, T value)
{
    char bytes[sizeof(T)];
    qToBigEndian(value, bytes);
    output.append(bytes, sizeof(bytes));
}

void bigBlock(QByteArray &output, quint32 type, const QByteArray &body)
{
    const auto size = static_cast<quint32>(body.size() + 12);
    appendBig(output, type);
    appendBig(output, size);
    output.append(body);
    appendBig(output, size);
}

} // namespace

class CaptureFileTest : public QObject {
    Q_OBJECT

private slots:
    void pcapAndPcapngAgree();
    void damagedTailKeepsPrefix();
    void binaryResolutionAndBigEndian();
    void orderedSections();
};

void CaptureFileTest::pcapAndPcapngAgree()
{
    CaptureFileReader classic;
    CaptureFileReader nextGeneration;
    QCOMPARE(classic.open(QStringLiteral(FIXTURE_DIR "/ornek.pcap")), CaptureRead::Ready);
    QCOMPARE(nextGeneration.open(QStringLiteral(FIXTURE_DIR "/ornek.pcapng")), CaptureRead::Ready);
    RawFrame a, b;
    for (int i = 0; i < 7; ++i) {
        QCOMPARE(classic.next(a), CaptureRead::Frame);
        QCOMPARE(nextGeneration.next(b), CaptureRead::Frame);
        QCOMPARE(a.time, b.time);
        QCOMPARE(a.bytes, b.bytes);
        QCOMPARE(a.wireLength, b.wireLength);
        QCOMPARE(a.linkType, 1);
        QCOMPARE(b.linkType, 1);
    }
    QCOMPARE(classic.next(a), CaptureRead::End);
    QCOMPARE(nextGeneration.next(b), CaptureRead::End);
}

void CaptureFileTest::damagedTailKeepsPrefix()
{
    CaptureFileReader reader;
    QCOMPARE(reader.open(QStringLiteral(FIXTURE_DIR "/kesik.pcapng")), CaptureRead::Ready);
    RawFrame frame;
    for (int i = 0; i < 6; ++i)
        QCOMPARE(reader.next(frame), CaptureRead::Frame);
    QCOMPARE(reader.next(frame), CaptureRead::Damaged);
}

void CaptureFileTest::binaryResolutionAndBigEndian()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    QFile file(directory.filePath(QStringLiteral("birden-cok-bolum.pcapng")));
    QVERIFY(file.open(QIODevice::WriteOnly));

    QByteArray section;
    appendBig(section, quint32(0x1a2b3c4d));
    appendBig(section, quint16(1));
    appendBig(section, quint16(0));
    appendBig(section, std::numeric_limits<quint64>::max());
    QByteArray data;
    bigBlock(data, 0x0a0d0d0a, section);
    QByteArray interface;
    appendBig(interface, quint16(101));
    appendBig(interface, quint16(0));
    appendBig(interface, quint32(65535));
    appendBig(interface, quint16(9));
    appendBig(interface, quint16(1));
    appendBig(interface, quint32(0x8a000000));
    bigBlock(data, 1, interface);
    QByteArray packet;
    appendBig(packet, quint32(0));
    appendBig(packet, quint32(0));
    appendBig(packet, quint32(1025));
    appendBig(packet, quint32(3));
    appendBig(packet, quint32(4));
    packet.append("abc\0", 4);
    bigBlock(data, 6, packet);
    QCOMPARE(file.write(data), data.size());

    PcapngWriter writer(file);
    QVERIFY(writer.begin());
    QVERIFY(writer.append({QByteArray("x"), std::numeric_limits<qint64>::min(), 1, 1}));
    QVERIFY(writer.append({QByteArray("yz"), 1700000000123456789LL, 2, 276}));
    file.close();

    CaptureFileReader reader;
    QCOMPARE(reader.open(file.fileName()), CaptureRead::Ready);
    RawFrame frame;
    QCOMPARE(reader.next(frame), CaptureRead::Frame);
    QCOMPARE(frame.bytes, QByteArray("abc"));
    QCOMPARE(frame.time, std::optional<qint64>(1000976562LL));
    QCOMPARE(frame.linkType, 101);
    QCOMPARE(frame.wireLength, 4);
    QCOMPARE(reader.next(frame), CaptureRead::Frame);
    QCOMPARE(frame.time, std::optional<qint64>(std::numeric_limits<qint64>::min()));
    QCOMPARE(frame.bytes, QByteArray("x"));
    QCOMPARE(reader.next(frame), CaptureRead::Frame);
    QCOMPARE(frame.time, std::optional<qint64>(1700000000123456789LL));
    QCOMPARE(frame.linkType, 276);
    QCOMPARE(frame.bytes, QByteArray("yz"));
    QCOMPARE(reader.next(frame), CaptureRead::End);
}

void CaptureFileTest::orderedSections()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const QStringList sources{QStringLiteral(FIXTURE_DIR "/sinir-b.pcapng"),
                              QStringLiteral(FIXTURE_DIR "/sinir-a.pcapng")};
    const auto output = directory.filePath(QStringLiteral("sirali.pcapng"));
    SaveCapture save(sources, output);
    save.start();
    QVERIFY(save.wait(5000));
    QCOMPARE(save.result(), SaveError::None);
    CaptureFileReader reader;
    QCOMPARE(reader.open(output), CaptureRead::Ready);
    RawFrame frame, expected;
    for (const auto &source : sources) {
        CaptureFileReader original;
        QCOMPARE(original.open(source), CaptureRead::Ready);
        for (int i = 0; i < 15; ++i) {
            QCOMPARE(original.next(expected), CaptureRead::Frame);
            QCOMPARE(reader.next(frame), CaptureRead::Frame);
            QCOMPARE(frame.bytes, expected.bytes);
            QCOMPARE(frame.time, expected.time);
            QCOMPARE(frame.wireLength, expected.wireLength);
        }
        QCOMPARE(original.next(expected), CaptureRead::End);
    }
    QCOMPARE(reader.next(frame), CaptureRead::End);
}

QTEST_GUILESS_MAIN(CaptureFileTest)
#include "CaptureFileTest.moc"
