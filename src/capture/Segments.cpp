#include "capture/Segments.h"

#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QtEndian>

namespace agp {

QStringList segmentPaths(const QList<Segment> &segments)
{
    QStringList paths;
    paths.reserve(segments.size());
    for (const auto &segment : segments)
        paths.append(segment.path);
    return paths;
}

Segment ringSegment(const QString &absolutePath, quint64 recentRotation)
{
    static const QRegularExpression name(QStringLiteral("^yakalama_(\\d{5})_(\\d{14})\\.pcapng$"));
    const QFileInfo file(absolutePath);
    const auto parsed = name.match(file.fileName());
    if (!parsed.hasMatch())
        return {};
    // dumpcap prints a five-digit rotation number modulo 100000.
    constexpr quint64 cycle = 100000;
    auto number = (recentRotation / cycle) * cycle + parsed.captured(1).toUInt();
    if (number + cycle / 2 < recentRotation)
        number += cycle;
    else if (number > recentRotation + cycle / 2 && number >= cycle)
        number -= cycle;
    return {number, absolutePath, file.size(),
            QDateTime::fromString(parsed.captured(2), QStringLiteral("yyyyMMddHHmmss")), 0};
}

bool validateSegment(Segment &segment, bool mayRepair, bool &repaired)
{
    QFile file(segment.path);
    if (!file.open(QIODevice::ReadOnly))
        return false;
    const auto bytes = file.read(SegmentByteLimit + 1);
    if (file.error() != QFileDevice::NoError || !file.atEnd() || bytes.size() > SegmentByteLimit)
        return false;
    qsizetype offset = 0;
    quint64 frames = 0;
    bool hasSection = false;
    int interfaces = 0;
    bool hasInterface = false;
    bool littleEndian = true;
    const auto uint32 = [&littleEndian](const char *address) {
        return littleEndian ? qFromLittleEndian<quint32>(address) : qFromBigEndian<quint32>(address);
    };
    while (bytes.size() - offset >= 12) {
        const auto *block = bytes.constData() + offset;
        constexpr quint32 section = 0x0a0d0d0a;
        if (qFromLittleEndian<quint32>(block) == section) {
            const auto magic = qFromLittleEndian<quint32>(block + 8);
            if (magic != 0x1a2b3c4d && magic != 0x4d3c2b1a)
                break;
            littleEndian = magic == 0x1a2b3c4d;
        }
        const auto type = uint32(block);
        const auto size = uint32(block + 4);
        if (size < 12 || size % 4 || size > bytes.size() - offset || uint32(block + size - 4) != size)
            break;
        if (type == section) {
            if (size < 28)
                break;
            hasSection = true;
            interfaces = 0;
        } else if (!hasSection) {
            break;
        } else if (type == 1) {
            if (size < 20)
                break;
            ++interfaces;
            hasInterface = true;
        } else if (type == 2 || type == 3 || type == 6) {
            if (!interfaces || size < (type == 3 ? 16u : 32u))
                break;
            quint32 id = 0;
            if (type == 6)
                id = uint32(block + 8);
            else if (type == 2)
                id = littleEndian ? qFromLittleEndian<quint16>(block + 8) : qFromBigEndian<quint16>(block + 8);
            if (id >= static_cast<quint32>(interfaces) || (type != 3 && uint32(block + 20) > size - 32))
                break;
            ++frames;
        }
        offset += size;
    }
    if (!hasSection || !hasInterface)
        return false;
    if (offset != bytes.size()) {
        file.close();
        if (!mayRepair || !QFile::resize(segment.path, offset))
            return false;
        repaired = true;
    }
    segment.bytes = offset;
    segment.frames = frames;
    return true;
}

QStringList orderedMergeArguments(const QStringList &paths)
{
    return QStringList{QStringLiteral("-a"), QStringLiteral("-F"), QStringLiteral("pcapng"),
                       QStringLiteral("-w"), QStringLiteral("-")} + paths;
}

} // namespace agp
