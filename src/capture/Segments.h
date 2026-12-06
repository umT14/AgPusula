#pragma once

#include <QDateTime>
#include <QList>
#include <QStringList>

namespace agp {

struct Segment {
    quint64 rotation = 0;
    QString path;
    qint64 bytes = 0;
    QDateTime opened;
    quint64 frames = 0;
};

constexpr qint64 SegmentByteLimit = 1000000;
constexpr int SegmentCountLimit = 64;

QStringList segmentPaths(const QList<Segment> &segments);
Segment ringSegment(const QString &absolutePath, quint64 recentRotation);
bool validateSegment(Segment &segment, bool mayRepair, bool &repaired);
QStringList orderedMergeArguments(const QStringList &paths);

} // namespace agp
