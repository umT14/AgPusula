#pragma once

#include "capture/Segments.h"

#include <QObject>
#include <QThread>
#include <optional>

namespace agp {

struct Interface {
    QString id;
    QString name;
    QStringList addresses;
    bool loopback = false;
};

enum class CaptureError { None, MissingTool, HelperLaunch, BackendUnavailable, Directory, Permission, DiskFull,
                          Budget, Timeout, Crashed, Failed };

struct CaptureOptions {
    int seconds = 2;
    int kilobytes = 900;
    int files = SegmentCountLimit;
    QString syntheticInput;
    QString captureFilter;
    int syntheticIntervalMs = 0;
};

struct RingSnapshot {
    QList<Segment> closed;
    int files = 0;
    int peakFiles = 0;
    qint64 peakBytes = 0;
    qint64 peakSegmentBytes = 0;
    quint64 latestRotation = 0;
    quint64 oldestRotation = 0;
    qint64 processId = 0;
    std::optional<quint64> captured;
    QDateTime oldest;
    bool started = false;
    bool gap = false;
};

struct CaptureResult {
    RingSnapshot ring;
    CaptureError error = CaptureError::None;
    QString diagnostic;
};

class CaptureWorker;

class Capture final : public QObject {
    Q_OBJECT

public:
    explicit Capture(QString helper, QObject *parent = nullptr);
    ~Capture() override;

    void listInterfaces();
    void start(quint64 session, const QString &interface, const QString &directory,
               const CaptureOptions &options = {});
    void stop();

signals:
    void interfacesReady(const QList<agp::Interface> &interfaces, agp::CaptureError error, const QString &diagnostic);
    void preview(quint64 session, const agp::RingSnapshot &ring);
    void stopped(quint64 session, const agp::CaptureResult &result);

private:
    QThread thread_;
    CaptureWorker *worker_;
};

QString permissionHelp();

} // namespace agp
