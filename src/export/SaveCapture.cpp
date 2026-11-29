#include "export/SaveCapture.h"

#include "capture/Segments.h"
#include "session/Tools.h"

#include <QEventLoop>
#include <QFile>
#include <QProcess>
#include <QSaveFile>
#include <QTimer>

namespace agp {

SaveCapture::SaveCapture(QString mergecap, QStringList sources, QString destination)
    : mergecap_(std::move(mergecap)), sources_(std::move(sources)), destination_(std::move(destination)) {}

SaveCapture::~SaveCapture()
{
    cancel();
    wait();
}

void SaveCapture::run()
{
    QSaveFile output(destination_);
    if (!output.open(QIODevice::WriteOnly)) {
        result_ = SaveError::Destination;
        return;
    }
    constexpr qsizetype chunk = 65536;
    const auto write = [this, &output](const QByteArray &bytes) {
        if (output.write(bytes) != bytes.size())
            result_ = SaveError::Destination;
    };
    if (sources_.size() == 1) {
        QFile input(sources_.constFirst());
        if (!input.open(QIODevice::ReadOnly)) {
            result_ = SaveError::Source;
        } else {
            while (result_ == SaveError::None && !cancelled_ && !input.atEnd()) {
                const auto bytes = input.read(chunk);
                if (input.error() != QFileDevice::NoError || bytes.isEmpty())
                    result_ = SaveError::Source;
                else
                    write(bytes);
            }
        }
    } else if (sources_.isEmpty() || mergecap_.isEmpty()) {
        result_ = SaveError::Merge;
    } else {
        QEventLoop loop;
        QProcess merge;
        QTimer cancelTimer;
        QTimer idleTimer;
        idleTimer.setSingleShot(true);
        idleTimer.setInterval(20000);
        const auto drain = [&] {
            idleTimer.start();
            while (merge.bytesAvailable() && result_ == SaveError::None && !cancelled_)
                write(merge.read(chunk));
            if (result_ != SaveError::None || cancelled_)
                merge.kill();
        };
        connect(&merge, &QProcess::readyReadStandardOutput, &loop, drain);
        connect(&merge, &QProcess::readyReadStandardError, &loop, [&] { merge.readAllStandardError(); });
        connect(&merge, &QProcess::finished, &loop, [&](int code, QProcess::ExitStatus status) {
            drain();
            if (result_ == SaveError::None && (code || status != QProcess::NormalExit))
                result_ = SaveError::Merge;
            loop.quit();
        });
        connect(&merge, &QProcess::errorOccurred, &loop, [&](QProcess::ProcessError error) {
            if (error == QProcess::FailedToStart) {
                result_ = SaveError::Merge;
                loop.quit();
            }
        });
        connect(&idleTimer, &QTimer::timeout, &loop, [&] {
            result_ = SaveError::Timeout;
            merge.kill();
        });
        connect(&cancelTimer, &QTimer::timeout, &loop, [&] {
            if (cancelled_)
                merge.kill();
        });
        configureTool(merge, mergecap_);
        merge.setArguments(orderedMergeArguments(sources_));
        idleTimer.start();
        cancelTimer.start(50);
        merge.start(QIODevice::ReadOnly);
        if (merge.state() != QProcess::NotRunning)
            loop.exec();
    }
    if (cancelled_) {
        output.cancelWriting();
        result_ = SaveError::Cancelled;
    } else if (result_ == SaveError::None && !output.commit()) {
        result_ = SaveError::Destination;
    }
}

} // namespace agp
