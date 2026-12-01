#include "export/SaveCapture.h"

#include "capture/Segments.h"

#include <QSaveFile>

namespace agp {

SaveCapture::SaveCapture(QStringList sources, QString destination)
    : sources_(std::move(sources)), destination_(std::move(destination)) {}

SaveCapture::~SaveCapture()
{
    cancel();
    wait();
}

void SaveCapture::run()
{
    if (cancelled_) {
        result_ = SaveError::Cancelled;
        return;
    }
    if (sources_.isEmpty()) {
        result_ = SaveError::Source;
        return;
    }

    QSaveFile output(destination_);
    if (!output.open(QIODevice::WriteOnly)) {
        result_ = SaveError::Destination;
        return;
    }
    for (const auto &path : sources_) {
        if (cancelled_) {
            result_ = SaveError::Cancelled;
            return;
        }
        Segment segment;
        segment.path = path;
        bool repaired = false;
        QByteArray contents;
        if (!validateSegment(segment, false, repaired, &contents)) {
            result_ = SaveError::Source;
            return;
        }
        // Each section carries its own interface IDs, byte order and time resolution.
        if (output.write(contents) != contents.size()) {
            result_ = SaveError::Destination;
            return;
        }
    }
    if (cancelled_)
        result_ = SaveError::Cancelled;
    else if (!output.commit())
        result_ = SaveError::Destination;
}

} // namespace agp
