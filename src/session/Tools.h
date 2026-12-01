#pragma once

#include <QString>

namespace agp {

struct Tools {
    QString captureHelper;

    static Tools discover();
};

} // namespace agp
