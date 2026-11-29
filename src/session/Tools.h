#pragma once

#include <QString>

namespace agp {

struct Tools {
    QString tshark;
    QString dumpcap;
    QString mergecap;

    static Tools discover();
};

} // namespace agp
