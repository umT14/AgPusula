#pragma once

#include <QString>

class QAbstractItemModel;

namespace agp {

bool exportCsv(const QAbstractItemModel &view, const QString &path);

} // namespace agp
