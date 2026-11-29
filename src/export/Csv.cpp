#include "export/Csv.h"

#include <QAbstractItemModel>
#include <QSaveFile>

namespace agp {
namespace {

void appendCell(QByteArray &csv, const QString &cell, int column)
{
    if (column)
        csv.append(',');
    auto bytes = cell.toUtf8();
    if (bytes.contains(',') || bytes.contains('"') || bytes.contains('\r') || bytes.contains('\n')) {
        csv.append('"');
        csv.append(bytes.replace("\"", "\"\""));
        csv.append('"');
    } else {
        csv.append(bytes);
    }
}

} // namespace

bool exportCsv(const QAbstractItemModel &view, const QString &path)
{
    // No event processing occurs between reading the first and last proxy row.
    QByteArray csv;
    const int columns = view.columnCount();
    for (int column = 0; column < columns; ++column)
        appendCell(csv, view.headerData(column, Qt::Horizontal).toString(), column);
    csv.append("\r\n");
    const int rows = view.rowCount();
    for (int row = 0; row < rows; ++row) {
        for (int column = 0; column < columns; ++column)
            appendCell(csv, view.index(row, column).data().toString(), column);
        csv.append("\r\n");
    }

    QSaveFile output(path);
    return output.open(QIODevice::WriteOnly) && output.write(csv) == csv.size() && output.commit();
}

} // namespace agp
