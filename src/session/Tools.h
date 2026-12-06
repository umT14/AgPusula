#pragma once

#include <QString>

class QProcess;

namespace agp {

struct Tools {
    QString tshark;
    QString dumpcap;
    QString mergecap;

    static Tools discover();
};

void configureTool(QProcess &process, const QString &path);
void appendDiagnostic(QByteArray &tail, const QByteArray &bytes);

} // namespace agp
