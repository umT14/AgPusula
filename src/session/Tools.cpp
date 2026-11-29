#include "session/Tools.h"

#include <QStandardPaths>

namespace agp {
namespace {

QString findTool(const QString &name)
{
    const QString path = QStandardPaths::findExecutable(name);
#ifdef Q_OS_MACOS
    if (path.isEmpty())
        return QStandardPaths::findExecutable(name, {QStringLiteral("/Applications/Wireshark.app/Contents/MacOS")});
#endif
    return path;
}

} // namespace

Tools Tools::discover()
{
    return {findTool(QStringLiteral("tshark")), findTool(QStringLiteral("dumpcap")),
            findTool(QStringLiteral("mergecap"))};
}

} // namespace agp
