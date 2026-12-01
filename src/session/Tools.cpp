#include "session/Tools.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>

namespace agp {
Tools Tools::discover()
{
    auto name = QStringLiteral("agpusula-capture");
#ifdef Q_OS_WIN
    name += QStringLiteral(".exe");
#endif
    const auto path = QDir(QCoreApplication::applicationDirPath()).filePath(name);
    return {QFileInfo(path).isFile() ? path : QString{}};
}

} // namespace agp
