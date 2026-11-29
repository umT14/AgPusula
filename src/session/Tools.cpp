#include "session/Tools.h"

#include <QProcess>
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

void configureTool(QProcess &process, const QString &path)
{
    auto environment = QProcessEnvironment::systemEnvironment();
    environment.insert(QStringLiteral("LC_ALL"), QStringLiteral("C"));
    environment.insert(QStringLiteral("LANG"), QStringLiteral("C"));
    process.setProcessEnvironment(environment);
    process.setProgram(path);
}

void appendDiagnostic(QByteArray &tail, const QByteArray &bytes)
{
    constexpr qsizetype limit = 8192;
    tail.append(bytes.right(limit));
    if (tail.size() > limit)
        tail.remove(0, tail.size() - limit);
}

} // namespace agp
