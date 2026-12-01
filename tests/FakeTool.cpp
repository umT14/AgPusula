#include "capture/CaptureProtocol.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <cstdio>
#ifdef Q_OS_WIN
#include <windows.h>
#else
#include <signal.h>
#endif

namespace {

void marker(const QString &name)
{
    const auto directory = qEnvironmentVariable("AGPUSULA_TEST_MARKERS");
    if (directory.isEmpty())
        return;
    QFile file(QDir(directory).filePath(name + QStringLiteral(".pid")));
    if (file.open(QIODevice::WriteOnly))
        file.write(QByteArray::number(QCoreApplication::applicationPid()));
}

void output(FILE *stream, const QByteArray &bytes)
{
    std::fwrite(bytes.constData(), 1, bytes.size(), stream);
    std::fflush(stream);
}

bool segment(const QDir &directory, int number, const QString &fixture, bool closed, int omit = 0)
{
    const auto name = QStringLiteral("yakalama_%1_20250101000000.pcapng").arg(number, 5, 10, QLatin1Char('0'));
    const auto path = directory.filePath(name);
    QFile input(QStringLiteral(FIXTURE_DIR "/") + fixture);
    QFile target(path);
    if (!input.open(QIODevice::ReadOnly) || !target.open(QIODevice::WriteOnly))
        return false;
    auto bytes = input.readAll();
    bytes.chop(omit);
    if (target.write(bytes) != bytes.size() || !target.flush())
        return false;
    target.close();
    output(stderr, "File: " + path.toUtf8() + '\n');
    if (closed)
        output(stdout, path.toUtf8() + '\n');
    return true;
}

int capture(const QStringList &args)
{
    const auto fault = qgetenv("AGPUSULA_TEST_CAPTURE_FAULT");
    marker(QStringLiteral("yakalama"));
    if (fault == "denied")
        return static_cast<int>(agp::CaptureExit::Permission);
    const QDir directory(args.value(args.indexOf(QStringLiteral("--directory")) + 1));
    if (!segment(directory, 1, QStringLiteral("sinir-a.pcapng"), true))
        return 1;
    if (fault == "disk") {
        if (!segment(directory, 2, QStringLiteral("sinir-b.pcapng"), false, 3))
            return 1;
        return static_cast<int>(agp::CaptureExit::DiskFull);
    }
    if (fault == "lost")
        return segment(directory, 3, QStringLiteral("sinir-b.pcapng"), true) ? 0 : 1;
    if (fault == "crash") {
#ifdef Q_OS_WIN
        TerminateProcess(GetCurrentProcess(), 0xC0000005);
#else
        ::raise(SIGKILL);
#endif
        return 1;
    }
    return 0;
}

} // namespace

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    const auto args = app.arguments().mid(1);
    if (args.contains(QStringLiteral("--list"))) {
        output(stdout, "[{\"id\":\"test0\",\"name\":\"Test\",\"loopback\":true}]\n");
        return 0;
    }
    if (args.contains(QStringLiteral("--interface")))
        return capture(args);
    return 1;
}
