#include "analysis/Fields.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QThread>
#include <cstdio>
#ifdef Q_OS_UNIX
#include <signal.h>
#include <unistd.h>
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
    const auto dump = qgetenv("AGPUSULA_FAKE_DUMP");
    marker(QStringLiteral("dumpcap"));
    if (dump == "denied") {
        output(stderr, "dumpcap: Permission denied\n");
        return 1;
    }
    const QDir directory = QFileInfo(args.value(args.indexOf(QStringLiteral("-w")) + 1)).dir();
    if (!segment(directory, 1, QStringLiteral("sinir-a.pcapng"), true))
        return 1;
    if (dump == "disk") {
        if (!segment(directory, 2, QStringLiteral("sinir-b.pcapng"), false, 3))
            return 1;
        output(stderr, "dumpcap: error writing capture: No space left on device\n");
        return 1;
    }
    if (dump == "lost")
        return segment(directory, 3, QStringLiteral("sinir-b.pcapng"), true) ? 0 : 1;
    if (dump == "crash") {
#ifdef Q_OS_UNIX
        ::raise(SIGKILL);
#endif
        return 1;
    }
    return 0;
}

int runReal(const QByteArray &program, const QStringList &args)
{
#ifdef Q_OS_UNIX
    QList<QByteArray> encoded{program};
    for (const auto &arg : args)
        encoded.append(QFile::encodeName(arg));
    QList<char *> argv;
    for (auto &arg : encoded)
        argv.append(arg.data());
    argv.append(nullptr);
    ::execv(program.constData(), argv.data());
#else
    Q_UNUSED(program);
    Q_UNUSED(args);
#endif
    return 1;
}

int decode(const QStringList &args)
{
    if (args.contains(QStringLiteral("--version"))) {
        output(stdout, "TShark (test) 4.6.0\n");
        return 0;
    }
    if (args.contains(QStringLiteral("-G"))) {
        for (const auto &name : agp::fieldNames())
            output(stdout, "F\tTest\t" + name.toLatin1() + "\tTest\n");
        return 0;
    }
    marker(QStringLiteral("tshark"));
    const auto path = args.value(args.indexOf(QStringLiteral("-r")) + 1);
    const auto name = QFileInfo(path).fileName();
    if (name == QStringLiteral("test-crash.pcapng")) {
#ifdef Q_OS_UNIX
        ::raise(SIGKILL);
#endif
        return 1;
    }
    if (name == QStringLiteral("test-wait.pcapng"))
        QThread::sleep(30);
    if (name.startsWith(QStringLiteral("yakalama_"))) {
        const auto delay = qEnvironmentVariableIntValue("AGPUSULA_FAKE_PREVIEW_MS");
        if (delay > 0)
            QThread::msleep(static_cast<unsigned long>(delay));
    }
    return runReal(qgetenv("AGPUSULA_REAL_TSHARK"), args);
}

int merge(const QStringList &args)
{
    marker(QStringLiteral("mergecap"));
    const auto mode = qgetenv("AGPUSULA_FAKE_MERGE");
    if (mode == "fail") {
        output(stdout, QByteArray::fromHex("0a0d0d0a"));
        return 1;
    }
    if (mode == "wait")
        QThread::sleep(30);
    return runReal(qgetenv("AGPUSULA_REAL_MERGECAP"), args);
}

} // namespace

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    const auto args = app.arguments().mid(1);
    if (args.contains(QStringLiteral("-D"))) {
        output(stdout, "[{\"test0\":{\"friendly_name\":\"Test\",\"loopback\":true}}]\n");
        return 0;
    }
    if (args.contains(QStringLiteral("-i")))
        return capture(args);
    if (args.contains(QStringLiteral("-w")))
        return merge(args);
    return decode(args);
}
