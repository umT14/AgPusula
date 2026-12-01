#pragma once

#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QProcess>
#ifdef Q_OS_UNIX
#include <cerrno>
#include <signal.h>
#elif defined(Q_OS_WIN)
#include <windows.h>
#endif

namespace test {

inline QJsonArray readCsv(const QString &path)
{
    QProcess reader;
    reader.start(QStringLiteral(PYTHON_EXECUTABLE),
        {QStringLiteral("-c"), QStringLiteral(
            "import csv\nimport json\nimport sys\n"
            "with open(sys.argv[1], encoding='utf-8', newline='') as source:\n"
            "    print(json.dumps(list(csv.reader(source, strict=True))))\n"), path});
    if (!reader.waitForFinished(5000) || reader.exitStatus() != QProcess::NormalExit || reader.exitCode())
        return {};
    return QJsonDocument::fromJson(reader.readAllStandardOutput()).array();
}

class Environment final {
public:
    Environment(const char *name, const QByteArray &value)
        : name_(name), previous_(qgetenv(name)), wasSet_(qEnvironmentVariableIsSet(name))
    {
        qputenv(name, value);
    }
    ~Environment()
    {
        if (wasSet_)
            qputenv(name_, previous_);
        else
            qunsetenv(name_);
    }

private:
    const char *name_;
    QByteArray previous_;
    bool wasSet_;
};

inline qint64 readPid(const QString &path)
{
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? file.readAll().trimmed().toLongLong() : 0;
}

inline bool processExists(qint64 pid)
{
#ifdef Q_OS_UNIX
    return pid > 0 && (::kill(static_cast<pid_t>(pid), 0) == 0 || errno != ESRCH);
#elif defined(Q_OS_WIN)
    if (pid <= 0)
        return false;
    const auto process = OpenProcess(SYNCHRONIZE, FALSE, static_cast<DWORD>(pid));
    if (!process)
        return GetLastError() == ERROR_ACCESS_DENIED;
    const bool running = WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
    CloseHandle(process);
    return running;
#else
    Q_UNUSED(pid);
    return false;
#endif
}

} // namespace test
