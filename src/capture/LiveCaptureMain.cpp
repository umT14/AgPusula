#include "capture/CaptureFile.h"
#include "capture/CaptureProtocol.h"
#include "capture/Segments.h"

#include <QCommandLineParser>
#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStorageInfo>
#include <QThread>
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <limits>
#include <memory>
#ifdef Q_OS_WIN
#include <winsock2.h>
#include <QtCore/qt_windows.h>
#else
#include <netinet/in.h>
#include <poll.h>
#include <unistd.h>
#endif
#include <pcap.h>

namespace {

using namespace agp;
constexpr quint32 snapshot = 65535;

void output(FILE *stream, const QByteArray &line)
{
    std::fwrite(line.constData(), 1, line.size(), stream);
    std::fflush(stream);
}

CaptureExit failure(CaptureExit code, const QString &message, const char *detail = nullptr)
{
    auto text = message;
    if (detail && *detail)
        text += QStringLiteral(" (%1)").arg(QString::fromLocal8Bit(detail).simplified());
    output(stderr, text.toUtf8() + '\n');
    return code;
}

bool denied(int error)
{
    return error == EACCES || error == EPERM;
}

bool parentStopped()
{
#ifdef Q_OS_WIN
    const auto input = GetStdHandle(STD_INPUT_HANDLE);
    if (GetFileType(input) != FILE_TYPE_PIPE)
        return false;
    DWORD available = 0;
    return !PeekNamedPipe(input, nullptr, 0, nullptr, &available, nullptr) || available;
#else
    pollfd input{STDIN_FILENO, POLLIN, 0};
    return ::poll(&input, 1, 0) > 0;
#endif
}

// On Windows the file workflow also works when the optional capture driver is absent.
struct PcapApi {
#define PCAP_FUNCTIONS(X) \
    X(pcap_findalldevs) X(pcap_freealldevs) X(pcap_create) X(pcap_close) X(pcap_set_snaplen) \
    X(pcap_set_timeout) X(pcap_set_immediate_mode) X(pcap_activate) X(pcap_setnonblock) X(pcap_geterr) \
    X(pcap_datalink) X(pcap_compile) X(pcap_setfilter) X(pcap_freecode) X(pcap_next_ex) X(pcap_stats)
#ifdef Q_OS_WIN
#define DECLARE(name) decltype(&::name) name = nullptr;
    PCAP_FUNCTIONS(DECLARE)
#undef DECLARE
    HMODULE module = nullptr;

    ~PcapApi() { if (module) FreeLibrary(module); }

    bool load()
    {
        wchar_t system[MAX_PATH]{};
        const auto length = GetSystemDirectoryW(system, MAX_PATH);
        if (!length || length >= MAX_PATH)
            return false;
        const auto path = QString::fromWCharArray(system, length) + QStringLiteral("\\Npcap\\wpcap.dll");
        module = LoadLibraryExW(reinterpret_cast<const wchar_t *>(path.utf16()), nullptr,
                                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!module)
            return false;
#define RESOLVE(name) name = reinterpret_cast<decltype(name)>(GetProcAddress(module, #name)); if (!name) return false;
        PCAP_FUNCTIONS(RESOLVE)
#undef RESOLVE
        return true;
    }
#else
#define DECLARE(name) decltype(&::name) name = &::name;
    PCAP_FUNCTIONS(DECLARE)
#undef DECLARE
    bool load() const { return true; }
#endif
#undef PCAP_FUNCTIONS
};

CaptureExit listInterfaces(const PcapApi &api)
{
    char error[PCAP_ERRBUF_SIZE]{};
    pcap_if_t *devices = nullptr;
    errno = 0;
    if (api.pcap_findalldevs(&devices, error) != 0)
        return failure(denied(errno) ? CaptureExit::Permission : CaptureExit::Failed,
                       QStringLiteral("Yerel arayüzler listelenemedi."), error);
    const std::unique_ptr<pcap_if_t, decltype(api.pcap_freealldevs)> owner(devices, api.pcap_freealldevs);
    QJsonArray interfaces;
    for (auto *device = devices; device; device = device->next) {
        QJsonArray addresses;
        for (auto *item = device->addresses; item; item = item->next) {
            if (item->addr && (item->addr->sa_family == AF_INET || item->addr->sa_family == AF_INET6))
                addresses.append(QHostAddress(item->addr).toString());
        }
        interfaces.append(QJsonObject{{QStringLiteral("id"), QString::fromLocal8Bit(device->name)},
            {QStringLiteral("name"), QString::fromLocal8Bit(device->description ? device->description : "")},
            {QStringLiteral("addresses"), addresses}, {QStringLiteral("loopback"), bool(device->flags & PCAP_IF_LOOPBACK)}});
    }
    output(stdout, QJsonDocument(interfaces).toJson(QJsonDocument::Compact) + '\n');
    return CaptureExit::Success;
}

CaptureExit fileError(QFileDevice &file)
{
#ifdef Q_OS_UNIX
    if (errno == ENOSPC || errno == EDQUOT)
        return CaptureExit::DiskFull;
#endif
    const QStorageInfo storage(QFileInfo(file.fileName()).absolutePath());
    return file.error() == QFileDevice::ResourceError || (storage.isValid()
        && storage.bytesAvailable() >= 0 && storage.bytesAvailable() < SegmentByteLimit)
        ? CaptureExit::DiskFull : CaptureExit::Directory;
}

class RingWriter final {
public:
    RingWriter(QDir directory, int seconds, int kilobytes, int files)
        : directory_(std::move(directory)), duration_(qint64(seconds) * 1000),
          targetBytes_(kilobytes * 1000), limit_(files), writer_(file_, snapshot)
    {
    }

    CaptureExit append(const RawFrame &frame)
    {
        // An enhanced packet header, padding and a possible new interface description.
        constexpr qint64 blockOverhead = 32 + 3 + 44;
        const auto nextBytes = file_.pos() + frame.bytes.size() + blockOverhead;
        if (file_.isOpen() && framesInFile_ && (file_.pos() >= targetBytes_ || nextBytes > SegmentByteLimit)) {
            const auto result = finish();
            if (result != CaptureExit::Success)
                return result;
        }
        if (!file_.isOpen()) {
            const auto result = openPart();
            if (result != CaptureExit::Success)
                return result;
        }
        if (frame.bytes.size() > snapshot || file_.pos() + frame.bytes.size() + blockOverhead > SegmentByteLimit)
            return CaptureExit::Failed;
        if (!writer_.append(frame))
            return file_.error() == QFileDevice::NoError ? CaptureExit::Failed : fileError(file_);
        if (!framesInFile_)
            age_.start();
        ++framesInFile_;
        ++totalFrames_;
        return CaptureExit::Success;
    }

    CaptureExit tick()
    {
        if (!rotation_)
            return openPart();
        if (!file_.isOpen())
            return CaptureExit::Success;
        if (framesInFile_ && age_.hasExpired(duration_))
            return finish();
        if (!reported_.hasExpired(200))
            return CaptureExit::Success;
        if (!file_.flush())
            return fileError(file_);
        report();
        return CaptureExit::Success;
    }

    CaptureExit finish()
    {
        if (!file_.isOpen())
            return CaptureExit::Success;
        if (!file_.flush())
            return fileError(file_);
        report();
        const auto size = file_.size();
        file_.close();
        if (file_.error() != QFileDevice::NoError)
            return fileError(file_);
        closed_.append({file_.fileName(), size});
        closedBytes_ += size;
        output(stdout, file_.fileName().toUtf8() + '\n');
        return CaptureExit::Success;
    }

private:
    void report()
    {
        const auto size = file_.size();
        peakBytes_ = std::max(peakBytes_, closedBytes_ + size);
        peakPart_ = std::max(peakPart_, size);
        peakFiles_ = std::max(peakFiles_, static_cast<int>(closed_.size()) + 1);
        output(stderr, "Peak: " + QByteArray::number(peakFiles_) + ' ' + QByteArray::number(peakBytes_)
                           + ' ' + QByteArray::number(peakPart_) + '\n');
        output(stderr, "Packets: " + QByteArray::number(totalFrames_) + '\n');
        reported_.start();
    }

    CaptureExit openPart()
    {
        if (closed_.size() >= limit_) {
            const auto part = closed_.takeFirst();
            if (!QFile::remove(part.path))
                return CaptureExit::Directory;
            closedBytes_ -= part.size;
        }
        const auto name = QStringLiteral("yakalama_%1_%2.pcapng").arg(++rotation_, 12, 10, QLatin1Char('0'))
            .arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMddHHmmss")));
        file_.setFileName(directory_.filePath(name));
        if (!file_.open(QIODevice::WriteOnly | QIODevice::NewOnly) || !writer_.begin() || !file_.flush())
            return fileError(file_);
        framesInFile_ = 0;
        output(stderr, "File: " + file_.fileName().toUtf8() + '\n');
        report();
        return CaptureExit::Success;
    }

    struct Part { QString path; qint64 size; };
    QDir directory_;
    qint64 duration_;
    qint64 targetBytes_;
    int limit_;
    QFile file_;
    PcapngWriter writer_;
    QElapsedTimer age_;
    QElapsedTimer reported_;
    QList<Part> closed_;
    quint64 rotation_ = 0;
    quint64 framesInFile_ = 0;
    quint64 totalFrames_ = 0;
    qint64 closedBytes_ = 0;
    qint64 peakBytes_ = 0;
    qint64 peakPart_ = 0;
    int peakFiles_ = 0;
};

CaptureExit replay(RingWriter &ring, const QString &path, int interval)
{
    CaptureFileReader source;
    if (source.open(path) != CaptureRead::Ready)
        return CaptureExit::Failed;
    QElapsedTimer clock;
    clock.start();
    qint64 next = 0;
    while (!parentStopped()) {
        if (const auto result = ring.tick(); result != CaptureExit::Success)
            return result;
        if (clock.elapsed() < next) {
            QThread::msleep(static_cast<unsigned long>(std::clamp<qint64>(next - clock.elapsed(), 1, 10)));
            continue;
        }
        for (int i = 0; i < (interval ? 1 : 64); ++i) {
            RawFrame frame;
            const auto read = source.next(frame);
            if (read == CaptureRead::End)
                return ring.finish();
            if (read != CaptureRead::Frame)
                return CaptureExit::Failed;
            if (const auto result = ring.append(frame); result != CaptureExit::Success)
                return result;
        }
        next += interval;
    }
    return ring.finish();
}

int linkType(int native)
{
    if (native == DLT_RAW)
        return 101;
    if (native == DLT_LOOP)
        return 108;
    return native;
}

using PcapHandle = std::unique_ptr<pcap_t, decltype(&::pcap_close)>;

CaptureExit openInterface(const PcapApi &api, const QString &device, PcapHandle &input)
{
    char error[PCAP_ERRBUF_SIZE]{};
    if (device.isEmpty())
        return failure(CaptureExit::Failed, QStringLiteral("Yakalama için bir arayüz adı belirtin."));
    const auto name = device.toLocal8Bit();
    errno = 0;
    input.reset(api.pcap_create(name.constData(), error));
    if (!input)
        return failure(denied(errno) ? CaptureExit::Permission : CaptureExit::Failed,
                       QStringLiteral("%1 arayüzü hazırlanamadı.").arg(device), error);
    if (api.pcap_set_snaplen(input.get(), snapshot) || api.pcap_set_timeout(input.get(), 100))
        return failure(CaptureExit::Failed, QStringLiteral("Yakalama ayarları uygulanamadı."), api.pcap_geterr(input.get()));
    api.pcap_set_immediate_mode(input.get(), 1);
    errno = 0;
    const auto activated = api.pcap_activate(input.get());
    if (activated < 0) {
        const bool permission = activated == PCAP_ERROR_PERM_DENIED || activated == PCAP_ERROR_PROMISC_PERM_DENIED
            || (activated == PCAP_ERROR && denied(errno));
        return failure(permission ? CaptureExit::Permission : CaptureExit::Failed,
                       QStringLiteral("%1 arayüzü açılamadı.").arg(device), api.pcap_geterr(input.get()));
    }
    if (api.pcap_setnonblock(input.get(), 1, error))
        return failure(CaptureExit::Failed, QStringLiteral("Yakalama arayüzü ayarlanamadı."), error);
    return CaptureExit::Success;
}

CaptureExit capture(const PcapApi &api, RingWriter &ring, const QString &device, const QString &filter)
{
    PcapHandle input(nullptr, api.pcap_close);
    if (const auto result = openInterface(api, device, input); result != CaptureExit::Success)
        return result;
    const int link = linkType(api.pcap_datalink(input.get()));
    if (link < 0 || link > std::numeric_limits<quint16>::max())
        return CaptureExit::Failed;
    if (!filter.isEmpty()) {
        bpf_program program{};
        if (api.pcap_compile(input.get(), &program, filter.toUtf8().constData(), 1, PCAP_NETMASK_UNKNOWN))
            return CaptureExit::Failed;
        const auto applied = api.pcap_setfilter(input.get(), &program);
        api.pcap_freecode(&program);
        if (applied)
            return CaptureExit::Failed;
    }
    QElapsedTimer stats;
    stats.start();
    const auto reportDrops = [&] {
        pcap_stat counters{};
        if (api.pcap_stats(input.get(), &counters) == 0 && (counters.ps_drop || counters.ps_ifdrop))
            output(stderr, "Drops\n");
        stats.restart();
    };
    while (!parentStopped()) {
        if (const auto result = ring.tick(); result != CaptureExit::Success)
            return result;
        bool exhausted = false;
        for (int i = 0; i < 64; ++i) {
            pcap_pkthdr *header = nullptr;
            const u_char *data = nullptr;
            const auto available = api.pcap_next_ex(input.get(), &header, &data);
            if (available < 0)
                return CaptureExit::Failed;
            if (!available) {
                exhausted = true;
                break;
            }
            constexpr qint64 nanos = 1000000000;
            const auto seconds = qint64(header->ts.tv_sec);
            const auto micros = qint64(header->ts.tv_usec);
            if (seconds < 0 || seconds >= std::numeric_limits<qint64>::max() / nanos || micros < 0
                || micros >= 1000000 || header->caplen > snapshot || header->caplen > header->len)
                return CaptureExit::Failed;
            const RawFrame frame{QByteArray(reinterpret_cast<const char *>(data), header->caplen),
                seconds * nanos + micros * 1000, header->len, static_cast<quint16>(link)};
            if (const auto result = ring.append(frame); result != CaptureExit::Success)
                return result;
        }
        if (stats.hasExpired(200))
            reportDrops();
        if (exhausted)
            QThread::msleep(10);
    }
    reportDrops();
    return ring.finish();
}

CaptureExit run(const QStringList &args)
{
    QCommandLineParser parser;
    const QCommandLineOption listing(QStringLiteral("list"));
    const QCommandLineOption check(QStringLiteral("check-interface"), {}, QStringLiteral("arayüz"));
    const QCommandLineOption device(QStringLiteral("interface"), {}, QStringLiteral("arayüz"));
    const QCommandLineOption directory(QStringLiteral("directory"), {}, QStringLiteral("dizin"));
    const QCommandLineOption seconds(QStringLiteral("seconds"), {}, QStringLiteral("saniye"));
    const QCommandLineOption kilobytes(QStringLiteral("kilobytes"), {}, QStringLiteral("kilobayt"));
    const QCommandLineOption files(QStringLiteral("files"), {}, QStringLiteral("bölüm"));
    const QCommandLineOption input(QStringLiteral("input"), {}, QStringLiteral("dosya"));
    const QCommandLineOption interval(QStringLiteral("interval"), {}, QStringLiteral("milisaniye"));
    const QCommandLineOption filter(QStringLiteral("filter"), {}, QStringLiteral("filtre"));
    parser.addOptions({listing, check, device, directory, seconds, kilobytes, files, input, interval, filter});
    if (!parser.parse(args) || !parser.positionalArguments().isEmpty())
        return CaptureExit::Failed;
    PcapApi api;
    if (parser.isSet(listing))
        return api.load() ? listInterfaces(api) : CaptureExit::BackendUnavailable;
    if (parser.isSet(check)) {
        if (!api.load())
            return failure(CaptureExit::BackendUnavailable, QStringLiteral("Npcap sürücüsü yüklenemedi."));
        PcapHandle handle(nullptr, api.pcap_close);
        const auto name = parser.value(check);
        const auto result = openInterface(api, name, handle);
        if (result == CaptureExit::Success)
            output(stdout, QStringLiteral("%1 arayüzünde yakalama izni doğrulandı.\n").arg(name).toUtf8());
        return result;
    }
    const QDir target(parser.value(directory));
    const int duration = parser.value(seconds).toInt();
    const int size = parser.value(kilobytes).toInt();
    const int count = parser.value(files).toInt();
    if (parser.value(directory).isEmpty() || !target.exists() || duration < 1 || size < 1 || size > 900
        || count < 2 || count > SegmentCountLimit)
        return CaptureExit::Directory;
    if (parentStopped())
        return CaptureExit::Success;
    RingWriter ring(target, duration, size, count);
    if (!parser.value(input).isEmpty())
        return replay(ring, parser.value(input), std::max(0, parser.value(interval).toInt()));
    return api.load() ? capture(api, ring, parser.value(device), parser.value(filter)) : CaptureExit::BackendUnavailable;
}

} // namespace

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    return static_cast<int>(run(app.arguments()));
}
