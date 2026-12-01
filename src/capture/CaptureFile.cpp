#include "capture/CaptureFile.h"

#include <QFileInfo>
#include <QtEndian>
#include <algorithm>
#include <limits>

namespace agp {
namespace {

constexpr qsizetype maxPacket = 16 * 1024 * 1024;
constexpr quint64 nanosPerSecond = 1000000000;
constexpr quint32 sectionHeader = 0x0a0d0d0a;
constexpr quint32 interfaceDescription = 1;
constexpr quint32 packetBlock = 2;
constexpr quint32 simplePacket = 3;
constexpr quint32 enhancedPacket = 6;

quint64 paddedLength(quint32 length)
{
    return (static_cast<quint64>(length) + 3) & ~quint64(3);
}

qint64 signedNumber(quint64 value)
{
    const auto max = static_cast<quint64>(std::numeric_limits<qint64>::max());
    return value <= max ? static_cast<qint64>(value)
                        : -1 - static_cast<qint64>(std::numeric_limits<quint64>::max() - value);
}

std::optional<qint64> epochTime(quint64 seconds, quint64 fraction, qint64 offset)
{
    constexpr auto minimum = std::numeric_limits<qint64>::min();
    constexpr auto maximum = std::numeric_limits<qint64>::max();
    if (offset >= 0 && seconds > static_cast<quint64>(maximum - offset))
        return {};
    if (offset < 0 && seconds > static_cast<quint64>(maximum) + (quint64(0) - quint64(offset)))
        return {};
    const auto whole = signedNumber(seconds + static_cast<quint64>(offset));
    const auto signedFraction = static_cast<qint64>(fraction);
    constexpr auto scale = static_cast<qint64>(nanosPerSecond);
    if (whole >= 0) {
        if (whole > (maximum - signedFraction) / scale)
            return {};
        return whole * scale + signedFraction;
    }
    if (whole < minimum / scale - 1)
        return {};
    const auto previous = (whole + 1) * scale;
    return previous < minimum + scale - signedFraction
        ? std::nullopt : std::optional<qint64>(previous - (scale - signedFraction));
}

quint64 binaryFraction(quint64 ticks, unsigned shift)
{
    // Multiply into two 64-bit limbs so the conversion is exact on MSVC too.
    const auto lower = (ticks & 0xffffffffu) * nanosPerSecond;
    const auto upper = (ticks >> 32) * nanosPerSecond;
    const auto low = lower + (upper << 32);
    const auto high = (upper >> 32) + (low < lower);
    if (shift >= 64)
        return high >> (shift - 64);
    return shift ? (high << (64 - shift)) | (low >> shift) : 0;
}

std::optional<qint64> packetTime(quint64 ticks, quint8 resolution, qint64 offset)
{
    if (resolution & 0x80) {
        const unsigned exponent = resolution & 0x7f;
        const auto seconds = exponent < 64 ? ticks >> exponent : 0;
        const auto rest = exponent < 64 ? ticks - (seconds << exponent) : ticks;
        return epochTime(seconds, binaryFraction(rest, exponent), offset);
    }
    unsigned exponent = resolution;
    while (exponent > 9 && ticks) {
        ticks /= 10;
        --exponent;
    }
    quint64 divisor = 1;
    for (unsigned place = 0; place < std::min(exponent, 9u); ++place)
        divisor *= 10;
    return epochTime(ticks / divisor, (ticks % divisor) * (nanosPerSecond / divisor), offset);
}

template<typename T>
void appendLittle(QByteArray &output, T value)
{
    char data[sizeof(T)];
    qToLittleEndian(value, data);
    output.append(data, sizeof(data));
}

} // namespace

quint16 CaptureFileReader::number16(const char *data) const
{
    return little_ ? qFromLittleEndian<quint16>(data) : qFromBigEndian<quint16>(data);
}

quint32 CaptureFileReader::number32(const char *data) const
{
    return little_ ? qFromLittleEndian<quint32>(data) : qFromBigEndian<quint32>(data);
}

quint64 CaptureFileReader::number64(const char *data) const
{
    return little_ ? qFromLittleEndian<quint64>(data) : qFromBigEndian<quint64>(data);
}

CaptureRead CaptureFileReader::open(const QString &path)
{
    file_.close();
    file_.setFileName(path);
    interfaces_.clear();
    section_ = false;
    if (!QFileInfo(path).isFile() || !file_.open(QIODevice::ReadOnly))
        return CaptureRead::OpenFailed;
    size_ = file_.size();
    const auto magic = file_.read(4);
    if (magic.size() != 4)
        return CaptureRead::Invalid;

    const auto bytes = qFromBigEndian<quint32>(magic.constData());
    pcapng_ = bytes == sectionHeader;
    if (pcapng_)
        return file_.seek(0) ? CaptureRead::Ready : CaptureRead::OpenFailed;

    little_ = bytes == 0xd4c3b2a1 || bytes == 0x4d3cb2a1;
    nanosecondPcap_ = bytes == 0xa1b23c4d || bytes == 0x4d3cb2a1;
    if (!little_ && !nanosecondPcap_ && bytes != 0xa1b2c3d4)
        return CaptureRead::Invalid;
    const auto header = file_.read(20);
    if (header.size() != 20)
        return CaptureRead::Damaged;
    if (number16(header.constData()) != 2 || number16(header.constData() + 2) != 4)
        return CaptureRead::Invalid;
    pcapSnapshot_ = number32(header.constData() + 12);
    pcapLinkType_ = static_cast<quint16>(number32(header.constData() + 16));
    return CaptureRead::Ready;
}

CaptureRead CaptureFileReader::next(RawFrame &frame)
{
    if (file_.pos() == size_)
        return pcapng_ && !section_ ? CaptureRead::Damaged : CaptureRead::End;
    return pcapng_ ? nextPcapng(frame) : nextPcap(frame);
}

CaptureRead CaptureFileReader::nextPcap(RawFrame &frame)
{
    const auto header = file_.read(16);
    if (header.size() != 16)
        return CaptureRead::Damaged;
    const auto seconds = number32(header.constData());
    const auto fraction = number32(header.constData() + 4);
    const auto captured = number32(header.constData() + 8);
    const auto wire = number32(header.constData() + 12);
    if (captured > maxPacket || captured > wire || (pcapSnapshot_ && captured > pcapSnapshot_)
        || captured > size_ - file_.pos() || fraction >= (nanosecondPcap_ ? nanosPerSecond : 1000000))
        return CaptureRead::Damaged;
    auto payload = file_.read(captured);
    if (payload.size() != captured)
        return CaptureRead::Damaged;
    const auto time = epochTime(seconds, quint64(fraction) * (nanosecondPcap_ ? 1 : 1000), 0);
    if (!time)
        return CaptureRead::Damaged;
    frame = {std::move(payload), time, wire, pcapLinkType_};
    return CaptureRead::Frame;
}

CaptureRead CaptureFileReader::nextPcapng(RawFrame &frame)
{
    while (file_.pos() < size_) {
        const auto start = file_.pos();
        const auto header = file_.read(8);
        if (header.size() != 8)
            return CaptureRead::Damaged;
        const bool isSection = qFromBigEndian<quint32>(header.constData()) == sectionHeader;
        if (isSection) {
            const auto magic = file_.read(4);
            if (magic.size() != 4)
                return CaptureRead::Damaged;
            const auto order = qFromBigEndian<quint32>(magic.constData());
            if (order != 0x1a2b3c4d && order != 0x4d3c2b1a)
                return CaptureRead::Damaged;
            little_ = order == 0x4d3c2b1a;
        } else if (!section_) {
            return CaptureRead::Damaged;
        }
        const auto type = number32(header.constData());
        const auto length = number32(header.constData() + 4);
        if (length < 12 || length % 4 || length > size_ - start)
            return CaptureRead::Damaged;
        const auto end = start + length - 4;
        const bool packet = type == enhancedPacket || type == simplePacket || type == packetBlock;
        if (isSection) {
            if (length < 28)
                return CaptureRead::Damaged;
            const auto version = file_.read(4);
            if (version.size() != 4 || number16(version.constData()) != 1)
                return CaptureRead::Invalid;
            section_ = true;
            interfaces_.clear();
        } else if (type == interfaceDescription) {
            if (!readInterface(end))
                return CaptureRead::Damaged;
        } else if (packet && !readPacket(type, end, frame)) {
            return CaptureRead::Damaged;
        }
        if (!file_.seek(end))
            return CaptureRead::Damaged;
        const auto tail = file_.read(4);
        if (tail.size() != 4 || number32(tail.constData()) != length)
            return CaptureRead::Damaged;
        if (packet)
            return CaptureRead::Frame;
    }
    return CaptureRead::End;
}

bool CaptureFileReader::readInterface(qint64 end)
{
    if (end - file_.pos() < 8 || interfaces_.size() >= 65536)
        return false;
    const auto data = file_.read(8);
    if (data.size() != 8)
        return false;
    InterfaceFormat interface{number16(data.constData()), number32(data.constData() + 4)};
    while (file_.pos() < end) {
        const auto option = file_.read(4);
        if (option.size() != 4)
            return false;
        const auto type = number16(option.constData());
        const auto length = number16(option.constData() + 2);
        const auto padded = paddedLength(length);
        if (file_.pos() > end || padded > static_cast<quint64>(end - file_.pos()))
            return false;
        if (!type) {
            if (length)
                return false;
            break;
        }
        const auto next = file_.pos() + static_cast<qint64>(padded);
        if (type == 9 && length == 1) {
            const auto value = file_.read(1);
            if (value.size() != 1)
                return false;
            interface.resolution = static_cast<quint8>(value.at(0));
        } else if (type == 14 && length == 8) {
            const auto value = file_.read(8);
            if (value.size() != 8)
                return false;
            interface.offset = signedNumber(number64(value.constData()));
        }
        if (!file_.seek(next))
            return false;
    }
    interfaces_.append(interface);
    return true;
}

bool CaptureFileReader::readPacket(quint32 type, qint64 end, RawFrame &frame)
{
    const bool simple = type == simplePacket;
    const int headerLength = simple ? 4 : 20;
    if (end - file_.pos() < headerLength)
        return false;
    const auto header = file_.read(headerLength);
    if (header.size() != headerLength)
        return false;
    const char *data = header.constData();
    const quint32 id = simple ? 0 : type == packetBlock ? number16(data) : number32(data);
    if (id >= static_cast<quint32>(interfaces_.size()))
        return false;
    const auto &interface = interfaces_.at(id);
    const auto wire = number32(data + (simple ? 0 : 16));
    const auto captured = simple ? std::min(wire, interface.snapshot ? interface.snapshot : wire)
                                 : number32(data + 12);
    if (captured > maxPacket || captured > wire || (interface.snapshot && captured > interface.snapshot)
        || paddedLength(captured) > static_cast<quint64>(end - file_.pos()))
        return false;
    std::optional<qint64> time;
    if (!simple) {
        const auto ticks = (quint64(number32(data + 4)) << 32) | number32(data + 8);
        time = packetTime(ticks, interface.resolution, interface.offset);
        if (!time)
            return false;
    }
    auto payload = file_.read(captured);
    if (payload.size() != captured)
        return false;
    frame = {std::move(payload), time, wire, interface.linkType};
    return true;
}

PcapngWriter::PcapngWriter(QIODevice &output, quint32 snapshot)
    : output_(output), snapshot_(snapshot)
{
}

bool PcapngWriter::begin()
{
    interfaces_.clear();
    QByteArray section;
    appendLittle(section, quint32(0x1a2b3c4d));
    appendLittle(section, quint16(1));
    appendLittle(section, quint16(0));
    appendLittle(section, std::numeric_limits<quint64>::max());
    return writeBlock(sectionHeader, section);
}

bool PcapngWriter::append(const RawFrame &frame)
{
    const auto captured = frame.bytes.size();
    if (captured > maxPacket || captured > snapshot_ || captured > frame.wireLength)
        return false;
    const bool negative = frame.time.value_or(0) < 0;
    constexpr qint64 negativeOffset = -9223372037LL;
    const auto key = quint32(frame.linkType) | (negative ? 1u << 16 : 0);
    auto id = interfaces_.constFind(key);
    if (id == interfaces_.cend()) {
        QByteArray interface;
        appendLittle(interface, frame.linkType);
        appendLittle(interface, quint16(0));
        appendLittle(interface, snapshot_);
        appendLittle(interface, quint16(9));
        appendLittle(interface, quint16(1));
        appendLittle(interface, quint32(9));
        if (negative) {
            appendLittle(interface, quint16(14));
            appendLittle(interface, quint16(8));
            appendLittle(interface, static_cast<quint64>(negativeOffset));
        }
        appendLittle(interface, quint32(0));
        if (!writeBlock(interfaceDescription, interface))
            return false;
        const auto next = static_cast<quint32>(interfaces_.size());
        id = interfaces_.insert(key, next);
    }
    QByteArray packet;
    if (frame.time) {
        const auto ticks = quint64(*frame.time) - (negative ? quint64(negativeOffset) * nanosPerSecond : 0);
        appendLittle(packet, id.value());
        appendLittle(packet, static_cast<quint32>(ticks >> 32));
        appendLittle(packet, static_cast<quint32>(ticks));
        appendLittle(packet, static_cast<quint32>(captured));
    } else if (id.value() != 0 || captured != std::min(frame.wireLength, snapshot_)) {
        return false;
    }
    appendLittle(packet, frame.wireLength);
    packet.append(frame.bytes);
    packet.append(QByteArray((4 - packet.size() % 4) % 4, '\0'));
    return writeBlock(frame.time ? enhancedPacket : simplePacket, packet);
}

bool PcapngWriter::writeBlock(quint32 type, const QByteArray &payload)
{
    const auto size = static_cast<quint32>(payload.size() + 12);
    QByteArray block;
    block.reserve(size);
    appendLittle(block, type);
    appendLittle(block, size);
    block.append(payload);
    appendLittle(block, size);
    return output_.write(block) == block.size();
}

} // namespace agp
