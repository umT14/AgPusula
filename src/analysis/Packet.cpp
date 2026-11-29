#include "analysis/Packet.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QLocale>

namespace agp {

QString protocolLabel(Protocol protocol)
{
    switch (protocol) {
    case Protocol::Dns: return QStringLiteral("DNS");
    case Protocol::Http: return QStringLiteral("HTTP");
    case Protocol::Tls: return QStringLiteral("TLS");
    case Protocol::Icmp: return QStringLiteral("ICMP");
    case Protocol::Tcp: return QStringLiteral("TCP");
    case Protocol::Udp: return QStringLiteral("UDP");
    case Protocol::Other: return QCoreApplication::translate("Packet", "Diğer");
    }
    return {};
}

QString timeLabel(qint64 epochNanoseconds)
{
    const qint64 milliseconds = epochNanoseconds / 1000000
        - (epochNanoseconds % 1000000 < 0 ? 1 : 0);
    return QLocale(QLocale::Turkish, QLocale::Turkey)
        .toString(QDateTime::fromMSecsSinceEpoch(milliseconds), QStringLiteral("dd.MM.yyyy HH:mm:ss.zzz"));
}

} // namespace agp
