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

QString timeLabel(const Packet &packet)
{
    return packet.hasTime ? timeLabel(packet.epochNanoseconds) : QStringLiteral("—");
}

QString protocolExplanation(Protocol protocol)
{
    switch (protocol) {
    case Protocol::Dns:
        return QCoreApplication::translate("Packet", "DNS, alan adları hakkında bilgi sorgulamak için kullanılır.");
    case Protocol::Http:
        return QCoreApplication::translate("Packet", "HTTP, bir istemci ile web sunucusu arasında istek ve yanıt taşır.");
    case Protocol::Tls:
        return QCoreApplication::translate("Packet", "TLS, istemci ile sunucu arasındaki iletişimi şifreler.");
    case Protocol::Icmp:
        return QCoreApplication::translate("Packet", "ICMP, IP ağıyla ilgili hata ve tanılama mesajları taşır.");
    case Protocol::Tcp:
        return QCoreApplication::translate("Packet", "TCP, iki uç arasında sıralı bir veri akışı sağlar.");
    case Protocol::Udp:
        return QCoreApplication::translate("Packet", "UDP, bağımsız veri iletileri taşır. Teslimatı uygulama takip edebilir.");
    case Protocol::Other:
        return QCoreApplication::translate("Packet", "Bu çerçeve, tabloda adlandırılan protokollerin dışında sınıflandırıldı.");
    }
    return {};
}

} // namespace agp
