#include "model/PacketFilter.h"

#include "model/PacketTableModel.h"

namespace agp {

PacketFilter::PacketFilter(QObject *parent) : QSortFilterProxyModel(parent) {}

void PacketFilter::setPreset(Preset preset)
{
    preset_ = preset;
    invalidate();
}

void PacketFilter::setProtocol(std::optional<Protocol> protocol)
{
    protocol_ = protocol;
    invalidate();
}

void PacketFilter::setSearch(const QString &search)
{
    search_ = search.trimmed();
    invalidate();
}

bool PacketFilter::filterAcceptsRow(int sourceRow, const QModelIndex &) const
{
    const auto &packet = static_cast<const PacketTableModel *>(sourceModel())->packet(sourceRow);
    if (preset_ == Preset::Dns && !packet.protocols.testFlag(Protocol::Dns))
        return false;
    if (preset_ == Preset::Web && !(packet.protocols & (Protocol::Http | Protocol::Tls)))
        return false;
    if (protocol_ && packet.primary != *protocol_ && !packet.protocols.testFlag(*protocol_))
        return false;
    if (search_.isEmpty() || packet.source.contains(search_, Qt::CaseInsensitive)
        || packet.destination.contains(search_, Qt::CaseInsensitive))
        return true;
    for (const auto protocol : {Protocol::Dns, Protocol::Http, Protocol::Tls, Protocol::Icmp,
                                Protocol::Tcp, Protocol::Udp, Protocol::Other}) {
        if ((packet.primary == protocol || packet.protocols.testFlag(protocol))
            && protocolLabel(protocol).contains(search_, Qt::CaseInsensitive))
            return true;
    }
    return false;
}

} // namespace agp
