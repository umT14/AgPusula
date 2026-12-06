#include "model/PacketTableModel.h"

#include <algorithm>

namespace agp {

PacketTableModel::PacketTableModel(QObject *parent) : QAbstractTableModel(parent) {}

int PacketTableModel::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : static_cast<int>(packets_.size());
}

int PacketTableModel::columnCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : ColumnCount;
}

QVariant PacketTableModel::data(const QModelIndex &index, int role) const
{
    if (!index.isValid() || index.row() >= rowCount())
        return {};
    if (role == Qt::TextAlignmentRole && index.column() == Length)
        return static_cast<int>(Qt::AlignRight | Qt::AlignVCenter);
    if (role != Qt::DisplayRole)
        return {};

    const auto &entry = packet(index.row());
    switch (index.column()) {
    case Time: return timeLabel(entry.epochNanoseconds);
    case Source: return entry.source;
    case Destination: return entry.destination;
    case Label: return protocolLabel(entry.primary);
    case Length: return QString::number(entry.length);
    case Description: return entry.description;
    }
    return {};
}

QVariant PacketTableModel::headerData(int section, Qt::Orientation orientation, int role) const
{
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole)
        return {};
    switch (section) {
    case Time: return tr("Zaman");
    case Source: return tr("Kaynak");
    case Destination: return tr("Hedef");
    case Label: return tr("Protokol");
    case Length: return tr("Uzunluk");
    case Description: return tr("Açıklama");
    }
    return {};
}

const Packet &PacketTableModel::packet(int row) const
{
    return packets_.at(row);
}

int PacketTableModel::rowForFrame(quint64 frame) const
{
    const auto found = std::lower_bound(packets_.cbegin(), packets_.cend(), frame,
        [](const Packet &packet, quint64 value) { return packet.frame < value; });
    return found != packets_.cend() && found->frame == frame
        ? static_cast<int>(found - packets_.cbegin()) : -1;
}

void PacketTableModel::append(QList<Packet> packets)
{
    if (packets.isEmpty())
        return;
    if (packets.size() > Limit)
        packets.remove(0, packets.size() - Limit);
    const int remove = std::max(0, rowCount() + static_cast<int>(packets.size()) - Limit);
    if (remove) {
        beginRemoveRows({}, 0, remove - 1);
        packets_.remove(0, remove);
        endRemoveRows();
    }
    beginInsertRows({}, rowCount(), rowCount() + static_cast<int>(packets.size()) - 1);
    packets_.append(std::move(packets));
    endInsertRows();
}

void PacketTableModel::clear()
{
    beginResetModel();
    packets_.clear();
    endResetModel();
}

void PacketTableModel::expireBefore(quint64 rotation)
{
    const auto first = std::lower_bound(packets_.cbegin(), packets_.cend(), rotation,
        [](const Packet &packet, quint64 value) { return packet.rotation < value; });
    const auto count = first - packets_.cbegin();
    if (count) {
        beginRemoveRows({}, 0, static_cast<int>(count) - 1);
        packets_.remove(0, count);
        endRemoveRows();
    }
}

} // namespace agp
