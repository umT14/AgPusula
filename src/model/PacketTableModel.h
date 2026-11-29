#pragma once

#include "analysis/Packet.h"

#include <QAbstractTableModel>
#include <QList>

namespace agp {

class PacketTableModel final : public QAbstractTableModel {
    Q_OBJECT

public:
    enum Column { Time, Source, Destination, Label, Length, Description, ColumnCount };
    static constexpr int Limit = 2000;

    explicit PacketTableModel(QObject *parent = nullptr);
    int rowCount(const QModelIndex &parent = {}) const override;
    int columnCount(const QModelIndex &parent = {}) const override;
    QVariant data(const QModelIndex &index, int role = Qt::DisplayRole) const override;
    QVariant headerData(int section, Qt::Orientation orientation, int role) const override;

    const Packet &packet(int row) const;
    int rowForFrame(quint64 frame) const;
    void append(QList<Packet> packets);
    void expireBefore(quint64 rotation);
    void clear();

private:
    QList<Packet> packets_;
};

} // namespace agp
