#pragma once

#include "analysis/Packet.h"

#include <QSortFilterProxyModel>
#include <optional>

namespace agp {

class PacketFilter final : public QSortFilterProxyModel {
    Q_OBJECT

public:
    enum class Preset { All, Dns, Web };

    explicit PacketFilter(QObject *parent = nullptr);
    void setPreset(Preset preset);
    void setProtocol(std::optional<Protocol> protocol);
    void setSearch(const QString &search);

protected:
    bool filterAcceptsRow(int sourceRow, const QModelIndex &sourceParent) const override;

private:
    Preset preset_ = Preset::All;
    std::optional<Protocol> protocol_;
    QString search_;
};

} // namespace agp
