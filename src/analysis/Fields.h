#pragma once

#include "analysis/Packet.h"

#include <QStringList>
#include <optional>

namespace agp {

QStringList fieldNames();
QStringList decodeArguments(const QString &path);
std::optional<Packet> parseFields(const QByteArray &line);

} // namespace agp
