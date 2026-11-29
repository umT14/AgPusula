#pragma once

#include "analysis/Fields.h"

#include <QHash>
#include <QList>
#include <QMap>

namespace agp {

struct Evidence {
    quint64 frame;
    qint64 time;
};

struct DnsFinding {
    Evidence query;
    QString description;
    quint64 attempts;
};

struct TcpFinding {
    std::optional<quint32> stream;
    quint64 count = 0;
    QList<Evidence> frames;
};

enum class DnsCoverage { Complete, Incomplete, Ambiguous, Limit };

struct Findings {
    DnsCoverage dnsCoverage = DnsCoverage::Incomplete;
    QList<DnsFinding> dns;
    QList<TcpFinding> tcp;
};

class Rules final {
public:
    static constexpr int PendingLimit = 4096;

    void consume(const DecodedFrame &frame);
    Findings finish(bool complete);

private:
    struct Flow {
        QString client;
        QString server;
        quint16 clientPort;
        quint16 serverPort;
        quint16 transaction;
        std::optional<quint32> stream;

        bool operator==(const Flow &other) const;
    };

    struct Key {
        Flow flow;
        QByteArray question;
        quint16 type;
        quint16 queryClass;

        bool operator==(const Key &other) const;
        friend size_t qHash(const Key &key, size_t seed)
        {
            const auto &flow = key.flow;
            return qHashMulti(seed, flow.client, flow.server, flow.clientPort, flow.serverPort,
                              flow.transaction, flow.stream.has_value(), flow.stream.value_or(0),
                              key.question, key.type, key.queryClass);
        }
    };

    struct Pending {
        DnsFinding finding;
        quint64 latest;
    };

    void trackDns(const DecodedFrame &frame);
    void clearDns(DnsCoverage coverage);
    void pairReply(const Key &key, quint64 responseTo);
    void match(const Key &key);
    void trackTcp(const DecodedFrame &frame);

    QHash<Key, Pending> pending_;
    QHash<quint64, Key> byFrame_;
    QMap<quint32, TcpFinding> tcp_;
    TcpFinding otherTcp_;
    DnsCoverage coverage_ = DnsCoverage::Complete;
};

} // namespace agp
