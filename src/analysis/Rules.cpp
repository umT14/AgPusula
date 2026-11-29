#include "analysis/Rules.h"

#include <algorithm>
#include <tuple>

namespace agp {

bool Rules::Flow::operator==(const Flow &other) const
{
    return std::tie(client, server, clientPort, serverPort, transaction, stream)
        == std::tie(other.client, other.server, other.clientPort, other.serverPort,
                    other.transaction, other.stream);
}

bool Rules::Key::operator==(const Key &other) const
{
    return flow == other.flow && question == other.question && type == other.type
        && queryClass == other.queryClass;
}

void Rules::consume(const DecodedFrame &frame)
{
    if (coverage_ == DnsCoverage::Complete) {
        if (frame.ambiguousDns)
            clearDns(DnsCoverage::Ambiguous);
        else if (frame.dns)
            trackDns(frame);
    }
    if (frame.retransmission)
        trackTcp(frame);
}

void Rules::trackDns(const DecodedFrame &frame)
{
    const auto &packet = frame.packet;
    const auto &dns = *frame.dns;
    const auto stream = packet.protocols.testFlag(Protocol::Tcp) ? frame.tcpStream : std::nullopt;
    const quint64 number = packet.frame;
    const Flow flow{dns.response ? packet.destination : packet.source,
                    dns.response ? packet.source : packet.destination,
                    dns.response ? packet.destinationPort : packet.sourcePort,
                    dns.response ? packet.sourcePort : packet.destinationPort,
                    dns.transaction, stream};
    const Key key{flow, dns.question, dns.type, dns.queryClass};
    if (dns.response) {
        pairReply(key, dns.responseTo);
        return;
    }
    auto existing = pending_.find(key);
    if (existing != pending_.end()) {
        ++existing->finding.attempts;
        if (existing->latest != existing->finding.query.frame)
            byFrame_.remove(existing->latest);
        existing->latest = number;
    } else {
        if (pending_.size() == PendingLimit) {
            clearDns(DnsCoverage::Limit);
            return;
        }
        pending_.insert(key, {{{number, packet.epochNanoseconds}, packet.description, 1}, number});
    }
    byFrame_.insert(number, key);
}

void Rules::pairReply(const Key &key, quint64 responseTo)
{
    const auto reference = byFrame_.constFind(responseTo);
    if (key.question.isEmpty()) {
        int candidates = 0;
        for (auto it = pending_.cbegin(); it != pending_.cend(); ++it) {
            if (it.key().flow == key.flow && ++candidates > 1)
                break;
        }
        if (candidates == 1 && reference != byFrame_.cend() && reference->flow == key.flow)
            match(*reference);
        else if (candidates)
            clearDns(DnsCoverage::Ambiguous);
        return;
    }
    if (reference != byFrame_.cend() && *reference == key) {
        match(*reference);
        return;
    }
    const auto target = pending_.constFind(key);
    if (target == pending_.cend())
        return;
    if (responseTo && responseTo < target->finding.query.frame && reference == byFrame_.cend())
        clearDns(DnsCoverage::Ambiguous);
    else
        match(key);
}

void Rules::match(const Key &key)
{
    const auto pending = pending_.find(key);
    byFrame_.remove(pending->finding.query.frame);
    byFrame_.remove(pending->latest);
    pending_.erase(pending);
}

void Rules::clearDns(DnsCoverage coverage)
{
    coverage_ = coverage;
    pending_.clear();
    byFrame_.clear();
}

void Rules::trackTcp(const DecodedFrame &frame)
{
    constexpr int streamLimit = 128;
    constexpr int evidenceLimit = 8;
    TcpFinding *finding = &otherTcp_;
    if (frame.tcpStream) {
        auto existing = tcp_.find(*frame.tcpStream);
        if (existing != tcp_.end())
            finding = &existing.value();
        else if (tcp_.size() < streamLimit)
            finding = &tcp_.insert(*frame.tcpStream, {*frame.tcpStream, 0, {}}).value();
    }
    ++finding->count;
    if (finding->frames.size() < evidenceLimit)
        finding->frames.append({frame.packet.frame, frame.packet.epochNanoseconds});
}

Findings Rules::finish(bool complete)
{
    Findings report;
    report.dnsCoverage = complete ? coverage_ : DnsCoverage::Incomplete;
    if (report.dnsCoverage == DnsCoverage::Complete) {
        report.dns.reserve(pending_.size());
        for (const auto &pending : std::as_const(pending_))
            report.dns.append(pending.finding);
        std::sort(report.dns.begin(), report.dns.end(), [](const DnsFinding &a, const DnsFinding &b) {
            return a.query.frame < b.query.frame;
        });
    }
    report.tcp = tcp_.values();
    if (otherTcp_.count)
        report.tcp.append(otherTcp_);
    return report;
}

} // namespace agp
