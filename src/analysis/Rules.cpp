#include "analysis/Rules.h"

#include <QCoreApplication>
#include <algorithm>
#include <tuple>

namespace agp {
namespace {

Evidence evidence(const Packet &packet)
{
    return {packet.frame, packet.hasTime ? std::optional(packet.epochNanoseconds) : std::nullopt};
}

} // namespace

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
        else {
            for (const auto &message : frame.dns) {
                trackDns(frame, message);
                if (coverage_ != DnsCoverage::Complete)
                    break;
            }
        }
    }
    if (frame.retransmission)
        trackTcp(frame);
}

void Rules::trackDns(const DecodedFrame &frame, const DnsMessage &dns)
{
    const auto &packet = frame.packet;
    const auto stream = packet.protocols.testFlag(Protocol::Tcp) ? frame.tcpStream : std::nullopt;
    const Flow flow{dns.response ? packet.destination : packet.source,
                    dns.response ? packet.source : packet.destination,
                    dns.response ? packet.destinationPort : packet.sourcePort,
                    dns.response ? packet.sourcePort : packet.destinationPort,
                    dns.transaction, stream};
    const Key key{flow, dns.question, dns.type, dns.queryClass};
    if (dns.response) {
        pairReply(key);
        return;
    }
    auto existing = pending_.find(key);
    if (existing != pending_.end()) {
        ++existing->attempts;
    } else {
        if (pending_.size() == PendingLimit) {
            clearDns(DnsCoverage::Limit);
            return;
        }
        const auto description = QCoreApplication::translate("Packet", "DNS sorgusu · %1")
            .arg(QString::fromLatin1(dns.question));
        pending_.insert(key, {evidence(packet), description, 1});
    }
}

void Rules::pairReply(const Key &key)
{
    if (!key.question.isEmpty()) {
        pending_.remove(key);
        return;
    }
    auto candidate = pending_.end();
    for (auto it = pending_.begin(); it != pending_.end(); ++it) {
        if (!(it.key().flow == key.flow))
            continue;
        if (candidate != pending_.end()) {
            clearDns(DnsCoverage::Ambiguous);
            return;
        }
        candidate = it;
    }
    if (candidate != pending_.end())
        pending_.erase(candidate);
}

void Rules::clearDns(DnsCoverage coverage)
{
    coverage_ = coverage;
    pending_.clear();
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
        finding->frames.append(evidence(frame.packet));
}

Findings Rules::finish(bool complete)
{
    Findings report;
    report.dnsCoverage = complete ? coverage_ : DnsCoverage::Incomplete;
    if (report.dnsCoverage == DnsCoverage::Complete) {
        report.dns.reserve(pending_.size());
        for (const auto &pending : std::as_const(pending_))
            report.dns.append(pending);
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
