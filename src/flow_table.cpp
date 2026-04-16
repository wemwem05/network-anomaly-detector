#include "flow_table.h"

void FlowTable::update(const FlowKey& key, uint32_t packet_size) {
    update(key, packet_size, SteadyClock::now());
}

void FlowTable::update(const FlowKey& key, uint32_t packet_size, TimePoint now) {
    flows_[key].update(packet_size, now);
}

void FlowTable::update_bidir(const FlowKey& key, const PacketInfo& pkt_info) {
    update_bidir(key, pkt_info, SteadyClock::now());
}

void FlowTable::update_bidir(const FlowKey& key, const PacketInfo& pkt_info,
                              TimePoint now) {
    auto it = flows_.find(key);
    if (it != flows_.end()) {
        it->second.update(pkt_info, now);
        return;
    }

    FlowKey rev = reverse_key(key);
    it = flows_.find(rev);
    if (it != flows_.end()) {
        PacketInfo bwd_pkt = pkt_info;
        bwd_pkt.is_forward = false;
        it->second.update(bwd_pkt, now);
        return;
    }

    flows_[key].update(pkt_info, now);
}

std::vector<std::pair<FlowKey, FlowStats>> FlowTable::get_expired(uint64_t timeout_us) {
    return get_expired(timeout_us, SteadyClock::now());
}

std::vector<std::pair<FlowKey, FlowStats>> FlowTable::get_expired(uint64_t timeout_us,
                                                                    TimePoint now) {
    auto cutoff = now - std::chrono::microseconds{timeout_us};

    std::vector<std::pair<FlowKey, FlowStats>> expired;

    for (auto it = flows_.begin(); it != flows_.end(); ) {
        if (it->second.last_seen < cutoff) {
            expired.emplace_back(it->first, std::move(it->second));
            it = flows_.erase(it);
        } else {
            ++it;
        }
    }

    return expired;
}

std::size_t FlowTable::size() const {
    return flows_.size();
}

std::vector<std::pair<FlowKey, FlowStats>> FlowTable::snapshot() const {
    return {flows_.begin(), flows_.end()};
}