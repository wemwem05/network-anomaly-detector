/*
 * flow_table.h -- Single-threaded flow aggregation table.
 * Wraps std::unordered_map<FlowKey, FlowStats> with bidirectional flow merging,
 * expiration harvesting, and snapshot support. Not thread-safe.
 */

#pragma once

#include <unordered_map>
#include <vector>
#include <utility>

#include "flow.h"

inline FlowKey reverse_key(const FlowKey& key) {
    return FlowKey{key.dst_ip, key.src_ip, key.dst_port, key.src_port, key.protocol};
}

class FlowTable {
public:
    void update(const FlowKey& key, uint32_t packet_size);
    void update(const FlowKey& key, uint32_t packet_size, TimePoint now);

    void update_bidir(const FlowKey& key, const PacketInfo& pkt_info);
    void update_bidir(const FlowKey& key, const PacketInfo& pkt_info,
                      TimePoint now);

    std::vector<std::pair<FlowKey, FlowStats>> get_expired(uint64_t timeout_us);
    std::vector<std::pair<FlowKey, FlowStats>> get_expired(uint64_t timeout_us,
                                                            TimePoint now);

    std::size_t size() const;
    std::vector<std::pair<FlowKey, FlowStats>> snapshot() const;

private:
    std::unordered_map<FlowKey, FlowStats> flows_;
};
