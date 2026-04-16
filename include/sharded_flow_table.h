/*
 * sharded_flow_table.h -- Thread-safe flow table using 16 lock-per-shard partitions.
 * Each flow hashes to one shard, so concurrent updates to different shards
 * never contend. Used by the aggregation thread in the multi-threaded pipeline.
 */

#pragma once

#include <array>
#include <mutex>
#include <vector>
#include <utility>
#include <functional>

#include "flow.h"
#include "flow_table.h"

class ShardedFlowTable {
public:
    void update(const FlowKey& key, uint32_t packet_size);
    void update(const FlowKey& key, uint32_t packet_size, TimePoint now);

    std::vector<std::pair<FlowKey, FlowStats>> drain_expired(uint64_t timeout_us);
    std::vector<std::pair<FlowKey, FlowStats>> drain_expired(uint64_t timeout_us,
                                                              TimePoint now);

    std::size_t size() const;
    std::vector<std::pair<FlowKey, FlowStats>> snapshot() const;

private:
    static constexpr std::size_t NUM_SHARDS = 16;
    static constexpr std::size_t SHARD_MASK = NUM_SHARDS - 1;

    struct Shard {
        FlowTable table;
        mutable std::mutex mutex;
    };

    std::array<Shard, NUM_SHARDS> shards_;

    std::size_t shard_index(const FlowKey& key) const noexcept {
        return std::hash<FlowKey>{}(key) & SHARD_MASK;
    }
};
