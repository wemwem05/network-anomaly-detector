#include "sharded_flow_table.h"

void ShardedFlowTable::update(const FlowKey& key, uint32_t packet_size) {
    auto& shard = shards_[shard_index(key)];

    std::lock_guard<std::mutex> lock(shard.mutex);

    shard.table.update(key, packet_size);
}

void ShardedFlowTable::update(const FlowKey& key, uint32_t packet_size,
                               TimePoint now) {
    auto& shard = shards_[shard_index(key)];
    std::lock_guard<std::mutex> lock(shard.mutex);
    shard.table.update(key, packet_size, now);
}

std::vector<std::pair<FlowKey, FlowStats>>
ShardedFlowTable::drain_expired(uint64_t timeout_us) {
    return drain_expired(timeout_us, SteadyClock::now());
}

std::vector<std::pair<FlowKey, FlowStats>>
ShardedFlowTable::drain_expired(uint64_t timeout_us, TimePoint now) {
    std::vector<std::pair<FlowKey, FlowStats>> all_expired;

    for (auto& shard : shards_) {
        std::lock_guard<std::mutex> lock(shard.mutex);

        auto expired = shard.table.get_expired(timeout_us, now);
        all_expired.insert(all_expired.end(),
                           std::make_move_iterator(expired.begin()),
                           std::make_move_iterator(expired.end()));
    }

    return all_expired;
}

std::size_t ShardedFlowTable::size() const {
    std::size_t total = 0;
    for (const auto& shard : shards_) {
        std::lock_guard<std::mutex> lock(shard.mutex);
        total += shard.table.size();
    }
    return total;
}

std::vector<std::pair<FlowKey, FlowStats>>
ShardedFlowTable::snapshot() const {
    std::vector<std::pair<FlowKey, FlowStats>> all;
    for (const auto& shard : shards_) {
        std::lock_guard<std::mutex> lock(shard.mutex);
        auto partial = shard.table.snapshot();
        all.insert(all.end(),
                   std::make_move_iterator(partial.begin()),
                   std::make_move_iterator(partial.end()));
    }
    return all;
}