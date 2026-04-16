/*
 * flow.h -- Data types for network flow tracking.
 * A flow is all packets sharing the same 5-tuple (src_ip, dst_ip, src_port, dst_port, protocol).
 * FlowKey identifies a flow, FlowStats holds its accumulated metrics including
 * directional counters, TCP flags, IAT distributions, and active/idle periods.
 */

#pragma once

#include <cstdint>
#include <cmath>
#include <chrono>
#include <functional>

struct FlowKey {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  protocol;

    bool operator==(const FlowKey& other) const = default;
};

static_assert(sizeof(FlowKey) >= 13,
              "FlowKey must contain at least 13 bytes of fields");

template<>
struct std::hash<FlowKey> {
    std::size_t operator()(const FlowKey& key) const noexcept {
        std::size_t h = std::hash<uint32_t>{}(key.src_ip);

        auto combine = [&h](auto val) {
            std::size_t field_hash = std::hash<decltype(val)>{}(val);
            h ^= field_hash + 0x9e3779b9 + (h << 6) + (h >> 2);
        };

        combine(key.dst_ip);
        combine(key.src_port);
        combine(key.dst_port);
        combine(key.protocol);

        return h;
    }
};

using SteadyClock = std::chrono::steady_clock;
using TimePoint   = SteadyClock::time_point;

struct PacketInfo {
    uint32_t payload_size   = 0;
    uint8_t  tcp_flags      = 0;
    uint16_t tcp_window     = 0;
    uint8_t  tcp_header_len = 0;
    bool     is_forward     = true;
};

struct RunningStats {
    uint64_t count = 0;
    double   mean  = 0.0;
    double   M2    = 0.0;
    double   min   = 0.0;
    double   max   = 0.0;
    double   total = 0.0;

    void update(double value) {
        count++;
        total += value;

        if (count == 1) {
            mean = value;
            min  = value;
            max  = value;
            M2   = 0.0;
            return;
        }

        double delta  = value - mean;
        mean         += delta / static_cast<double>(count);
        double delta2 = value - mean;
        M2           += delta * delta2;

        if (value < min) min = value;
        if (value > max) max = value;
    }

    double variance() const {
        return (count > 1) ? M2 / static_cast<double>(count) : 0.0;
    }

    double std_dev() const;
};

struct FlowStats {
    uint64_t  packet_count       = 0;
    uint64_t  byte_count         = 0;
    TimePoint first_seen         = {};
    TimePoint last_seen          = {};
    double    avg_packet_size    = 0.0;
    double    avg_inter_arrival_us = 0.0;

    uint64_t  fwd_packets = 0;
    uint64_t  bwd_packets = 0;
    uint64_t  fwd_bytes   = 0;
    uint64_t  bwd_bytes   = 0;

    RunningStats fwd_pkt_len;
    RunningStats bwd_pkt_len;
    RunningStats all_pkt_len;

    RunningStats flow_iat;
    RunningStats fwd_iat;
    RunningStats bwd_iat;

    uint32_t fin_count = 0;
    uint32_t syn_count = 0;
    uint32_t rst_count = 0;
    uint32_t psh_count = 0;
    uint32_t ack_count = 0;
    uint32_t urg_count = 0;
    uint32_t ece_count = 0;
    uint32_t cwr_count = 0;

    uint32_t fwd_psh_flags = 0;
    uint32_t bwd_psh_flags = 0;
    uint32_t fwd_urg_flags = 0;
    uint32_t bwd_urg_flags = 0;

    RunningStats fwd_header_len;
    RunningStats bwd_header_len;

    uint16_t init_fwd_win_bytes = 0;
    uint16_t init_bwd_win_bytes = 0;
    bool     seen_fwd_packet = false;
    bool     seen_bwd_packet = false;

    TimePoint fwd_last_seen = {};
    TimePoint bwd_last_seen = {};

    static constexpr double ACTIVE_IDLE_THRESHOLD_US = 1'000'000.0;
    RunningStats active_stats;
    RunningStats idle_stats;
    double       current_active_us = 0.0;

    void update(const PacketInfo& pkt, TimePoint now) {
        double size_d = static_cast<double>(pkt.payload_size);

        packet_count++;
        byte_count += pkt.payload_size;
        all_pkt_len.update(size_d);

        if (pkt.is_forward) {
            fwd_packets++;
            fwd_bytes += pkt.payload_size;
            fwd_pkt_len.update(size_d);
            fwd_header_len.update(static_cast<double>(pkt.tcp_header_len));

            if (!seen_fwd_packet) {
                init_fwd_win_bytes = pkt.tcp_window;
                seen_fwd_packet = true;
            }
            if (pkt.tcp_flags & 0x08) fwd_psh_flags++;
            if (pkt.tcp_flags & 0x20) fwd_urg_flags++;
        } else {
            bwd_packets++;
            bwd_bytes += pkt.payload_size;
            bwd_pkt_len.update(size_d);
            bwd_header_len.update(static_cast<double>(pkt.tcp_header_len));

            if (!seen_bwd_packet) {
                init_bwd_win_bytes = pkt.tcp_window;
                seen_bwd_packet = true;
            }
            if (pkt.tcp_flags & 0x08) bwd_psh_flags++;
            if (pkt.tcp_flags & 0x20) bwd_urg_flags++;
        }

        if (pkt.tcp_flags & 0x01) fin_count++;
        if (pkt.tcp_flags & 0x02) syn_count++;
        if (pkt.tcp_flags & 0x04) rst_count++;
        if (pkt.tcp_flags & 0x08) psh_count++;
        if (pkt.tcp_flags & 0x10) ack_count++;
        if (pkt.tcp_flags & 0x20) urg_count++;
        if (pkt.tcp_flags & 0x40) ece_count++;
        if (pkt.tcp_flags & 0x80) cwr_count++;

        if (packet_count == 1) {
            first_seen = now;
            last_seen  = now;
            avg_packet_size = size_d;
            if (pkt.is_forward)  fwd_last_seen = now;
            else                 bwd_last_seen = now;
            return;
        }

        auto flow_iat_us = static_cast<double>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                now - last_seen).count());
        flow_iat.update(flow_iat_us);

        if (flow_iat_us > ACTIVE_IDLE_THRESHOLD_US) {
            if (current_active_us > 0) {
                active_stats.update(current_active_us);
            }
            idle_stats.update(flow_iat_us);
            current_active_us = 0.0;
        } else {
            current_active_us += flow_iat_us;
        }

        if (pkt.is_forward && fwd_packets > 1) {
            auto fwd_iat_us = static_cast<double>(
                std::chrono::duration_cast<std::chrono::microseconds>(
                    now - fwd_last_seen).count());
            fwd_iat.update(fwd_iat_us);
        } else if (!pkt.is_forward && bwd_packets > 1) {
            auto bwd_iat_us = static_cast<double>(
                std::chrono::duration_cast<std::chrono::microseconds>(
                    now - bwd_last_seen).count());
            bwd_iat.update(bwd_iat_us);
        }

        if (pkt.is_forward)  fwd_last_seen = now;
        else                 bwd_last_seen = now;

        double count_d = static_cast<double>(packet_count);
        avg_packet_size += (size_d - avg_packet_size) / count_d;
        avg_inter_arrival_us += (flow_iat_us - avg_inter_arrival_us) / (count_d - 1.0);

        last_seen = now;
    }

    void update(uint32_t payload_size, TimePoint now) {
        update(PacketInfo{.payload_size = payload_size}, now);
    }
};

inline double RunningStats::std_dev() const {
    return (count > 1) ? std::sqrt(M2 / static_cast<double>(count)) : 0.0;
}
