/*
 * feature_extractor.h -- Converts FlowKey + FlowStats into the 83-feature vector
 * that the RandomForest model expects. Feature layout matches the aRGus NDR project
 * and CIC-IDS-2017 dataset conventions.
 */

#pragma once

#include <vector>
#include <string>
#include <chrono>
#include <cmath>
#include <algorithm>

#include "flow.h"

inline constexpr int FEATURE_COUNT = 83;

inline constexpr int FEAT_DURATION         = 0;
inline constexpr int FEAT_SPKTS            = 1;
inline constexpr int FEAT_DPKTS            = 2;
inline constexpr int FEAT_SBYTES           = 3;
inline constexpr int FEAT_DBYTES           = 4;
inline constexpr int FEAT_SLOAD            = 5;
inline constexpr int FEAT_SMEAN            = 6;
inline constexpr int FEAT_DMEAN            = 7;
inline constexpr int FEAT_FLOW_IAT_MEAN    = 8;
inline constexpr int FEAT_FLOW_IAT_STD     = 9;
inline constexpr int FEAT_FWD_PSH_FLAGS    = 10;
inline constexpr int FEAT_BWD_PSH_FLAGS    = 11;
inline constexpr int FEAT_FWD_URG_FLAGS    = 12;
inline constexpr int FEAT_BWD_URG_FLAGS    = 13;
inline constexpr int FEAT_PACKET_LEN_MEAN  = 14;
inline constexpr int FEAT_PACKET_LEN_STD   = 15;
inline constexpr int FEAT_PACKET_LEN_VAR   = 16;
inline constexpr int FEAT_FIN_FLAG_COUNT   = 17;
inline constexpr int FEAT_SYN_FLAG_COUNT   = 18;
inline constexpr int FEAT_RST_FLAG_COUNT   = 19;
inline constexpr int FEAT_PSH_FLAG_COUNT   = 20;
inline constexpr int FEAT_ACK_FLAG_COUNT   = 21;
inline constexpr int FEAT_URG_FLAG_COUNT   = 22;

inline constexpr int FEAT_DLOAD            = 23;
inline constexpr int FEAT_RATE             = 24;
inline constexpr int FEAT_SRATE            = 25;
inline constexpr int FEAT_DRATE            = 26;
inline constexpr int FEAT_SPKTS_RATIO      = 27;
inline constexpr int FEAT_SBYTES_RATIO     = 28;
inline constexpr int FEAT_FLOW_IAT_MAX     = 29;
inline constexpr int FEAT_FLOW_IAT_MIN     = 30;
inline constexpr int FEAT_PACKET_LEN_MAX   = 31;
inline constexpr int FEAT_PACKET_LEN_MIN   = 32;
inline constexpr int FEAT_FWD_LEN_MAX      = 33;
inline constexpr int FEAT_FWD_LEN_MIN      = 34;
inline constexpr int FEAT_FWD_LEN_TOT      = 35;
inline constexpr int FEAT_BWD_LEN_MAX      = 36;
inline constexpr int FEAT_BWD_LEN_MIN      = 37;
inline constexpr int FEAT_BWD_LEN_TOT      = 38;
inline constexpr int FEAT_ECE_FLAG_COUNT   = 39;
inline constexpr int FEAT_CWR_FLAG_COUNT   = 40;
inline constexpr int FEAT_FWD_HDR_LEN_MEAN = 41;
inline constexpr int FEAT_BWD_HDR_LEN_MEAN = 42;

inline constexpr int FEAT_FWD_IAT_MEAN     = 43;
inline constexpr int FEAT_FWD_IAT_STD      = 44;
inline constexpr int FEAT_FWD_IAT_MAX      = 45;
inline constexpr int FEAT_FWD_IAT_MIN      = 46;
inline constexpr int FEAT_FWD_IAT_TOT      = 47;
inline constexpr int FEAT_BWD_IAT_MEAN     = 48;
inline constexpr int FEAT_BWD_IAT_STD      = 49;
inline constexpr int FEAT_BWD_IAT_MAX      = 50;
inline constexpr int FEAT_BWD_IAT_MIN      = 51;
inline constexpr int FEAT_BWD_IAT_TOT      = 52;
inline constexpr int FEAT_ACTIVE_MEAN      = 53;
inline constexpr int FEAT_ACTIVE_MAX       = 54;
inline constexpr int FEAT_IDLE_MEAN        = 55;
inline constexpr int FEAT_IDLE_MAX         = 56;
inline constexpr int FEAT_FWD_LEN_STD      = 57;

inline constexpr int FEAT_SUBFLOW_FWD_PKTS     = 58;
inline constexpr int FEAT_SUBFLOW_FWD_BYTES    = 59;
inline constexpr int FEAT_SUBFLOW_BWD_PKTS     = 60;
inline constexpr int FEAT_SUBFLOW_BWD_BYTES    = 61;
inline constexpr int FEAT_FWD_BULK_RATE_AVG    = 62;
inline constexpr int FEAT_FWD_BULK_SIZE_AVG    = 63;
inline constexpr int FEAT_FWD_BULK_DUR_AVG     = 64;
inline constexpr int FEAT_BWD_BULK_RATE_AVG    = 65;
inline constexpr int FEAT_BWD_BULK_SIZE_AVG    = 66;
inline constexpr int FEAT_BWD_BULK_DUR_AVG     = 67;
inline constexpr int FEAT_INIT_FWD_WIN_BYTES   = 68;
inline constexpr int FEAT_INIT_BWD_WIN_BYTES   = 69;
inline constexpr int FEAT_BWD_LEN_STD          = 70;
inline constexpr int FEAT_FWD_HDR_LEN_MAX      = 71;
inline constexpr int FEAT_FWD_HDR_LEN_MIN      = 72;
inline constexpr int FEAT_BWD_HDR_LEN_MAX      = 73;
inline constexpr int FEAT_BWD_HDR_LEN_MIN      = 74;
inline constexpr int FEAT_FLOW_PKTS_PER_SEC    = 75;
inline constexpr int FEAT_FLOW_BYTES_PER_SEC   = 76;
inline constexpr int FEAT_DOWN_UP_RATIO        = 77;

inline constexpr int FEAT_AVG_PACKET_SIZE      = 78;
inline constexpr int FEAT_AVG_FWD_SEG_SIZE     = 79;
inline constexpr int FEAT_AVG_BWD_SEG_SIZE     = 80;
inline constexpr int FEAT_FWD_AVG_PKTS_BULK    = 81;
inline constexpr int FEAT_BWD_AVG_PKTS_BULK    = 82;

inline const std::vector<std::string> FEATURE_NAMES = {
    "DURATION", "SPKTS", "DPKTS", "SBYTES", "DBYTES",
    "SLOAD", "SMEAN", "DMEAN", "FLOW_IAT_MEAN", "FLOW_IAT_STD",
    "FWD_PSH_FLAGS", "BWD_PSH_FLAGS", "FWD_URG_FLAGS", "BWD_URG_FLAGS",
    "PACKET_LEN_MEAN", "PACKET_LEN_STD", "PACKET_LEN_VAR",
    "FIN_FLAG_COUNT", "SYN_FLAG_COUNT", "RST_FLAG_COUNT",
    "PSH_FLAG_COUNT", "ACK_FLAG_COUNT", "URG_FLAG_COUNT",
    "DLOAD", "RATE", "SRATE", "DRATE", "SPKTS_RATIO", "SBYTES_RATIO",
    "FLOW_IAT_MAX", "FLOW_IAT_MIN", "PACKET_LEN_MAX", "PACKET_LEN_MIN",
    "FWD_LEN_MAX", "FWD_LEN_MIN", "FWD_LEN_TOT",
    "BWD_LEN_MAX", "BWD_LEN_MIN", "BWD_LEN_TOT",
    "ECE_FLAG_COUNT", "CWR_FLAG_COUNT",
    "FWD_HEADER_LEN_MEAN", "BWD_HEADER_LEN_MEAN",
    "FWD_IAT_MEAN", "FWD_IAT_STD", "FWD_IAT_MAX", "FWD_IAT_MIN", "FWD_IAT_TOT",
    "BWD_IAT_MEAN", "BWD_IAT_STD", "BWD_IAT_MAX", "BWD_IAT_MIN", "BWD_IAT_TOT",
    "ACTIVE_MEAN", "ACTIVE_MAX", "IDLE_MEAN", "IDLE_MAX",
    "FWD_LEN_STD",
    "SUBFLOW_FWD_PACKETS", "SUBFLOW_FWD_BYTES",
    "SUBFLOW_BWD_PACKETS", "SUBFLOW_BWD_BYTES",
    "FWD_BULK_RATE_AVG", "FWD_BULK_SIZE_AVG", "FWD_BULK_DURATION_AVG",
    "BWD_BULK_RATE_AVG", "BWD_BULK_SIZE_AVG", "BWD_BULK_DURATION_AVG",
    "INIT_FWD_WIN_BYTES", "INIT_BWD_WIN_BYTES",
    "BWD_LEN_STD",
    "FWD_HEADER_LEN_MAX", "FWD_HEADER_LEN_MIN",
    "BWD_HEADER_LEN_MAX", "BWD_HEADER_LEN_MIN",
    "FLOW_PKTS_PER_SEC", "FLOW_BYTES_PER_SEC", "DOWN_UP_RATIO",
    "AVG_PACKET_SIZE", "AVG_FWD_SEGMENT_SIZE", "AVG_BWD_SEGMENT_SIZE",
    "FWD_AVG_PACKETS_BULK", "BWD_AVG_PACKETS_BULK"
};

inline std::vector<float> extract_features(const FlowKey& /*key*/,
                                           const FlowStats& s) {
    std::vector<float> f(FEATURE_COUNT, 0.0f);

    double duration_us = 0.0;
    if (s.packet_count > 1) {
        duration_us = static_cast<double>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                s.last_seen - s.first_seen).count());
    }
    double duration_s = duration_us / 1'000'000.0;
    double safe_duration_s = (duration_s > 0.0) ? duration_s : 1.0;

    f[FEAT_DURATION]        = static_cast<float>(duration_us);
    f[FEAT_SPKTS]           = static_cast<float>(s.fwd_packets);
    f[FEAT_DPKTS]           = static_cast<float>(s.bwd_packets);
    f[FEAT_SBYTES]          = static_cast<float>(s.fwd_bytes);
    f[FEAT_DBYTES]          = static_cast<float>(s.bwd_bytes);

    f[FEAT_SLOAD]           = static_cast<float>(
        static_cast<double>(s.fwd_bytes) * 8.0 / safe_duration_s);
    f[FEAT_SMEAN]           = static_cast<float>(s.fwd_pkt_len.mean);
    f[FEAT_DMEAN]           = static_cast<float>(s.bwd_pkt_len.mean);
    f[FEAT_FLOW_IAT_MEAN]   = static_cast<float>(s.flow_iat.mean);
    f[FEAT_FLOW_IAT_STD]    = static_cast<float>(s.flow_iat.std_dev());

    f[FEAT_FWD_PSH_FLAGS]   = static_cast<float>(s.fwd_psh_flags);
    f[FEAT_BWD_PSH_FLAGS]   = static_cast<float>(s.bwd_psh_flags);
    f[FEAT_FWD_URG_FLAGS]   = static_cast<float>(s.fwd_urg_flags);
    f[FEAT_BWD_URG_FLAGS]   = static_cast<float>(s.bwd_urg_flags);

    f[FEAT_PACKET_LEN_MEAN] = static_cast<float>(s.all_pkt_len.mean);
    f[FEAT_PACKET_LEN_STD]  = static_cast<float>(s.all_pkt_len.std_dev());
    f[FEAT_PACKET_LEN_VAR]  = static_cast<float>(s.all_pkt_len.variance());

    f[FEAT_FIN_FLAG_COUNT]  = static_cast<float>(s.fin_count);
    f[FEAT_SYN_FLAG_COUNT]  = static_cast<float>(s.syn_count);
    f[FEAT_RST_FLAG_COUNT]  = static_cast<float>(s.rst_count);
    f[FEAT_PSH_FLAG_COUNT]  = static_cast<float>(s.psh_count);
    f[FEAT_ACK_FLAG_COUNT]  = static_cast<float>(s.ack_count);
    f[FEAT_URG_FLAG_COUNT]  = static_cast<float>(s.urg_count);

    f[FEAT_DLOAD]           = static_cast<float>(
        static_cast<double>(s.bwd_bytes) * 8.0 / safe_duration_s);

    double total_pkts = static_cast<double>(s.packet_count);
    double total_bytes = static_cast<double>(s.byte_count);

    f[FEAT_RATE]            = static_cast<float>(total_pkts / safe_duration_s);
    f[FEAT_SRATE]           = static_cast<float>(
        static_cast<double>(s.fwd_packets) / safe_duration_s);
    f[FEAT_DRATE]           = static_cast<float>(
        static_cast<double>(s.bwd_packets) / safe_duration_s);

    f[FEAT_SPKTS_RATIO]     = (total_pkts > 0)
        ? static_cast<float>(static_cast<double>(s.fwd_packets) / total_pkts)
        : 0.0f;
    f[FEAT_SBYTES_RATIO]    = (total_bytes > 0)
        ? static_cast<float>(static_cast<double>(s.fwd_bytes) / total_bytes)
        : 0.0f;

    f[FEAT_FLOW_IAT_MAX]    = static_cast<float>(s.flow_iat.max);
    f[FEAT_FLOW_IAT_MIN]    = static_cast<float>(s.flow_iat.min);
    f[FEAT_PACKET_LEN_MAX]  = static_cast<float>(s.all_pkt_len.max);
    f[FEAT_PACKET_LEN_MIN]  = static_cast<float>(s.all_pkt_len.min);

    f[FEAT_FWD_LEN_MAX]     = static_cast<float>(s.fwd_pkt_len.max);
    f[FEAT_FWD_LEN_MIN]     = static_cast<float>(s.fwd_pkt_len.min);
    f[FEAT_FWD_LEN_TOT]     = static_cast<float>(s.fwd_pkt_len.total);
    f[FEAT_BWD_LEN_MAX]     = static_cast<float>(s.bwd_pkt_len.max);
    f[FEAT_BWD_LEN_MIN]     = static_cast<float>(s.bwd_pkt_len.min);
    f[FEAT_BWD_LEN_TOT]     = static_cast<float>(s.bwd_pkt_len.total);

    f[FEAT_ECE_FLAG_COUNT]  = static_cast<float>(s.ece_count);
    f[FEAT_CWR_FLAG_COUNT]  = static_cast<float>(s.cwr_count);
    f[FEAT_FWD_HDR_LEN_MEAN]= static_cast<float>(s.fwd_header_len.mean);
    f[FEAT_BWD_HDR_LEN_MEAN]= static_cast<float>(s.bwd_header_len.mean);

    f[FEAT_FWD_IAT_MEAN]    = static_cast<float>(s.fwd_iat.mean);
    f[FEAT_FWD_IAT_STD]     = static_cast<float>(s.fwd_iat.std_dev());
    f[FEAT_FWD_IAT_MAX]     = static_cast<float>(s.fwd_iat.max);
    f[FEAT_FWD_IAT_MIN]     = static_cast<float>(s.fwd_iat.min);
    f[FEAT_FWD_IAT_TOT]     = static_cast<float>(s.fwd_iat.total);
    f[FEAT_BWD_IAT_MEAN]    = static_cast<float>(s.bwd_iat.mean);
    f[FEAT_BWD_IAT_STD]     = static_cast<float>(s.bwd_iat.std_dev());
    f[FEAT_BWD_IAT_MAX]     = static_cast<float>(s.bwd_iat.max);
    f[FEAT_BWD_IAT_MIN]     = static_cast<float>(s.bwd_iat.min);
    f[FEAT_BWD_IAT_TOT]     = static_cast<float>(s.bwd_iat.total);

    f[FEAT_ACTIVE_MEAN]     = static_cast<float>(s.active_stats.mean);
    f[FEAT_ACTIVE_MAX]      = static_cast<float>(s.active_stats.max);
    f[FEAT_IDLE_MEAN]       = static_cast<float>(s.idle_stats.mean);
    f[FEAT_IDLE_MAX]        = static_cast<float>(s.idle_stats.max);
    f[FEAT_FWD_LEN_STD]     = static_cast<float>(s.fwd_pkt_len.std_dev());

    f[FEAT_SUBFLOW_FWD_PKTS]  = static_cast<float>(s.fwd_packets);
    f[FEAT_SUBFLOW_FWD_BYTES] = static_cast<float>(s.fwd_bytes);
    f[FEAT_SUBFLOW_BWD_PKTS]  = static_cast<float>(s.bwd_packets);
    f[FEAT_SUBFLOW_BWD_BYTES] = static_cast<float>(s.bwd_bytes);

    f[FEAT_FWD_BULK_RATE_AVG]  = 0.0f;
    f[FEAT_FWD_BULK_SIZE_AVG]  = 0.0f;
    f[FEAT_FWD_BULK_DUR_AVG]   = 0.0f;
    f[FEAT_BWD_BULK_RATE_AVG]  = 0.0f;
    f[FEAT_BWD_BULK_SIZE_AVG]  = 0.0f;
    f[FEAT_BWD_BULK_DUR_AVG]   = 0.0f;

    f[FEAT_INIT_FWD_WIN_BYTES] = static_cast<float>(s.init_fwd_win_bytes);
    f[FEAT_INIT_BWD_WIN_BYTES] = static_cast<float>(s.init_bwd_win_bytes);
    f[FEAT_BWD_LEN_STD]        = static_cast<float>(s.bwd_pkt_len.std_dev());

    f[FEAT_FWD_HDR_LEN_MAX]   = static_cast<float>(s.fwd_header_len.max);
    f[FEAT_FWD_HDR_LEN_MIN]   = static_cast<float>(s.fwd_header_len.min);
    f[FEAT_BWD_HDR_LEN_MAX]   = static_cast<float>(s.bwd_header_len.max);
    f[FEAT_BWD_HDR_LEN_MIN]   = static_cast<float>(s.bwd_header_len.min);

    f[FEAT_FLOW_PKTS_PER_SEC]  = static_cast<float>(total_pkts / safe_duration_s);
    f[FEAT_FLOW_BYTES_PER_SEC] = static_cast<float>(total_bytes / safe_duration_s);

    f[FEAT_DOWN_UP_RATIO]      = (s.fwd_bytes > 0)
        ? static_cast<float>(static_cast<double>(s.bwd_bytes) /
                             static_cast<double>(s.fwd_bytes))
        : 0.0f;

    f[FEAT_AVG_PACKET_SIZE]    = static_cast<float>(s.all_pkt_len.mean);
    f[FEAT_AVG_FWD_SEG_SIZE]   = static_cast<float>(s.fwd_pkt_len.mean);
    f[FEAT_AVG_BWD_SEG_SIZE]   = static_cast<float>(s.bwd_pkt_len.mean);
    f[FEAT_FWD_AVG_PKTS_BULK]  = 0.0f;
    f[FEAT_BWD_AVG_PKTS_BULK]  = 0.0f;

    return f;
}
