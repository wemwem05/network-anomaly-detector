/*
 * packet_parser.h -- Parses raw Ethernet/IPv4 frames into structured packet data.
 * Extracts 5-tuple (src/dst IP, ports, protocol), TCP flags, and payload size.
 * Only handles IPv4 over Ethernet (EtherType 0x0800).
 */

#pragma once

#include <cstdint>
#include <optional>
#include <string>

inline constexpr uint16_t ETHERTYPE_IPV4 = 0x0800;

inline constexpr uint8_t PROTO_ICMP = 1;
inline constexpr uint8_t PROTO_TCP  = 6;
inline constexpr uint8_t PROTO_UDP  = 17;

inline constexpr std::size_t ETH_HEADER_LEN = 14;

struct __attribute__((packed)) EthernetHeader {
    uint8_t  dest_mac[6];
    uint8_t  src_mac[6];
    uint16_t ether_type;
};

static_assert(sizeof(EthernetHeader) == 14,
              "EthernetHeader must be exactly 14 bytes");

struct __attribute__((packed)) IPv4Header {
    uint8_t  version_ihl;
    uint8_t  tos;
    uint16_t total_length;
    uint16_t identification;
    uint16_t flags_frag;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;
    uint32_t src_addr;
    uint32_t dest_addr;
};

static_assert(sizeof(IPv4Header) == 20,
              "IPv4Header must be exactly 20 bytes");

struct __attribute__((packed)) PortHeader {
    uint16_t src_port;
    uint16_t dst_port;
};

static_assert(sizeof(PortHeader) == 4,
              "PortHeader must be exactly 4 bytes");

struct __attribute__((packed)) TcpHeader {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq_number;
    uint32_t ack_number;
    uint8_t  data_offset;
    uint8_t  flags;
    uint16_t window_size;
};

static_assert(sizeof(TcpHeader) == 16,
              "TcpHeader must be exactly 16 bytes");

inline constexpr uint8_t TCP_FLAG_FIN = 0x01;
inline constexpr uint8_t TCP_FLAG_SYN = 0x02;
inline constexpr uint8_t TCP_FLAG_RST = 0x04;
inline constexpr uint8_t TCP_FLAG_PSH = 0x08;
inline constexpr uint8_t TCP_FLAG_ACK = 0x10;
inline constexpr uint8_t TCP_FLAG_URG = 0x20;
inline constexpr uint8_t TCP_FLAG_ECE = 0x40;
inline constexpr uint8_t TCP_FLAG_CWR = 0x80;

struct ParsedPacket {
    std::string src_ip;
    std::string dest_ip;
    uint32_t    src_ip_raw;
    uint32_t    dst_ip_raw;
    uint8_t     protocol;
    std::string protocol_name;
    uint16_t    src_port;
    uint16_t    dst_port;
    uint16_t    payload_size;
    uint8_t     tcp_flags;
    uint16_t    tcp_window_size;
    uint8_t     tcp_header_len;
};

class PacketParser {
public:
    static std::optional<ParsedPacket> parse(const uint8_t* data,
                                             std::size_t length);

private:
    static std::string ip_to_string(uint32_t addr);
    static std::string protocol_to_string(uint8_t proto);
};
