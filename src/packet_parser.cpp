/*
 * packet_parser.cpp — Implementation of PacketParser.
 *
 * Parses raw Ethernet/IPv4 frames into ParsedPacket structs.
 * Handles byte-order conversion and basic validation.
 */

#include "packet_parser.h"
#include <arpa/inet.h>

std::optional<ParsedPacket> PacketParser::parse(const uint8_t* data,
                                                std::size_t length) {
    if (data == nullptr || length < ETH_HEADER_LEN) {
        return std::nullopt;
    }

    const auto* eth = reinterpret_cast<const EthernetHeader*>(data);

    if (ntohs(eth->ether_type) != ETHERTYPE_IPV4) {
        return std::nullopt;
    }

    if (length < ETH_HEADER_LEN + sizeof(IPv4Header)) {
        return std::nullopt; 
    }

    const auto* ip = reinterpret_cast<const IPv4Header*>(
        data + ETH_HEADER_LEN
    );

    uint8_t version  = ip->version_ihl >> 4;
    uint8_t ihl      = ip->version_ihl & 0x0F; 

    if (version != 4 || ihl < 5) {
        return std::nullopt;
    }

    std::size_t ip_header_len = static_cast<std::size_t>(ihl) * 4;

    if (length < ETH_HEADER_LEN + ip_header_len) {
        return std::nullopt;
    }

    uint16_t total_len    = ntohs(ip->total_length);
    uint16_t payload_size = 0;
    if (total_len > ip_header_len) {
        payload_size = static_cast<uint16_t>(total_len - ip_header_len);
    }

    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint8_t  tcp_flags = 0;
    uint16_t tcp_window = 0;
    uint8_t  tcp_hdr_len = 0;

    std::size_t transport_offset = ETH_HEADER_LEN + ip_header_len;

    if (ip->protocol == PROTO_TCP) {
        if (length < transport_offset + sizeof(TcpHeader)) {
            return std::nullopt;  
        }

        const auto* tcp = reinterpret_cast<const TcpHeader*>(
            data + transport_offset
        );

        src_port = ntohs(tcp->src_port);
        dst_port = ntohs(tcp->dst_port);

        tcp_flags = tcp->flags;
        tcp_window = ntohs(tcp->window_size);
        tcp_hdr_len = static_cast<uint8_t>((tcp->data_offset >> 4) * 4);

    } else if (ip->protocol == PROTO_UDP) {
        if (length < transport_offset + sizeof(PortHeader)) {
            return std::nullopt;
        }

        const auto* ports = reinterpret_cast<const PortHeader*>(
            data + transport_offset
        );

        src_port = ntohs(ports->src_port);
        dst_port = ntohs(ports->dst_port);
    }
    ParsedPacket result{
        ip_to_string(ip->src_addr),
        ip_to_string(ip->dest_addr),
        ip->src_addr,
        ip->dest_addr,
        ip->protocol,
        protocol_to_string(ip->protocol),
        src_port,
        dst_port,
        payload_size,
        tcp_flags,
        tcp_window,
        tcp_hdr_len
    };

    return result;
}

std::string PacketParser::ip_to_string(uint32_t addr) {
    const auto* bytes = reinterpret_cast<const uint8_t*>(&addr);
    return std::to_string(bytes[0]) + "." +
           std::to_string(bytes[1]) + "." +
           std::to_string(bytes[2]) + "." +
           std::to_string(bytes[3]);
}

std::string PacketParser::protocol_to_string(uint8_t proto) {
    switch (proto) {
        case PROTO_TCP:  return "TCP";
        case PROTO_UDP:  return "UDP";
        case PROTO_ICMP: return "ICMP";
        default:         return "OTHER(" + std::to_string(proto) + ")";
    }
}