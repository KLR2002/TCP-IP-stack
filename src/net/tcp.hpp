#pragma once

#include "core/types.hpp"
#include <span>

namespace tcp_stack {

#pragma pack(push, 1)
struct TcpHeader {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t data_offset_res; // 4 bits offset, 4 bits reserved
    uint8_t flags; // CWR, ECE, URG, ACK, PSH, RST, SYN, FIN
    uint16_t window_size;
    uint16_t checksum;
    uint16_t urgent_ptr;
};
#pragma pack(pop)

static_assert(sizeof(TcpHeader) == 20, "TcpHeader must be 20 bytes");

// TCP Flags
constexpr uint8_t TCP_FIN = 0x01;
constexpr uint8_t TCP_SYN = 0x02;
constexpr uint8_t TCP_RST = 0x04;
constexpr uint8_t TCP_PSH = 0x08;
constexpr uint8_t TCP_ACK = 0x10;

class TcpProtocol {
public:
    static void receive(std::span<uint8_t> packet, Ipv4Address src_ip, Ipv4Address dst_ip);
    static void send(Ipv4Address src_ip, Ipv4Address dst_ip, uint16_t src_port, uint16_t dst_port, 
                     uint32_t seq, uint32_t ack, uint8_t flags, std::span<const uint8_t> payload);
};

} // namespace tcp_stack
