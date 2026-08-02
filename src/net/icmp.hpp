#pragma once

#include "core/types.hpp"
#include <span>

namespace tcp_stack {

#pragma pack(push, 1)
struct Icmpv4Header {
    uint8_t type;
    uint8_t code;
    uint16_t checksum;
    // Followed by type-specific data, e.g. for echo: id, seq
    uint16_t id;
    uint16_t seq;
};
#pragma pack(pop)

static_assert(sizeof(Icmpv4Header) == 8, "Icmpv4Header must be 8 bytes");

class IcmpProtocol {
public:
    static void receive(std::span<uint8_t> packet, Ipv4Address src_ip);
    static void send_echo_reply(std::span<const uint8_t> request_payload, Ipv4Address dst_ip, uint16_t id, uint16_t seq);
};

} // namespace tcp_stack
