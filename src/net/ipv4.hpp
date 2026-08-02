#pragma once

#include "core/types.hpp"
#include <span>

namespace tcp_stack {

enum class Ipv4ProtocolType : uint8_t {
    ICMP = 1,
    TCP = 6,
    UDP = 17
};

#pragma pack(push, 1)
struct Ipv4Header {
    uint8_t version_ihl;
    uint8_t tos;
    uint16_t total_length;
    uint16_t id;
    uint16_t flags_frag;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t checksum;
    Ipv4Address src_ip;
    Ipv4Address dst_ip;
};
#pragma pack(pop)

static_assert(sizeof(Ipv4Header) == 20, "Ipv4Header must be 20 bytes");

class Ipv4Protocol {
public:
    static void init(Ipv4Address local_ip);
    static void receive(std::span<uint8_t> frame);
    static void send(std::span<const uint8_t> payload, Ipv4Address dst, Ipv4ProtocolType proto);

private:
    static Ipv4Address local_ip_;
    static uint16_t id_counter_;
};

} // namespace tcp_stack
