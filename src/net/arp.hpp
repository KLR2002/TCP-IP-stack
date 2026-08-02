#pragma once

#include "core/types.hpp"
#include <span>

namespace tcp_stack {

#pragma pack(push, 1)
struct ArpHeader {
    uint16_t hw_type;
    uint16_t proto_type;
    uint8_t hw_len;
    uint8_t proto_len;
    uint16_t opcode;
    MacAddress sender_mac;
    Ipv4Address sender_ip;
    MacAddress target_mac;
    Ipv4Address target_ip;
};
#pragma pack(pop)

static_assert(sizeof(ArpHeader) == 28, "ArpHeader must be 28 bytes");

class ArpProtocol {
public:
    static void init(Ipv4Address local_ip, MacAddress local_mac);
    static void receive(std::span<uint8_t> frame);
    static void send_request(Ipv4Address target_ip);
    static void send_reply(Ipv4Address target_ip, MacAddress target_mac);

private:
    static Ipv4Address local_ip_;
    static MacAddress local_mac_;
};

} // namespace tcp_stack
