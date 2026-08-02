#pragma once

#include "core/types.hpp"
#include <cstdint>
#include <span>
#include <vector>
#include <functional>

namespace tcp_stack {

// EtherTypes in Network Byte Order
enum class EtherType : uint16_t {
    IPv4 = 0x0800,
    ARP  = 0x0806,
    IPv6 = 0x86DD
};

#pragma pack(push, 1)
struct EthernetHeader {
    MacAddress dst;
    MacAddress src;
    uint16_t ethertype; // Stored in Network Byte Order
};
#pragma pack(pop)

static_assert(sizeof(EthernetHeader) == 14, "EthernetHeader size must be 14 bytes");

class EthernetProtocol {
public:
    explicit EthernetProtocol(MacAddress mac) : local_mac_(mac) {}

    // Process an incoming ethernet frame
    void receive(std::span<uint8_t> frame);

    // Send an ethernet frame
    void send(std::span<const uint8_t> payload, MacAddress dst, EtherType type);

    // The function to call when we want to transmit raw bytes
    using TransmitFunc = std::function<void(std::span<const uint8_t>)>;
    void set_transmit_func(TransmitFunc func) { transmit_ = std::move(func); }

    MacAddress get_mac() const { return local_mac_; }

private:
    MacAddress local_mac_;
    TransmitFunc transmit_{nullptr};
};

// Global instance for simplicity in this demo, or we can pass it around.
// We'll declare it externally later or manage it in a Stack class.

} // namespace tcp_stack
