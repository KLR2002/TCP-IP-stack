#include "net/ethernet.hpp"
#include "net/arp.hpp"
#include "net/ipv4.hpp"
#include "core/utils.hpp"
#include <iostream>
#include <cstring>

namespace tcp_stack {

void EthernetProtocol::receive(std::span<uint8_t> frame) {
    if (frame.size() < sizeof(EthernetHeader)) {
        std::cerr << "Ethernet frame too small\n";
        return;
    }

    auto* hdr = reinterpret_cast<EthernetHeader*>(frame.data());
    
    // Check if the frame is for us or broadcast
    if (hdr->dst != local_mac_ && hdr->dst != MacAddress::broadcast()) {
        // Drop frame
        return;
    }

    uint16_t ethertype = utils::net_to_host16(hdr->ethertype);
    auto payload = frame.subspan(sizeof(EthernetHeader));

    switch (static_cast<EtherType>(ethertype)) {
        case EtherType::ARP:
            ArpProtocol::receive(payload);
            break;
        case EtherType::IPv4:
            Ipv4Protocol::receive(payload);
            break;
        case EtherType::IPv6:
            // IPv6 not supported in this stack
            break;
        default:
            std::cerr << "Unknown EtherType: " << std::hex << ethertype << "\n";
            break;
    }
}

void EthernetProtocol::send(std::span<const uint8_t> payload, MacAddress dst, EtherType type) {
    if (!transmit_) {
        std::cerr << "No transmit function set!\n";
        return;
    }

    std::vector<uint8_t> frame(sizeof(EthernetHeader) + payload.size());
    auto* hdr = reinterpret_cast<EthernetHeader*>(frame.data());
    
    hdr->dst = dst;
    hdr->src = local_mac_;
    hdr->ethertype = utils::host_to_net16(static_cast<uint16_t>(type));

    std::memcpy(frame.data() + sizeof(EthernetHeader), payload.data(), payload.size());

    transmit_(frame);
}

// Global pointer for simplicity in routing packets out
EthernetProtocol* g_ethernet = nullptr;

} // namespace tcp_stack
