#include "net/ipv4.hpp"
#include "net/icmp.hpp"
#include "net/tcp.hpp"
#include "net/ethernet.hpp"
#include "net/arp.hpp"
#include "core/utils.hpp"
#include <iostream>
#include <vector>

namespace tcp_stack {

Ipv4Address Ipv4Protocol::local_ip_{0};
uint16_t Ipv4Protocol::id_counter_ = 0;
extern EthernetProtocol* g_ethernet; // Declared in ethernet.cpp

void Ipv4Protocol::init(Ipv4Address local_ip) {
    local_ip_ = local_ip;
}

void Ipv4Protocol::receive(std::span<uint8_t> frame) {
    if (frame.size() < sizeof(Ipv4Header)) {
        std::cerr << "IPv4 packet too small\n";
        return;
    }

    auto* hdr = reinterpret_cast<Ipv4Header*>(frame.data());
    
    // Check version (must be 4)
    if ((hdr->version_ihl >> 4) != 4) {
        std::cerr << "IPv4 packet has invalid version\n";
        return;
    }

    // Check header length
    size_t ihl = (hdr->version_ihl & 0x0F) * 4;
    if (ihl < sizeof(Ipv4Header) || ihl > frame.size()) {
        std::cerr << "IPv4 packet has invalid IHL\n";
        return;
    }

    // Verify checksum
    if (utils::checksum(frame.subspan(0, ihl)) != 0) {
        std::cerr << "IPv4 packet has invalid checksum\n";
        return;
    }

    // Only process packets meant for us or broadcast
    if (hdr->dst_ip != local_ip_ && hdr->dst_ip != Ipv4Address::broadcast()) {
        return; 
    }

    auto payload = frame.subspan(ihl, utils::net_to_host16(hdr->total_length) - ihl);

    switch (static_cast<Ipv4ProtocolType>(hdr->protocol)) {
        case Ipv4ProtocolType::ICMP:
            IcmpProtocol::receive(payload, hdr->src_ip);
            break;
        case Ipv4ProtocolType::TCP:
            TcpProtocol::receive(payload, hdr->src_ip, hdr->dst_ip);
            break;
        case Ipv4ProtocolType::UDP:
            // UDP not supported
            break;
        default:
            std::cerr << "Unknown IPv4 protocol: " << static_cast<int>(hdr->protocol) << "\n";
            break;
    }
}

void Ipv4Protocol::send(std::span<const uint8_t> payload, Ipv4Address dst_ip, Ipv4ProtocolType proto) {
    if (!g_ethernet) return;

    std::vector<uint8_t> packet(sizeof(Ipv4Header) + payload.size());
    auto* hdr = reinterpret_cast<Ipv4Header*>(packet.data());

    hdr->version_ihl = (4 << 4) | (sizeof(Ipv4Header) / 4);
    hdr->tos = 0;
    hdr->total_length = utils::host_to_net16(packet.size());
    hdr->id = utils::host_to_net16(id_counter_++);
    hdr->flags_frag = 0; // Flags = 0, Fragment Offset = 0
    hdr->ttl = 64;
    hdr->protocol = static_cast<uint8_t>(proto);
    hdr->checksum = 0;
    hdr->src_ip = local_ip_;
    hdr->dst_ip = dst_ip;

    hdr->checksum = utils::checksum(std::span<uint8_t>(packet.data(), sizeof(Ipv4Header)));

    // Since we don't have a real routing table, just broadcast if we don't know the MAC.
    // Or we should send an ARP request. For simplicity, broadcast works on a point-to-point TAP,
    // but a real implementation would use the ARP cache or send ARP request and queue packet.
    // Let's assume we can just broadcast or we send the packet. On a TAP interface, it doesn't matter much.
    // Actually, let's send to broadcast MAC. The proper way is ARP lookup.
    // We'll just broadcast for now.
    g_ethernet->send(packet, MacAddress::broadcast(), EtherType::IPv4);
}

} // namespace tcp_stack
