#include "net/arp.hpp"
#include "net/ethernet.hpp"
#include "core/utils.hpp"
#include <iostream>
#include <vector>

namespace tcp_stack {

constexpr uint16_t ARP_HW_ETHERNET = 1;
constexpr uint16_t ARP_OP_REQUEST = 1;
constexpr uint16_t ARP_OP_REPLY = 2;

Ipv4Address ArpProtocol::local_ip_{0};
MacAddress ArpProtocol::local_mac_{{0,0,0,0,0,0}};

extern EthernetProtocol* g_ethernet; // Declared in ethernet.cpp

void ArpProtocol::init(Ipv4Address local_ip, MacAddress local_mac) {
    local_ip_ = local_ip;
    local_mac_ = local_mac;
}

void ArpProtocol::receive(std::span<uint8_t> frame) {
    if (frame.size() < sizeof(ArpHeader)) {
        std::cerr << "ARP packet too small\n";
        return;
    }

    auto* hdr = reinterpret_cast<ArpHeader*>(frame.data());
    uint16_t hw_type = utils::net_to_host16(hdr->hw_type);
    uint16_t proto_type = utils::net_to_host16(hdr->proto_type);
    uint16_t opcode = utils::net_to_host16(hdr->opcode);

    if (hw_type != ARP_HW_ETHERNET || proto_type != static_cast<uint16_t>(EtherType::IPv4)) {
        return; // Unsupported hardware/protocol type
    }

    if (hdr->target_ip == local_ip_) {
        // Someone is asking for our MAC or replying to us
        
        // Basic ARP cache update would go here
        
        if (opcode == ARP_OP_REQUEST) {
            std::cout << "ARP Request from " << hdr->sender_ip.to_string() << "\n";
            send_reply(hdr->sender_ip, hdr->sender_mac);
        } else if (opcode == ARP_OP_REPLY) {
            std::cout << "ARP Reply from " << hdr->sender_ip.to_string() << " is " << hdr->sender_mac.to_string() << "\n";
            // Update ARP table here (omitted for simple demo)
        }
    }
}

void ArpProtocol::send_reply(Ipv4Address target_ip, MacAddress target_mac) {
    if (!g_ethernet) return;

    std::vector<uint8_t> packet(sizeof(ArpHeader));
    auto* hdr = reinterpret_cast<ArpHeader*>(packet.data());
    
    hdr->hw_type = utils::host_to_net16(ARP_HW_ETHERNET);
    hdr->proto_type = utils::host_to_net16(static_cast<uint16_t>(EtherType::IPv4));
    hdr->hw_len = 6;
    hdr->proto_len = 4;
    hdr->opcode = utils::host_to_net16(ARP_OP_REPLY);
    hdr->sender_mac = local_mac_;
    hdr->sender_ip = local_ip_;
    hdr->target_mac = target_mac;
    hdr->target_ip = target_ip;

    g_ethernet->send(packet, target_mac, EtherType::ARP);
}

void ArpProtocol::send_request(Ipv4Address target_ip) {
    if (!g_ethernet) return;

    std::vector<uint8_t> packet(sizeof(ArpHeader));
    auto* hdr = reinterpret_cast<ArpHeader*>(packet.data());
    
    hdr->hw_type = utils::host_to_net16(ARP_HW_ETHERNET);
    hdr->proto_type = utils::host_to_net16(static_cast<uint16_t>(EtherType::IPv4));
    hdr->hw_len = 6;
    hdr->proto_len = 4;
    hdr->opcode = utils::host_to_net16(ARP_OP_REQUEST);
    hdr->sender_mac = local_mac_;
    hdr->sender_ip = local_ip_;
    hdr->target_mac = MacAddress::zero();
    hdr->target_ip = target_ip;

    g_ethernet->send(packet, MacAddress::broadcast(), EtherType::ARP);
}

} // namespace tcp_stack
