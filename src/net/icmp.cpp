#include "net/icmp.hpp"
#include "net/ipv4.hpp"
#include "core/utils.hpp"
#include <iostream>
#include <vector>
#include <cstring>

namespace tcp_stack {

constexpr uint8_t ICMP_TYPE_ECHO_REPLY = 0;
constexpr uint8_t ICMP_TYPE_ECHO_REQUEST = 8;

void IcmpProtocol::receive(std::span<uint8_t> packet, Ipv4Address src_ip) {
    if (packet.size() < sizeof(Icmpv4Header)) {
        std::cerr << "ICMP packet too small\n";
        return;
    }

    auto* hdr = reinterpret_cast<Icmpv4Header*>(packet.data());

    if (utils::checksum(packet) != 0) {
        std::cerr << "ICMP packet has invalid checksum\n";
        return;
    }

    if (hdr->type == ICMP_TYPE_ECHO_REQUEST) {
        std::cout << "ICMP Echo Request from " << src_ip.to_string() << "\n";
        auto payload = packet.subspan(sizeof(Icmpv4Header));
        send_echo_reply(payload, src_ip, hdr->id, hdr->seq);
    }
}

void IcmpProtocol::send_echo_reply(std::span<const uint8_t> request_payload, Ipv4Address dst_ip, uint16_t id, uint16_t seq) {
    std::vector<uint8_t> packet(sizeof(Icmpv4Header) + request_payload.size());
    auto* hdr = reinterpret_cast<Icmpv4Header*>(packet.data());

    hdr->type = ICMP_TYPE_ECHO_REPLY;
    hdr->code = 0;
    hdr->checksum = 0;
    hdr->id = id;
    hdr->seq = seq;

    std::memcpy(packet.data() + sizeof(Icmpv4Header), request_payload.data(), request_payload.size());

    hdr->checksum = utils::checksum(std::span<uint8_t>(packet.data(), packet.size()));

    Ipv4Protocol::send(packet, dst_ip, Ipv4ProtocolType::ICMP);
}

} // namespace tcp_stack
