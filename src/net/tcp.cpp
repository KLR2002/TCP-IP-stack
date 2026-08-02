#include "net/tcp.hpp"
#include "net/ipv4.hpp"
#include "core/utils.hpp"
#include <iostream>
#include <vector>
#include <cstring>

namespace tcp_stack {

#pragma pack(push, 1)
struct TcpPseudoHeader {
    Ipv4Address src_ip;
    Ipv4Address dst_ip;
    uint8_t reserved;
    uint8_t protocol;
    uint16_t tcp_length;
};
#pragma pack(pop)

void TcpProtocol::receive(std::span<uint8_t> packet, Ipv4Address src_ip, Ipv4Address dst_ip) {
    if (packet.size() < sizeof(TcpHeader)) {
        std::cerr << "TCP packet too small\n";
        return;
    }

    auto* hdr = reinterpret_cast<TcpHeader*>(packet.data());
    size_t data_offset = (hdr->data_offset_res >> 4) * 4;

    if (data_offset < sizeof(TcpHeader) || data_offset > packet.size()) {
        std::cerr << "TCP packet has invalid data offset\n";
        return;
    }

    // Pseudo-header for checksum
    TcpPseudoHeader ph{};
    ph.src_ip = src_ip;
    ph.dst_ip = dst_ip;
    ph.reserved = 0;
    ph.protocol = static_cast<uint8_t>(Ipv4ProtocolType::TCP);
    ph.tcp_length = utils::host_to_net16(packet.size());

    // Calculate checksum
    uint32_t sum = 0;
    auto* ph_ptr = reinterpret_cast<const uint16_t*>(&ph);
    for (size_t i = 0; i < sizeof(TcpPseudoHeader)/2; ++i) {
        sum += ph_ptr[i];
    }
    
    // The checksum in the packet must be 0 for verification, or we just verify the checksum over everything yields 0 (or ~0)
    // Actually standard utils::checksum returns 0 if verified when including the original checksum.
    if (utils::checksum(packet, sum) != 0) {
        std::cerr << "TCP packet has invalid checksum\n";
        return;
    }

    uint16_t src_port = utils::net_to_host16(hdr->src_port);
    uint16_t dst_port = utils::net_to_host16(hdr->dst_port);
    uint32_t seq = utils::net_to_host32(hdr->seq);
    uint32_t ack = utils::net_to_host32(hdr->ack);

    std::cout << "TCP packet from port " << src_port << " to " << dst_port 
              << " seq=" << seq << " ack=" << ack << " flags=" << std::hex << (int)hdr->flags << std::dec << "\n";

    // Simple responder: if it's a SYN to port 8080, reply with SYN-ACK
    if (dst_port == 8080) {
        if (hdr->flags & TCP_SYN) {
            std::cout << "Received SYN, sending SYN-ACK\n";
            send(dst_ip, src_ip, 8080, src_port, 1000, seq + 1, TCP_SYN | TCP_ACK, {});
        } else if (hdr->flags & TCP_PSH) {
            std::cout << "Received Data, sending ACK and echoing\n";
            auto payload = packet.subspan(data_offset);
            send(dst_ip, src_ip, 8080, src_port, ack, seq + payload.size(), TCP_ACK, {});
            // Echo data back
            send(dst_ip, src_ip, 8080, src_port, ack, seq + payload.size(), TCP_ACK | TCP_PSH, payload);
        } else if (hdr->flags & TCP_FIN) {
            std::cout << "Received FIN, sending ACK\n";
            send(dst_ip, src_ip, 8080, src_port, ack, seq + 1, TCP_ACK | TCP_FIN, {});
        }
    } else {
        // Send RST for closed ports
        if (!(hdr->flags & TCP_RST)) {
            send(dst_ip, src_ip, dst_port, src_port, ack, seq + (hdr->flags & TCP_SYN ? 1 : 0), TCP_RST | TCP_ACK, {});
        }
    }
}

void TcpProtocol::send(Ipv4Address src_ip, Ipv4Address dst_ip, uint16_t src_port, uint16_t dst_port, 
                       uint32_t seq, uint32_t ack, uint8_t flags, std::span<const uint8_t> payload) {
    std::vector<uint8_t> packet(sizeof(TcpHeader) + payload.size());
    auto* hdr = reinterpret_cast<TcpHeader*>(packet.data());

    hdr->src_port = utils::host_to_net16(src_port);
    hdr->dst_port = utils::host_to_net16(dst_port);
    hdr->seq = utils::host_to_net32(seq);
    hdr->ack = utils::host_to_net32(ack);
    hdr->data_offset_res = (sizeof(TcpHeader) / 4) << 4;
    hdr->flags = flags;
    hdr->window_size = utils::host_to_net16(65535);
    hdr->checksum = 0;
    hdr->urgent_ptr = 0;

    std::memcpy(packet.data() + sizeof(TcpHeader), payload.data(), payload.size());

    // Calculate checksum
    TcpPseudoHeader ph{};
    ph.src_ip = src_ip;
    ph.dst_ip = dst_ip;
    ph.reserved = 0;
    ph.protocol = static_cast<uint8_t>(Ipv4ProtocolType::TCP);
    ph.tcp_length = utils::host_to_net16(packet.size());

    uint32_t sum = 0;
    auto* ph_ptr = reinterpret_cast<const uint16_t*>(&ph);
    for (size_t i = 0; i < sizeof(TcpPseudoHeader)/2; ++i) {
        sum += ph_ptr[i];
    }

    hdr->checksum = utils::checksum(std::span<uint8_t>(packet.data(), packet.size()), sum);

    Ipv4Protocol::send(packet, dst_ip, Ipv4ProtocolType::TCP);
}

} // namespace tcp_stack
