#pragma once

#include <cstdint>
#include <arpa/inet.h> // For htons, ntohs, htonl, ntohl
#include <span>
#include <numeric>

namespace tcp_stack::utils {

inline uint16_t host_to_net16(uint16_t v) { return htons(v); }
inline uint16_t net_to_host16(uint16_t v) { return ntohs(v); }
inline uint32_t host_to_net32(uint32_t v) { return htonl(v); }
inline uint32_t net_to_host32(uint32_t v) { return ntohl(v); }

// Standard Internet Checksum (RFC 1071)
inline uint16_t checksum(std::span<const uint8_t> data, uint32_t initial_sum = 0) {
    uint32_t sum = initial_sum;
    const uint16_t* ptr = reinterpret_cast<const uint16_t*>(data.data());
    size_t len = data.size();

    while (len > 1) {
        sum += *ptr++;
        len -= 2;
    }

    if (len > 0) {
        uint16_t leftover = 0;
        *reinterpret_cast<uint8_t*>(&leftover) = *reinterpret_cast<const uint8_t*>(ptr);
        sum += leftover;
    }

    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }

    return static_cast<uint16_t>(~sum);
}

} // namespace tcp_stack::utils
