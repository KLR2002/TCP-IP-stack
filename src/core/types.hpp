#pragma once

#include <cstdint>
#include <array>
#include <string>
#include <format>
#include <stdexcept>
#include <string_view>

namespace tcp_stack {

struct MacAddress {
    std::array<uint8_t, 6> mac;

    bool operator==(const MacAddress& other) const = default;
    
    std::string to_string() const {
        return std::format("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    }

    static MacAddress broadcast() {
        return MacAddress{{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}};
    }
    
    static MacAddress zero() {
        return MacAddress{{0, 0, 0, 0, 0, 0}};
    }
};

struct Ipv4Address {
    uint32_t addr; // Stored in Host Byte Order for easier manipulation, but we must be careful when writing to headers. Wait, actually Network Byte Order might be better, or we explicitly convert.
                   // Let's store in Network Byte Order (Big Endian) to match packet formats directly.
                   
    bool operator==(const Ipv4Address& other) const = default;

    std::string to_string() const {
        const uint8_t* p = reinterpret_cast<const uint8_t*>(&addr);
        return std::format("{}.{}.{}.{}", p[0], p[1], p[2], p[3]);
    }

    static Ipv4Address from_string(std::string_view str) {
        uint32_t result = 0;
        uint8_t* p = reinterpret_cast<uint8_t*>(&result);
        int octet = 0;
        uint8_t current = 0;
        for (char c : str) {
            if (c == '.') {
                p[octet++] = current;
                current = 0;
                if (octet >= 4) throw std::invalid_argument("Invalid IP format");
            } else if (c >= '0' && c <= '9') {
                current = current * 10 + (c - '0');
            } else {
                throw std::invalid_argument("Invalid IP format");
            }
        }
        if (octet != 3) throw std::invalid_argument("Invalid IP format");
        p[octet] = current;
        return Ipv4Address{result};
    }
    
    static Ipv4Address broadcast() {
        return Ipv4Address{0xffffffff}; // 255.255.255.255
    }
    
    static Ipv4Address zero() {
        return Ipv4Address{0}; // 0.0.0.0
    }
};

} // namespace tcp_stack
