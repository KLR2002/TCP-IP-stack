#include "core/tap_device.hpp"
#include "net/ethernet.hpp"
#include "net/arp.hpp"
#include "net/ipv4.hpp"

#include <iostream>
#include <vector>

using namespace tcp_stack;

// Forward declaration of the global pointer
namespace tcp_stack {
    extern EthernetProtocol* g_ethernet;
}

int main() {
    try {
        TapDevice tap("tap0");
        std::cout << "Successfully opened TAP device: " << tap.name() << "\n";
        
        // Define our MAC and IP
        MacAddress local_mac{{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}};
        Ipv4Address local_ip = Ipv4Address::from_string("10.0.0.4");
        
        EthernetProtocol eth(local_mac);
        g_ethernet = &eth;
        
        eth.set_transmit_func([&tap](std::span<const uint8_t> frame) {
            tap.write(frame);
        });
        
        ArpProtocol::init(local_ip, local_mac);
        Ipv4Protocol::init(local_ip);
        
        std::cout << "Stack initialized.\n";
        std::cout << "IP: " << local_ip.to_string() << "\n";
        std::cout << "MAC: " << local_mac.to_string() << "\n";
        std::cout << "Listening for packets...\n";
        
        std::vector<uint8_t> buffer(65535);
        while (true) {
            ssize_t bytes_read = tap.read(buffer);
            if (bytes_read > 0) {
                eth.receive(std::span<uint8_t>(buffer.data(), bytes_read));
            }
        }
        
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    }
    
    return 0;
}
