#include "tap_device.hpp"
#include <stdexcept>
#include <system_error>
#include <cstring>

#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <linux/if.h>
#include <linux/if_tun.h>

namespace tcp_stack {

TapDevice::TapDevice(const std::string& dev_name) : dev_name_(dev_name) {
    if ((fd_ = ::open("/dev/net/tun", O_RDWR)) < 0) {
        throw std::system_error(errno, std::system_category(), "Failed to open /dev/net/tun");
    }

    struct ifreq ifr = {};
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI; // TAP device, no packet info
    std::strncpy(ifr.ifr_name, dev_name_.c_str(), IFNAMSIZ - 1);

    if (::ioctl(fd_, TUNSETIFF, reinterpret_cast<void*>(&ifr)) < 0) {
        ::close(fd_);
        throw std::system_error(errno, std::system_category(), "Failed to ioctl TUNSETIFF");
    }

    // Keep the actual device name allocated
    dev_name_ = ifr.ifr_name;
}

TapDevice::~TapDevice() {
    if (fd_ >= 0) {
        ::close(fd_);
    }
}

TapDevice::TapDevice(TapDevice&& other) noexcept 
    : fd_(other.fd_), dev_name_(std::move(other.dev_name_)) {
    other.fd_ = -1;
}

TapDevice& TapDevice::operator=(TapDevice&& other) noexcept {
    if (this != &other) {
        if (fd_ >= 0) ::close(fd_);
        fd_ = other.fd_;
        dev_name_ = std::move(other.dev_name_);
        other.fd_ = -1;
    }
    return *this;
}

ssize_t TapDevice::read(std::span<uint8_t> buffer) {
    ssize_t n = ::read(fd_, buffer.data(), buffer.size());
    if (n < 0) {
        throw std::system_error(errno, std::system_category(), "Failed to read from TAP device");
    }
    return n;
}

ssize_t TapDevice::write(std::span<const uint8_t> buffer) {
    ssize_t n = ::write(fd_, buffer.data(), buffer.size());
    if (n < 0) {
        throw std::system_error(errno, std::system_category(), "Failed to write to TAP device");
    }
    return n;
}

} // namespace tcp_stack
