#pragma once

#include <string>
#include <vector>
#include <cstdint>
#include <span>

namespace tcp_stack {

class TapDevice {
public:
    explicit TapDevice(const std::string& dev_name);
    ~TapDevice();

    // Disable copy
    TapDevice(const TapDevice&) = delete;
    TapDevice& operator=(const TapDevice&) = delete;

    // Enable move
    TapDevice(TapDevice&& other) noexcept;
    TapDevice& operator=(TapDevice&& other) noexcept;

    // Read an ethernet frame. Blocks until a frame is available.
    // Returns the number of bytes read.
    ssize_t read(std::span<uint8_t> buffer);

    // Write an ethernet frame.
    // Returns the number of bytes written.
    ssize_t write(std::span<const uint8_t> buffer);

    const std::string& name() const { return dev_name_; }
    int fd() const { return fd_; }

private:
    int fd_{-1};
    std::string dev_name_;
};

} // namespace tcp_stack
