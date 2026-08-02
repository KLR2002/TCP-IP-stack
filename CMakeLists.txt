cmake_minimum_required(VERSION 3.20)
project(tcp_stack LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF) # Use strict C++20

# Add compiler warnings
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -Wextra -Wpedantic -Wno-unused-parameter")

# Core sources
set(CORE_SRCS
    src/core/tap_device.cpp
)

# Network sources
set(NET_SRCS
    src/net/ethernet.cpp
    src/net/arp.cpp
    src/net/ipv4.cpp
    src/net/icmp.cpp
    src/net/tcp.cpp
)

# Include directories
include_directories(src)

# Main executable
add_executable(tcp_stack src/main.cpp ${CORE_SRCS} ${NET_SRCS})
