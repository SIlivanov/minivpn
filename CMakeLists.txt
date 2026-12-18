cmake_minimum_required(VERSION 3.20)
project(minivpn VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(Threads REQUIRED)
find_package(Boost 1.74 REQUIRED)
find_package(OpenSSL 3.0 REQUIRED)

add_library(minivpn_core STATIC
    src/cipher.cpp
    src/config.cpp
    src/logger.cpp
    src/packet_codec.cpp
    src/tun_device.cpp
    src/tunnel.cpp
)

target_include_directories(minivpn_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(minivpn_core
    PUBLIC
        Boost::boost
        OpenSSL::Crypto
        Threads::Threads
)

target_compile_options(minivpn_core
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
)

add_executable(minivpn src/main.cpp)

target_link_libraries(minivpn
    PRIVATE
        minivpn_core
)

target_compile_options(minivpn
    PRIVATE
        -Wall
        -Wextra
        -Wpedantic
)