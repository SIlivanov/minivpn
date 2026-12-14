#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace minivpn {

enum class Mode {
    Client,
    Server
};

enum class CipherType {
    Null,
    Aes256Gcm,
    Gost
};

struct Config {
    Mode mode{Mode::Server};
    std::string tun_name{"tun0"};
    std::string tun_cidr{"10.0.0.1/24"};
    std::string local_ip{"0.0.0.0"};
    uint16_t local_port{55555};
    std::string remote_ip{};
    uint16_t remote_port{55555};
    CipherType cipher{CipherType::Gost};
    bool verbose{false};
};

std::optional<Config> parse_args(int argc, char* argv[]);
void print_usage(std::string_view program_name);

std::string_view to_string(Mode mode) noexcept;
std::string_view to_string(CipherType cipher) noexcept;

}  // namespace minivpn