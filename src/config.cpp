#include "minivpn/config.hpp"

#include <charconv>
#include <iostream>
#include <stdexcept>

namespace minivpn {

namespace {

uint16_t parse_port(std::string_view value) {
    uint16_t port = 0;
    const auto [ptr, ec] =
        std::from_chars(value.data(), value.data() + value.size(), port);
    if (ec != std::errc{} || ptr != value.data() + value.size() || port == 0) {
        throw std::invalid_argument("Invalid port value: " + std::string(value));
    }
    return port;
}

Mode parse_mode(std::string_view value) {
    if (value == "client") {
        return Mode::Client;
    }
    if (value == "server") {
        return Mode::Server;
    }
    throw std::invalid_argument("Invalid mode (expected client|server): " +
                                std::string(value));
}

CipherType parse_cipher(std::string_view value) {
    if (value == "null") {
        return CipherType::Null;
    }
    if (value == "aes-256-gcm") {
        return CipherType::Aes256Gcm;
    }
    if (value == "gost") {
        return CipherType::Gost;
    }
    throw std::invalid_argument(
        "Invalid cipher (expected null|aes-256-gcm|gost): " +
        std::string(value));
}

}  // namespace

void print_usage(std::string_view program_name) {
    std::cout
        << "Usage: " << program_name << " [options]\n\n"
        << "Options:\n"
        << "  --mode <client|server>              Operation mode (default: server)\n"
        << "  --tun <name>                        TUN interface name (default: tun0)\n"
        << "  --tun-cidr <ip/prefix>              TUN IPv4 address (default: 10.0.0.1/24)\n"
        << "  --local-ip <ip>                     Local UDP bind IP (default: 0.0.0.0)\n"
        << "  --local-port <port>                 Local UDP bind port (default: 55555)\n"
        << "  --remote-ip <ip>                    Peer UDP IP (required for client)\n"
        << "  --remote-port <port>                Peer UDP port (default: 55555)\n"
        << "  --cipher <null|aes-256-gcm|gost>    Cipher suite (default: gost)\n"
        << "  -v, --verbose                       Enable debug logging\n"
        << "  -h, --help                          Show this help message\n";
}

std::optional<Config> parse_args(int argc, char* argv[]) {
    Config cfg;

    auto require_value = [&](int& idx, std::string_view flag) -> std::string_view {
        if (idx + 1 >= argc) {
            throw std::invalid_argument("Missing value for argument: " +
                                        std::string(flag));
        }
        return argv[++idx];
    };

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];

        if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return std::nullopt;
        }
        if (arg == "-v" || arg == "--verbose") {
            cfg.verbose = true;
        } else if (arg == "--mode") {
            cfg.mode = parse_mode(require_value(i, arg));
        } else if (arg == "--tun") {
            cfg.tun_name = std::string(require_value(i, arg));
        } else if (arg == "--tun-cidr") {
            cfg.tun_cidr = std::string(require_value(i, arg));
        } else if (arg == "--local-ip") {
            cfg.local_ip = std::string(require_value(i, arg));
        } else if (arg == "--local-port") {
            cfg.local_port = parse_port(require_value(i, arg));
        } else if (arg == "--remote-ip") {
            cfg.remote_ip = std::string(require_value(i, arg));
        } else if (arg == "--remote-port") {
            cfg.remote_port = parse_port(require_value(i, arg));
        } else if (arg == "--cipher") {
            cfg.cipher = parse_cipher(require_value(i, arg));
        } else {
            throw std::invalid_argument("Unknown argument: " + std::string(arg));
        }
    }

    if (cfg.mode == Mode::Client && cfg.remote_ip.empty()) {
        throw std::invalid_argument("--remote-ip is required in client mode");
    }

    return cfg;
}

std::string_view to_string(Mode mode) noexcept {
    switch (mode) {
        case Mode::Client:
            return "client";
        case Mode::Server:
            return "server";
    }
    return "unknown";
}

std::string_view to_string(CipherType cipher) noexcept {
    switch (cipher) {
        case CipherType::Null:
            return "null";
        case CipherType::Aes256Gcm:
            return "aes-256-gcm";
        case CipherType::Gost:
            return "gost";
    }
    return "unknown";
}

}  // namespace minivpn