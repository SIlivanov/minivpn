#include "minivpn/cipher.hpp"
#include "minivpn/config.hpp"
#include "minivpn/logger.hpp"
#include "minivpn/tunnel.hpp"

#include <atomic>
#include <csignal>
#include <exception>
#include <iostream>
#include <sstream>

namespace {
std::atomic<bool> g_stop_requested{false};

void signal_handler(int /*signum*/) noexcept {
    g_stop_requested.store(true, std::memory_order_release);
}
}  // namespace

int main(int argc, char* argv[]) {
    try {
        const auto cfg_opt = minivpn::parse_args(argc, argv);
        if (!cfg_opt.has_value()) {
            return 0;
        }
        const auto& cfg = *cfg_opt;

        if (cfg.verbose) {
            minivpn::Logger::instance().set_level(minivpn::LogLevel::Debug);
        }

        std::signal(SIGINT, signal_handler);
        std::signal(SIGTERM, signal_handler);

        std::ostringstream banner;
        banner << "Starting MiniVPN | mode=" << minivpn::to_string(cfg.mode)
               << " tun=" << cfg.tun_name << " (" << cfg.tun_cidr << ")"
               << " local=" << cfg.local_ip << ':' << cfg.local_port;
        if (!cfg.remote_ip.empty()) {
            banner << " remote=" << cfg.remote_ip << ':' << cfg.remote_port;
        }
        banner << " cipher=" << minivpn::to_string(cfg.cipher);
        minivpn::log_info(banner.str());

        auto cipher = minivpn::create_cipher(cfg.cipher);
        minivpn::Tunnel tunnel(cfg, std::move(cipher));
        tunnel.run(g_stop_requested);

        minivpn::log_info("MiniVPN stopped cleanly.");
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "Fatal error: " << ex.what() << '\n';
        return 1;
    }
}