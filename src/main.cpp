#include "minivpn/cipher.hpp"
#include "minivpn/config.hpp"
#include "minivpn/logger.hpp"
#include "minivpn/tunnel.hpp"

#include <boost/asio/io_context.hpp>
#include <boost/asio/signal_set.hpp>

#include <csignal>
#include <exception>
#include <iostream>
#include <sstream>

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

        std::ostringstream banner;
        banner << "Starting MiniVPN | mode=" << minivpn::to_string(cfg.mode)
               << " tun=" << cfg.tun_name << " (" << cfg.tun_cidr << ")"
               << " local=" << cfg.local_ip << ':' << cfg.local_port;
        if (!cfg.remote_ip.empty()) {
            banner << " remote=" << cfg.remote_ip << ':' << cfg.remote_port;
        }
        banner << " cipher=" << minivpn::to_string(cfg.cipher);
        minivpn::log_info(banner.str());

        boost::asio::io_context io_ctx;
        auto [tx_cipher, rx_cipher] = minivpn::create_psk_cipher_pair(cfg.cipher, cfg.mode);
        minivpn::Tunnel tunnel(io_ctx, cfg, std::move(tx_cipher), std::move(rx_cipher));

        boost::asio::signal_set signals(io_ctx, SIGINT, SIGTERM);
        signals.async_wait([&](const boost::system::error_code& ec, int sig_num) {
            if (!ec) {
                minivpn::log_info("Received signal (" + std::to_string(sig_num) +
                                  "), stopping async tunnel...");
                tunnel.stop();
            }
        });

        tunnel.start();
        io_ctx.run();

        minivpn::log_info("MiniVPN stopped cleanly.");
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "Fatal error: " << ex.what() << '\n';
        return 1;
    }
}