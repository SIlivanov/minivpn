#pragma once

#include "minivpn/cipher.hpp"
#include "minivpn/config.hpp"
#include "minivpn/tun_device.hpp"

#include <boost/asio/ip/udp.hpp>
#include <atomic>
#include <memory>
#include <optional>

namespace minivpn {

class Tunnel {
public:
    Tunnel(const Config& cfg, std::unique_ptr<ICipher> cipher);

    void run(const std::atomic<bool>& stop_flag);

private:
    void handle_tun_readable();
    void handle_udp_readable();

    Config cfg_;
    std::unique_ptr<ICipher> cipher_;
    TunDevice tun_;
    boost::asio::io_context io_ctx_;
    boost::asio::ip::udp::socket udp_socket_;
    std::optional<boost::asio::ip::udp::endpoint> peer_endpoint_;
};

}  // namespace minivpn