#include "minivpn/tunnel.hpp"
#include "minivpn/logger.hpp"

#include <array>
#include <cerrno>
#include <poll.h>
#include <system_error>
#include <vector>

namespace minivpn {

namespace {
constexpr size_t kMaxPacketBuffer = 2048;
}  // namespace

Tunnel::Tunnel(const Config& cfg, std::unique_ptr<ICipher> cipher)
    : cfg_(cfg),
      cipher_(std::move(cipher)),
      tun_(cfg_.tun_name, cfg_.tun_cidr, TunDevice::kDefaultMtu),
      udp_socket_(io_ctx_) {
    const auto local_addr = boost::asio::ip::make_address(cfg_.local_ip);
    const boost::asio::ip::udp::endpoint local_ep(local_addr, cfg_.local_port);

    udp_socket_.open(local_ep.protocol());
    udp_socket_.set_option(boost::asio::ip::udp::socket::reuse_address(true));
    udp_socket_.bind(local_ep);

    if (!cfg_.remote_ip.empty()) {
        const auto remote_addr = boost::asio::ip::make_address(cfg_.remote_ip);
        peer_endpoint_.emplace(remote_addr, cfg_.remote_port);
    }

    log_info("UDP transport bound to " + cfg_.local_ip + ":" +
             std::to_string(cfg_.local_port) +
             " (cipher=" + std::string(cipher_->name()) + ")");
}

void Tunnel::run(const std::atomic<bool>& stop_flag) {
    std::array<struct pollfd, 2> fds{};
    fds[0].fd = tun_.fd();
    fds[0].events = POLLIN;
    fds[1].fd = udp_socket_.native_handle();
    fds[1].events = POLLIN;

    while (!stop_flag.load(std::memory_order_acquire)) {
        const int ready = ::poll(fds.data(), fds.size(), 200);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw std::system_error(errno, std::generic_category(), "poll() failed");
        }
        if (ready == 0) {
            continue;
        }

        if ((fds[0].revents & POLLIN) != 0) {
            handle_tun_readable();
        }
        if ((fds[1].revents & POLLIN) != 0) {
            handle_udp_readable();
        }
    }
}

void Tunnel::handle_tun_readable() {
    std::array<uint8_t, kMaxPacketBuffer> raw_buf{};
    const ssize_t n = tun_.read_packet(raw_buf);
    if (n <= 0) {
        return;
    }

    if (!peer_endpoint_.has_value()) {
        log_debug("Dropping outbound packet: peer endpoint is not established yet");
        return;
    }

    std::vector<uint8_t> wire_payload;
    cipher_->encrypt(std::span<const uint8_t>(raw_buf.data(), static_cast<size_t>(n)),
                     {}, 0, wire_payload);

    boost::system::error_code ec;
    udp_socket_.send_to(boost::asio::buffer(wire_payload), *peer_endpoint_, 0, ec);
    if (ec) {
        log_warn("UDP send_to error: " + ec.message());
    } else {
        log_debug("TUN -> UDP: " + std::to_string(n) + " bytes");
    }
}

void Tunnel::handle_udp_readable() {
    std::array<uint8_t, kMaxPacketBuffer> udp_buf{};
    boost::asio::ip::udp::endpoint sender;
    boost::system::error_code ec;

    const size_t n = udp_socket_.receive_from(
        boost::asio::buffer(udp_buf), sender, 0, ec);
    if (ec || n == 0) {
        if (ec && ec != boost::asio::error::interrupted) {
            log_warn("UDP receive_from error: " + ec.message());
        }
        return;
    }

    // В режиме сервера запоминаем адрес клиента по первому пришедшему пакету
    if (cfg_.mode == Mode::Server) {
        if (!peer_endpoint_.has_value() || *peer_endpoint_ != sender) {
            peer_endpoint_ = sender;
            log_info("Peer endpoint updated: " + sender.address().to_string() +
                     ":" + std::to_string(sender.port()));
        }
    }

    std::vector<uint8_t> ip_packet;
    if (!cipher_->decrypt(std::span<const uint8_t>(udp_buf.data(), n),
                          {}, 0, ip_packet)) {
        log_warn("Packet decryption/authentication failed, dropping");
        return;
    }

    if (!ip_packet.empty()) {
        (void)tun_.write_packet(ip_packet);
        log_debug("UDP -> TUN: " + std::to_string(ip_packet.size()) + " bytes");
    }
}

}  // namespace minivpn