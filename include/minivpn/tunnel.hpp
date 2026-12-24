#pragma once

#include "minivpn/cipher.hpp"
#include "minivpn/config.hpp"
#include "minivpn/packet_codec.hpp"
#include "minivpn/tun_device.hpp"

#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/udp.hpp>
#include <boost/asio/posix/stream_descriptor.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace minivpn {

class Tunnel {
public:
    Tunnel(boost::asio::io_context& io_ctx,
           const Config& cfg,
           std::unique_ptr<ICipher> tx_cipher,
           std::unique_ptr<ICipher> rx_cipher);

    Tunnel(const Tunnel&) = delete;
    Tunnel& operator=(const Tunnel&) = delete;

    void start();
    void stop();

private:
    struct UdpOutgoing {
        boost::asio::ip::udp::endpoint endpoint;
        std::vector<uint8_t> data;
    };

    static constexpr size_t kMaxTunBuffer = 2048;
    static constexpr size_t kMaxUdpBuffer = kHeaderSize + kMaxPayloadSize + 64;
    static constexpr size_t kMaxQueueDepth = 256;

    void do_tun_read();
    void do_udp_read();
    void do_udp_send();
    void do_tun_write();

    void on_tun_packet(std::span<const uint8_t> plaintext);
    void on_udp_datagram(std::span<const uint8_t> datagram,
                         const boost::asio::ip::udp::endpoint& sender);

    void enqueue_udp_send(const boost::asio::ip::udp::endpoint& endpoint,
                          std::vector<uint8_t> frame);
    void enqueue_tun_write(std::vector<uint8_t> packet);

    Config cfg_;
    std::unique_ptr<ICipher> tx_cipher_;
    std::unique_ptr<ICipher> rx_cipher_;
    TunDevice tun_;
    boost::asio::io_context& io_ctx_;
    boost::asio::posix::stream_descriptor tun_stream_;
    boost::asio::ip::udp::socket udp_socket_;

    std::optional<boost::asio::ip::udp::endpoint> peer_endpoint_;
    boost::asio::ip::udp::endpoint udp_sender_ep_;

    std::array<uint8_t, kMaxTunBuffer> tun_read_buf_{};
    std::array<uint8_t, kMaxUdpBuffer> udp_read_buf_{};

    std::deque<UdpOutgoing> udp_send_queue_;
    std::deque<std::vector<uint8_t>> tun_write_queue_;

    uint64_t tx_seq_num_{1};  // 0 зарезервирован для будущей логики ReplayWindow
    bool stopped_{false};
};

}  // namespace minivpn