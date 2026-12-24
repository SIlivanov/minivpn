#include "minivpn/tunnel.hpp"
#include "minivpn/logger.hpp"

#include <boost/asio/buffer.hpp>
#include <boost/asio/write.hpp>
#include <boost/system/error_code.hpp>
#include <boost/system/system_error.hpp>

#include <unistd.h>
#include <utility>

namespace minivpn {

Tunnel::Tunnel(boost::asio::io_context& io_ctx,
               const Config& cfg,
               std::unique_ptr<ICipher> tx_cipher,
               std::unique_ptr<ICipher> rx_cipher)
    : cfg_(cfg),
      tx_cipher_(std::move(tx_cipher)),
      rx_cipher_(std::move(rx_cipher)),
      tun_(cfg_.tun_name, cfg_.tun_cidr, TunDevice::kDefaultMtu),
      io_ctx_(io_ctx),
      tun_stream_(io_ctx_),
      udp_socket_(io_ctx_) {
    if (!tx_cipher_ || !rx_cipher_) {
        throw std::invalid_argument("Tunnel requires valid tx and rx ciphers");
    }
    const int tun_fd = tun_.release_fd();
    boost::system::error_code assign_ec;
    tun_stream_.assign(tun_fd, assign_ec);
    if (assign_ec) {
        ::close(tun_fd);
        throw boost::system::system_error(
            assign_ec, "Failed to assign TUN fd to Boost.Asio");
    }
    tun_stream_.non_blocking(true);

    const auto local_addr = boost::asio::ip::make_address(cfg_.local_ip);
    const boost::asio::ip::udp::endpoint local_ep(local_addr, cfg_.local_port);

    udp_socket_.open(local_ep.protocol());
    udp_socket_.set_option(boost::asio::ip::udp::socket::reuse_address(true));
    udp_socket_.bind(local_ep);
    udp_socket_.non_blocking(true);

    if (!cfg_.remote_ip.empty()) {
        const auto remote_addr = boost::asio::ip::make_address(cfg_.remote_ip);
        peer_endpoint_.emplace(remote_addr, cfg_.remote_port);
    }

    log_info("Async tunnel ready on '" + tun_.name() + "', UDP " +
             cfg_.local_ip + ":" + std::to_string(cfg_.local_port) +
             " (cipher=" + std::string(tx_cipher_->name()) + ")");
}

void Tunnel::start() {
    stopped_ = false;
    do_tun_read();
    do_udp_read();
}

void Tunnel::stop() {
    if (stopped_) {
        return;
    }
    stopped_ = true;

    boost::system::error_code ec;
    tun_stream_.cancel(ec);
    tun_stream_.close(ec);
    udp_socket_.cancel(ec);
    udp_socket_.close(ec);

    udp_send_queue_.clear();
    tun_write_queue_.clear();
}

void Tunnel::do_tun_read() {
    if (stopped_) {
        return;
    }

    tun_stream_.async_read_some(
        boost::asio::buffer(tun_read_buf_),
        [this](const boost::system::error_code& ec, std::size_t bytes_read) {
            if (ec == boost::asio::error::operation_aborted || stopped_) {
                return;
            }
            if (ec) {
                log_warn("TUN async_read_some error: " + ec.message());
                if (ec == boost::asio::error::bad_descriptor ||
                    ec == boost::asio::error::eof) {
                    return;
                }
            } else if (bytes_read > 0) {
                on_tun_packet(
                    std::span<const uint8_t>(tun_read_buf_.data(), bytes_read));
            }
            do_tun_read();
        });
}

void Tunnel::do_udp_read() {
    if (stopped_) {
        return;
    }

    udp_socket_.async_receive_from(
        boost::asio::buffer(udp_read_buf_),
        udp_sender_ep_,
        [this](const boost::system::error_code& ec, std::size_t bytes_recvd) {
            if (ec == boost::asio::error::operation_aborted || stopped_) {
                return;
            }
            if (ec) {
                log_warn("UDP async_receive_from error: " + ec.message());
                if (ec == boost::asio::error::bad_descriptor) {
                    return;
                }
            } else if (bytes_recvd > 0) {
                on_udp_datagram(
                    std::span<const uint8_t>(udp_read_buf_.data(), bytes_recvd),
                    udp_sender_ep_);
            }
            do_udp_read();
        });
}

void Tunnel::on_tun_packet(std::span<const uint8_t> plaintext) {
    if (!peer_endpoint_.has_value()) {
        log_debug("Dropping outbound packet: peer endpoint is not established yet");
        return;
    }

    PacketHeader header{};
    header.magic = kProtocolMagic;
    header.version = kProtocolVersion;
    header.msg_type = MsgType::Data;
    header.key_id = 0;  // слот активного ключа передачи
    header.seq_num = tx_seq_num_++;

    std::array<uint8_t, kHeaderSize> encoded_header{};
    PacketCodec::encode_header(header, encoded_header);

    std::vector<uint8_t> ciphertext;
    tx_cipher_->encrypt(plaintext, encoded_header, header.seq_num, ciphertext);

    std::vector<uint8_t> frame =
        PacketCodec::encode_frame(encoded_header, ciphertext);

    log_debug("TUN -> UDP: seq=" + std::to_string(header.seq_num) +
              " payload=" + std::to_string(plaintext.size()) +
              "B wire=" + std::to_string(frame.size()) + "B");
    enqueue_udp_send(*peer_endpoint_, std::move(frame));
}

void Tunnel::on_udp_datagram(std::span<const uint8_t> datagram,
                             const boost::asio::ip::udp::endpoint& sender) {
    const auto frame_opt = PacketCodec::decode_frame(datagram);
    if (!frame_opt.has_value()) {
        log_debug("Dropping malformed UDP frame from " +
                  sender.address().to_string());
        return;
    }

    const auto& frame = *frame_opt;
    if (frame.header.msg_type != MsgType::Data) {
        log_debug("Ignoring non-data frame (type=" +
                  std::to_string(static_cast<int>(frame.header.msg_type)) + ")");
        return;
    }
    if (frame.payload.empty()) {
        log_debug("Dropping empty Data frame");
        return;
    }

    std::vector<uint8_t> ip_packet;
    if (!rx_cipher_->decrypt(frame.payload, frame.aad, frame.header.seq_num, ip_packet)) {
        log_warn("Packet decryption/authentication failed, dropping");
        return;
    }

    // Обновляем endpoint клиента только после успешного разбора и проверки пакета
    if (cfg_.mode == Mode::Server) {
        if (!peer_endpoint_.has_value() || *peer_endpoint_ != sender) {
            peer_endpoint_ = sender;
            log_info("Peer endpoint updated: " + sender.address().to_string() +
                     ":" + std::to_string(sender.port()));
        }
    }

    log_debug("UDP -> TUN: seq=" + std::to_string(frame.header.seq_num) +
              " ip=" + std::to_string(ip_packet.size()) + "B");
    enqueue_tun_write(std::move(ip_packet));
}

void Tunnel::enqueue_udp_send(const boost::asio::ip::udp::endpoint& endpoint,
                              std::vector<uint8_t> frame) {
    if (stopped_ || frame.empty()) {
        return;
    }
    if (udp_send_queue_.size() >= kMaxQueueDepth) {
        log_warn("UDP send queue full, dropping outbound frame");
        return;
    }

    const bool send_in_progress = !udp_send_queue_.empty();
    udp_send_queue_.push_back(UdpOutgoing{endpoint, std::move(frame)});
    if (!send_in_progress) {
        do_udp_send();
    }
}

void Tunnel::do_udp_send() {
    if (udp_send_queue_.empty() || stopped_) {
        return;
    }

    const auto& front = udp_send_queue_.front();
    udp_socket_.async_send_to(
        boost::asio::buffer(front.data),
        front.endpoint,
        [this](const boost::system::error_code& ec, std::size_t /*bytes_sent*/) {
            if (ec == boost::asio::error::operation_aborted || stopped_) {
                return;
            }
            if (ec) {
                log_warn("UDP async_send_to error: " + ec.message());
            }
            if (!udp_send_queue_.empty()) {
                udp_send_queue_.pop_front();
            }
            do_udp_send();
        });
}

void Tunnel::enqueue_tun_write(std::vector<uint8_t> packet) {
    if (stopped_ || packet.empty()) {
        return;
    }
    if (tun_write_queue_.size() >= kMaxQueueDepth) {
        log_warn("TUN write queue full, dropping inbound packet");
        return;
    }

    const bool write_in_progress = !tun_write_queue_.empty();
    tun_write_queue_.push_back(std::move(packet));
    if (!write_in_progress) {
        do_tun_write();
    }
}

void Tunnel::do_tun_write() {
    if (tun_write_queue_.empty() || stopped_) {
        return;
    }

    boost::asio::async_write(
        tun_stream_,
        boost::asio::buffer(tun_write_queue_.front()),
        [this](const boost::system::error_code& ec, std::size_t /*bytes_written*/) {
            if (ec == boost::asio::error::operation_aborted || stopped_) {
                return;
            }
            if (ec) {
                log_warn("TUN async_write error: " + ec.message());
            }
            if (!tun_write_queue_.empty()) {
                tun_write_queue_.pop_front();
            }
            do_tun_write();
        });
}

}  // namespace minivpn