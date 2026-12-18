#include "minivpn/packet_codec.hpp"

#include <cstring>
#include <endian.h>
#include <stdexcept>

namespace minivpn {

namespace {

void write_be16(uint8_t* dst, uint16_t value) noexcept {
    const uint16_t be = htobe16(value);
    std::memcpy(dst, &be, sizeof(be));
}

uint16_t read_be16(const uint8_t* src) noexcept {
    uint16_t be = 0;
    std::memcpy(&be, src, sizeof(be));
    return be16toh(be);
}

void write_be64(uint8_t* dst, uint64_t value) noexcept {
    const uint64_t be = htobe64(value);
    std::memcpy(dst, &be, sizeof(be));
}

uint64_t read_be64(const uint8_t* src) noexcept {
    uint64_t be = 0;
    std::memcpy(&be, src, sizeof(be));
    return be64toh(be);
}

bool is_valid_msg_type(uint8_t raw) noexcept {
    switch (static_cast<MsgType>(raw)) {
        case MsgType::Data:
        case MsgType::HandshakeInit:
        case MsgType::HandshakeAck:
        case MsgType::RekeyInit:
        case MsgType::RekeyAck:
        case MsgType::Keepalive:
            return true;
    }
    return false;
}

}  // namespace

void PacketCodec::encode_header(const PacketHeader& header,
                                std::array<uint8_t, kHeaderSize>& out) noexcept {
    write_be16(out.data() + 0, header.magic);
    out[2] = header.version;
    out[3] = static_cast<uint8_t>(header.msg_type);
    out[4] = header.key_id;
    out[5] = header.reserved[0];
    out[6] = header.reserved[1];
    out[7] = header.reserved[2];
    write_be64(out.data() + 8, header.seq_num);
}

std::optional<PacketHeader> PacketCodec::decode_header(
    std::span<const uint8_t> raw) noexcept {
    if (raw.size() < kHeaderSize) {
        return std::nullopt;
    }

    const uint16_t magic = read_be16(raw.data() + 0);
    if (magic != kProtocolMagic) {
        return std::nullopt;
    }

    const uint8_t version = raw[2];
    if (version != kProtocolVersion) {
        return std::nullopt;
    }

    const uint8_t raw_type = raw[3];
    if (!is_valid_msg_type(raw_type)) {
        return std::nullopt;
    }

    // В v1 ненулевые зарезервированные байты считаем нарушением формата
    if (raw[5] != 0 || raw[6] != 0 || raw[7] != 0) {
        return std::nullopt;
    }

    PacketHeader header{};
    header.magic = magic;
    header.version = version;
    header.msg_type = static_cast<MsgType>(raw_type);
    header.key_id = raw[4];
    header.reserved = {0, 0, 0};
    header.seq_num = read_be64(raw.data() + 8);
    return header;
}

std::vector<uint8_t> PacketCodec::encode_frame(
    const std::array<uint8_t, kHeaderSize>& encoded_header,
    std::span<const uint8_t> payload) {
    if (payload.size() > kMaxPayloadSize) {
        throw std::length_error("Packet payload exceeds kMaxPayloadSize");
    }

    std::vector<uint8_t> frame;
    frame.reserve(kHeaderSize + payload.size());
    frame.insert(frame.end(), encoded_header.begin(), encoded_header.end());
    frame.insert(frame.end(), payload.begin(), payload.end());
    return frame;
}

std::vector<uint8_t> PacketCodec::encode_frame(
    const PacketHeader& header,
    std::span<const uint8_t> payload) {
    std::array<uint8_t, kHeaderSize> encoded_header{};
    encode_header(header, encoded_header);
    return encode_frame(encoded_header, payload);
}

std::optional<DecodedFrame> PacketCodec::decode_frame(
    std::span<const uint8_t> raw) noexcept {
    if (raw.size() < kHeaderSize) {
        return std::nullopt;
    }
    const size_t payload_size = raw.size() - kHeaderSize;
    if (payload_size > kMaxPayloadSize) {
        return std::nullopt;
    }

    const auto header_opt = decode_header(raw.first(kHeaderSize));
    if (!header_opt.has_value()) {
        return std::nullopt;
    }

    return DecodedFrame{
        .header = *header_opt,
        .aad = raw.first(kHeaderSize),
        .payload = raw.subspan(kHeaderSize)
    };
}

}  // namespace minivpn