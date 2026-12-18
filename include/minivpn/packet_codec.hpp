#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace minivpn {

constexpr size_t kHeaderSize = 16;
constexpr uint16_t kProtocolMagic = 0x4D56;  // "MV"
constexpr uint8_t kProtocolVersion = 1;
constexpr size_t kMaxPayloadSize = 1600;     // MTU 1400 + запас под криптооверхед

enum class MsgType : uint8_t {
    Data = 1,
    HandshakeInit = 2,
    HandshakeAck = 3,
    RekeyInit = 4,
    RekeyAck = 5,
    Keepalive = 6
};

struct PacketHeader {
    uint16_t magic{kProtocolMagic};
    uint8_t version{kProtocolVersion};
    MsgType msg_type{MsgType::Data};
    uint8_t key_id{0};
    std::array<uint8_t, 3> reserved{};
    uint64_t seq_num{0};
};

struct DecodedFrame {
    PacketHeader header{};
    std::span<const uint8_t> aad;      // первые 16 байт исходной датаграммы
    std::span<const uint8_t> payload;  // зашифрованные данные + тег (или чистый IP для NullCipher)
};

class PacketCodec {
public:
    static void encode_header(const PacketHeader& header,
                              std::array<uint8_t, kHeaderSize>& out) noexcept;

    [[nodiscard]] static std::optional<PacketHeader> decode_header(
        std::span<const uint8_t> raw) noexcept;

    [[nodiscard]] static std::vector<uint8_t> encode_frame(
        const std::array<uint8_t, kHeaderSize>& encoded_header,
        std::span<const uint8_t> payload);

    [[nodiscard]] static std::vector<uint8_t> encode_frame(
        const PacketHeader& header,
        std::span<const uint8_t> payload);

    [[nodiscard]] static std::optional<DecodedFrame> decode_frame(
        std::span<const uint8_t> raw) noexcept;
};

}  // namespace minivpn