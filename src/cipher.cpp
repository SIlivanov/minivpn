#include "minivpn/cipher.hpp"
#include "minivpn/aes_gcm_cipher.hpp"
#include "minivpn/gost_cipher.hpp"
#include "minivpn/kdf.hpp"
#include "minivpn/logger.hpp"
#include "minivpn/secure_buffer.hpp"

#include <stdexcept>

namespace minivpn {

namespace {
// Временный статический PSK для локального тестирования (до внедрения ECDH)
constexpr std::string_view kTempPskHex =
    "0f1e2d3c4b5a69788796a5b4c3d2e1f0112233445566778899aabbccddeeff00";
}  // namespace

void NullCipher::encrypt(std::span<const uint8_t> plaintext,
                         std::span<const uint8_t> /*aad*/,
                         uint64_t /*seq_num*/,
                         std::vector<uint8_t>& out_ciphertext) {
    out_ciphertext.assign(plaintext.begin(), plaintext.end());
}

bool NullCipher::decrypt(std::span<const uint8_t> ciphertext,
                         std::span<const uint8_t> /*aad*/,
                         uint64_t /*seq_num*/,
                         std::vector<uint8_t>& out_plaintext) {
    out_plaintext.assign(ciphertext.begin(), ciphertext.end());
    return true;
}

std::unique_ptr<ICipher> create_cipher(CipherType type,
                                       std::span<const uint8_t> key) {
    switch (type) {
        case CipherType::Null:
            return std::make_unique<NullCipher>();
        case CipherType::Aes256Gcm:
            return std::make_unique<AesGcmCipher>(key);
        case CipherType::Gost:
            return std::make_unique<GostCipher>(key);
    }
    throw std::invalid_argument("Unknown cipher type");
}

CipherPair create_psk_cipher_pair(CipherType type, Mode mode) {
    if (type == CipherType::Null) {
        return CipherPair{
            .tx = std::make_unique<NullCipher>(),
            .rx = std::make_unique<NullCipher>(),
        };
    }

    log_warn("Using temporary static PSK (ECDH handshake not implemented yet)");
    const auto psk = SecureBuffer::from_hex(kTempPskHex);
    const auto c2s_key = hkdf_sha256(psk.span(), {}, "minivpn-v1-psk-c2s", 32);
    const auto s2c_key = hkdf_sha256(psk.span(), {}, "minivpn-v1-psk-s2c", 32);

    if (mode == Mode::Client) {
        return CipherPair{
            .tx = create_cipher(type, c2s_key.span()),
            .rx = create_cipher(type, s2c_key.span()),
        };
    }
    return CipherPair{
        .tx = create_cipher(type, s2c_key.span()),
        .rx = create_cipher(type, c2s_key.span()),
    };
}

}  // namespace minivpn