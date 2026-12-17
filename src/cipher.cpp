#include "minivpn/cipher.hpp"

#include <stdexcept>

namespace minivpn {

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

std::unique_ptr<ICipher> create_cipher(CipherType type) {
    switch (type) {
        case CipherType::Null:
            return std::make_unique<NullCipher>();
        case CipherType::Aes256Gcm:
        case CipherType::Gost:
            throw std::logic_error(
                "Selected cipher is not implemented yet; use --cipher null");
    }
    throw std::invalid_argument("Unknown cipher type");
}

}  // namespace minivpn