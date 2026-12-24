#pragma once

#include "minivpn/cipher.hpp"
#include "minivpn/secure_buffer.hpp"

#include <openssl/evp.h>
#include <openssl/types.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace minivpn {

class GostCipher final : public ICipher {
public:
    static constexpr size_t kKeySize = 32;
    static constexpr size_t kTagSize = 16;

    explicit GostCipher(std::span<const uint8_t> master_key);

    [[nodiscard]] std::string_view name() const noexcept override { return "gost"; }
    [[nodiscard]] size_t overhead() const noexcept override { return kTagSize; }

    void encrypt(std::span<const uint8_t> plaintext,
                 std::span<const uint8_t> aad,
                 uint64_t seq_num,
                 std::vector<uint8_t>& out_ciphertext) override;

    [[nodiscard]] bool decrypt(std::span<const uint8_t> ciphertext,
                               std::span<const uint8_t> aad,
                               uint64_t seq_num,
                               std::vector<uint8_t>& out_plaintext) override;

private:
    [[nodiscard]] std::vector<uint8_t> make_iv(uint64_t seq_num) const;
    [[nodiscard]] std::vector<uint8_t> compute_mac(std::span<const uint8_t> aad,
                                                   std::span<const uint8_t> iv,
                                                   std::span<const uint8_t> ciphertext) const;

    ENGINE* engine_{nullptr};
    const EVP_CIPHER* ctr_cipher_{nullptr};
    const EVP_CIPHER* cbc_cipher_{nullptr};
    SecureBuffer enc_key_;
    SecureBuffer mac_key_;
    size_t iv_len_{0};
};

}  // namespace minivpn