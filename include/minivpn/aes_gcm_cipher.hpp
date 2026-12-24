#pragma once

#include "minivpn/cipher.hpp"
#include "minivpn/secure_buffer.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace minivpn {

class AesGcmCipher final : public ICipher {
public:
    static constexpr size_t kKeySize = 32;
    static constexpr size_t kIvSize = 12;
    static constexpr size_t kTagSize = 16;

    explicit AesGcmCipher(std::span<const uint8_t> key,
                          std::array<uint8_t, 4> nonce_prefix = {});

    [[nodiscard]] std::string_view name() const noexcept override { return "aes-256-gcm"; }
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
    [[nodiscard]] std::array<uint8_t, kIvSize> make_nonce(uint64_t seq_num) const noexcept;

    SecureBuffer key_;
    std::array<uint8_t, 4> nonce_prefix_{};
};

}  // namespace minivpn