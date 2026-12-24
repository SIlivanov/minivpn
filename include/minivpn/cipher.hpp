#pragma once

#include "minivpn/config.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace minivpn {

class ICipher {
public:
    virtual ~ICipher() = default;

    [[nodiscard]] virtual std::string_view name() const noexcept = 0;
    [[nodiscard]] virtual size_t overhead() const noexcept = 0;

    virtual void encrypt(std::span<const uint8_t> plaintext,
                         std::span<const uint8_t> aad,
                         uint64_t seq_num,
                         std::vector<uint8_t>& out_ciphertext) = 0;

    [[nodiscard]] virtual bool decrypt(std::span<const uint8_t> ciphertext,
                                       std::span<const uint8_t> aad,
                                       uint64_t seq_num,
                                       std::vector<uint8_t>& out_plaintext) = 0;
};

class NullCipher final : public ICipher {
public:
    [[nodiscard]] std::string_view name() const noexcept override { return "null"; }
    [[nodiscard]] size_t overhead() const noexcept override { return 0; }

    void encrypt(std::span<const uint8_t> plaintext,
                 std::span<const uint8_t> aad,
                 uint64_t seq_num,
                 std::vector<uint8_t>& out_ciphertext) override;

    [[nodiscard]] bool decrypt(std::span<const uint8_t> ciphertext,
                               std::span<const uint8_t> aad,
                               uint64_t seq_num,
                               std::vector<uint8_t>& out_plaintext) override;
};

struct CipherPair {
    std::unique_ptr<ICipher> tx;
    std::unique_ptr<ICipher> rx;
};

[[nodiscard]] std::unique_ptr<ICipher> create_cipher(CipherType type,
                                                     std::span<const uint8_t> key);

// Временная инициализация по PSK (до внедрения ECDH)
[[nodiscard]] CipherPair create_psk_cipher_pair(CipherType type, Mode mode);

}  // namespace minivpn