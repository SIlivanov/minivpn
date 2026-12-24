#pragma once

#include <openssl/evp.h>
#include <openssl/types.h>

#include <array>
#include <cstdint>
#include <span>

namespace minivpn {

class GostEngine {
public:
    static GostEngine& instance();

    GostEngine(const GostEngine&) = delete;
    GostEngine& operator=(const GostEngine&) = delete;

    [[nodiscard]] ENGINE* handle() const noexcept { return engine_; }
    [[nodiscard]] const EVP_CIPHER* kuznyechik_ecb() const noexcept { return ecb_cipher_; }
    [[nodiscard]] const EVP_CIPHER* kuznyechik_cbc() const noexcept { return cbc_cipher_; }
    [[nodiscard]] const EVP_CIPHER* kuznyechik_ctr() const noexcept { return ctr_cipher_; }

    // Одноблочное шифрование/расшифрование ГОСТ Р 34.12-2015 (для тест-векторов)
    [[nodiscard]] std::array<uint8_t, 16> encrypt_block_ecb(
        std::span<const uint8_t, 32> key,
        std::span<const uint8_t, 16> block) const;

    [[nodiscard]] std::array<uint8_t, 16> decrypt_block_ecb(
        std::span<const uint8_t, 32> key,
        std::span<const uint8_t, 16> block) const;

private:
    GostEngine();
    ~GostEngine();

    ENGINE* engine_{nullptr};
    const EVP_CIPHER* ecb_cipher_{nullptr};
    const EVP_CIPHER* cbc_cipher_{nullptr};
    const EVP_CIPHER* ctr_cipher_{nullptr};
};

}  // namespace minivpn
