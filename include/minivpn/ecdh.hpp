#pragma once

#include "minivpn/secure_buffer.hpp"

#include <openssl/types.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>

namespace minivpn {

inline constexpr size_t kX25519KeySize = 32;
inline constexpr size_t kSessionNonceSize = 32;

class EcdhKeyPair {
public:
    EcdhKeyPair();

    EcdhKeyPair(const EcdhKeyPair&) = delete;
    EcdhKeyPair& operator=(const EcdhKeyPair&) = delete;

    EcdhKeyPair(EcdhKeyPair&&) noexcept = default;
    EcdhKeyPair& operator=(EcdhKeyPair&&) noexcept = default;

    [[nodiscard]] const std::array<uint8_t, kX25519KeySize>& public_key() const noexcept {
        return public_key_;
    }

    [[nodiscard]] std::optional<SecureBuffer> derive_shared_secret(
        std::span<const uint8_t> peer_public_key) const;

private:
    struct EvpPkeyDeleter {
        void operator()(EVP_PKEY* p) const noexcept;
    };

    std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> key_;
    std::array<uint8_t, kX25519KeySize> public_key_{};
};

[[nodiscard]] std::array<uint8_t, kSessionNonceSize> generate_session_nonce();

}  // namespace minivpn