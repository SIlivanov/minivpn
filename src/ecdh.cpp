#include "minivpn/ecdh.hpp"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <stdexcept>
#include <string>

namespace minivpn {

namespace {

std::string last_openssl_error() {
    unsigned long err = ERR_get_error();
    if (err == 0) {
        return "unknown OpenSSL error";
    }
    char buf[256]{};
    ERR_error_string_n(err, buf, sizeof(buf));
    return std::string(buf);
}

struct EvpPkeyCtxDeleter {
    void operator()(EVP_PKEY_CTX* p) const noexcept { EVP_PKEY_CTX_free(p); }
};
using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;

struct PeerPkeyDeleter {
    void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
using PeerPkeyPtr = std::unique_ptr<EVP_PKEY, PeerPkeyDeleter>;

}  // namespace

void EcdhKeyPair::EvpPkeyDeleter::operator()(EVP_PKEY* p) const noexcept {
    EVP_PKEY_free(p);
}

EcdhKeyPair::EcdhKeyPair() {
    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr));
    if (!ctx) {
        throw std::runtime_error("EVP_PKEY_CTX_new_id(X25519) failed: " +
                                 last_openssl_error());
    }

    EVP_PKEY* raw_key = nullptr;
    if (EVP_PKEY_keygen_init(ctx.get()) != 1 ||
        EVP_PKEY_keygen(ctx.get(), &raw_key) != 1 ||
        raw_key == nullptr) {
        throw std::runtime_error("X25519 key generation failed: " +
                                 last_openssl_error());
    }
    key_.reset(raw_key);

    size_t pub_len = public_key_.size();
    if (EVP_PKEY_get_raw_public_key(key_.get(), public_key_.data(), &pub_len) != 1 ||
        pub_len != kX25519KeySize) {
        throw std::runtime_error("Failed to export X25519 public key: " +
                                 last_openssl_error());
    }
}

std::optional<SecureBuffer> EcdhKeyPair::derive_shared_secret(
    std::span<const uint8_t> peer_public_key) const {
    if (!key_ || peer_public_key.size() != kX25519KeySize) {
        return std::nullopt;
    }

    PeerPkeyPtr peer_key(EVP_PKEY_new_raw_public_key(
        EVP_PKEY_X25519, nullptr, peer_public_key.data(), peer_public_key.size()));
    if (!peer_key) {
        ERR_clear_error();
        return std::nullopt;
    }

    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new(key_.get(), nullptr));
    if (!ctx) {
        throw std::runtime_error("EVP_PKEY_CTX_new(derive) failed: " +
                                 last_openssl_error());
    }

    size_t secret_len = 0;
    if (EVP_PKEY_derive_init(ctx.get()) != 1 ||
        EVP_PKEY_derive_set_peer(ctx.get(), peer_key.get()) != 1 ||
        EVP_PKEY_derive(ctx.get(), nullptr, &secret_len) != 1 ||
        secret_len != kX25519KeySize) {
        ERR_clear_error();
        return std::nullopt;
    }

    SecureBuffer secret(secret_len);
    if (EVP_PKEY_derive(ctx.get(), secret.data(), &secret_len) != 1 ||
        secret_len != kX25519KeySize) {
        ERR_clear_error();
        return std::nullopt;
    }

    // Отбрасываем нулевой общий секрет (точки малого порядка, RFC 7748 §6.1)
    uint8_t acc = 0;
    for (size_t i = 0; i < secret.size(); ++i) {
        acc |= secret.data()[i];
    }
    if (acc == 0) {
        return std::nullopt;
    }

    return secret;
}

std::array<uint8_t, kSessionNonceSize> generate_session_nonce() {
    std::array<uint8_t, kSessionNonceSize> nonce{};
    if (RAND_bytes(nonce.data(), static_cast<int>(nonce.size())) != 1) {
        throw std::runtime_error("RAND_bytes failed: " + last_openssl_error());
    }
    return nonce;
}

}  // namespace minivpn