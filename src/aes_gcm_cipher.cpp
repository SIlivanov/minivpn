#include "minivpn/aes_gcm_cipher.hpp"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#include <cstring>
#include <endian.h>
#include <limits>
#include <memory>
#include <stdexcept>

namespace minivpn {

namespace {

struct EvpCipherCtxDeleter {
    void operator()(EVP_CIPHER_CTX* p) const noexcept { EVP_CIPHER_CTX_free(p); }
};
using EvpCipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, EvpCipherCtxDeleter>;

std::string last_openssl_error() {
    unsigned long err = ERR_get_error();
    if (err == 0) {
        return "unknown OpenSSL error";
    }
    char buf[256]{};
    ERR_error_string_n(err, buf, sizeof(buf));
    return std::string(buf);
}

int to_ossl_int(size_t n) {
    if (n > static_cast<size_t>(std::numeric_limits<int>::max())) {
        throw std::length_error("Buffer size exceeds OpenSSL int limit");
    }
    return static_cast<int>(n);
}

}  // namespace

AesGcmCipher::AesGcmCipher(std::span<const uint8_t> key,
                           std::array<uint8_t, 4> nonce_prefix)
    : nonce_prefix_(nonce_prefix) {
    if (key.size() != kKeySize) {
        throw std::invalid_argument("AesGcmCipher requires a 32-byte key");
    }
    key_ = SecureBuffer::from_bytes(key);
}

std::array<uint8_t, AesGcmCipher::kIvSize> AesGcmCipher::make_nonce(
    uint64_t seq_num) const noexcept {
    std::array<uint8_t, kIvSize> nonce{};
    std::memcpy(nonce.data(), nonce_prefix_.data(), nonce_prefix_.size());
    const uint64_t be_seq = htobe64(seq_num);
    std::memcpy(nonce.data() + nonce_prefix_.size(), &be_seq, sizeof(be_seq));
    return nonce;
}

void AesGcmCipher::encrypt(std::span<const uint8_t> plaintext,
                           std::span<const uint8_t> aad,
                           uint64_t seq_num,
                           std::vector<uint8_t>& out_ciphertext) {
    EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    }

    const auto nonce = make_nonce(seq_num);
    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(kIvSize), nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key_.data(), nonce.data()) != 1) {
        throw std::runtime_error("AES-256-GCM init failed: " + last_openssl_error());
    }

    int len = 0;
    if (!aad.empty()) {
        if (EVP_EncryptUpdate(ctx.get(), nullptr, &len,
                              aad.data(), to_ossl_int(aad.size())) != 1) {
            throw std::runtime_error("AES-256-GCM AAD update failed: " +
                                     last_openssl_error());
        }
    }

    out_ciphertext.assign(plaintext.size() + kTagSize, 0);
    int total_len = 0;

    if (!plaintext.empty()) {
        if (EVP_EncryptUpdate(ctx.get(), out_ciphertext.data(), &len,
                              plaintext.data(), to_ossl_int(plaintext.size())) != 1) {
            throw std::runtime_error("AES-256-GCM encrypt update failed: " +
                                     last_openssl_error());
        }
        total_len += len;
    }

    if (EVP_EncryptFinal_ex(ctx.get(), out_ciphertext.data() + total_len, &len) != 1) {
        throw std::runtime_error("AES-256-GCM encrypt final failed: " +
                                 last_openssl_error());
    }
    total_len += len;

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG,
                            static_cast<int>(kTagSize),
                            out_ciphertext.data() + total_len) != 1) {
        throw std::runtime_error("AES-256-GCM get tag failed: " + last_openssl_error());
    }

    out_ciphertext.resize(static_cast<size_t>(total_len) + kTagSize);
}

bool AesGcmCipher::decrypt(std::span<const uint8_t> ciphertext,
                           std::span<const uint8_t> aad,
                           uint64_t seq_num,
                           std::vector<uint8_t>& out_plaintext) {
    if (ciphertext.size() < kTagSize) {
        out_plaintext.clear();
        return false;
    }

    const size_t ct_len = ciphertext.size() - kTagSize;
    const uint8_t* tag_ptr = ciphertext.data() + ct_len;

    EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    }

    const auto nonce = make_nonce(seq_num);
    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                            static_cast<int>(kIvSize), nullptr) != 1 ||
        EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key_.data(), nonce.data()) != 1) {
        throw std::runtime_error("AES-256-GCM decrypt init failed: " +
                                 last_openssl_error());
    }

    int len = 0;
    if (!aad.empty()) {
        if (EVP_DecryptUpdate(ctx.get(), nullptr, &len,
                              aad.data(), to_ossl_int(aad.size())) != 1) {
            out_plaintext.clear();
            return false;
        }
    }

    out_plaintext.assign(ct_len, 0);
    int total_len = 0;

    if (ct_len > 0) {
        if (EVP_DecryptUpdate(ctx.get(), out_plaintext.data(), &len,
                              ciphertext.data(), to_ossl_int(ct_len)) != 1) {
            OPENSSL_cleanse(out_plaintext.data(), out_plaintext.size());
            out_plaintext.clear();
            return false;
        }
        total_len += len;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG,
                            static_cast<int>(kTagSize),
                            const_cast<uint8_t*>(tag_ptr)) != 1) {
        OPENSSL_cleanse(out_plaintext.data(), out_plaintext.size());
        out_plaintext.clear();
        return false;
    }

    const int final_ok =
        EVP_DecryptFinal_ex(ctx.get(), out_plaintext.data() + total_len, &len);
    if (final_ok <= 0) {
        OPENSSL_cleanse(out_plaintext.data(), out_plaintext.size());
        out_plaintext.clear();
        return false;
    }

    total_len += len;
    out_plaintext.resize(static_cast<size_t>(total_len));
    return true;
}

}  // namespace minivpn