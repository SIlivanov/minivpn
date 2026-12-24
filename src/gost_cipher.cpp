#include "minivpn/gost_cipher.hpp"
#include "minivpn/gost_engine.hpp"
#include "minivpn/kdf.hpp"

#include <openssl/cmac.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#include <array>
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

GostCipher::GostCipher(std::span<const uint8_t> master_key) {
    if (master_key.size() != kKeySize) {
        throw std::invalid_argument("GostCipher requires a 32-byte key");
    }

    auto& gost = GostEngine::instance();
    engine_ = gost.handle();
    ctr_cipher_ = gost.kuznyechik_ctr();
    cbc_cipher_ = gost.kuznyechik_cbc();

    const int raw_iv_len = EVP_CIPHER_iv_length(ctr_cipher_);
    if (raw_iv_len < 8 || raw_iv_len > 16) {
        throw std::runtime_error("Unexpected Kuznyechik CTR IV length: " +
                                 std::to_string(raw_iv_len));
    }
    iv_len_ = static_cast<size_t>(raw_iv_len);

    if (EVP_CIPHER_block_size(cbc_cipher_) != static_cast<int>(kTagSize)) {
        throw std::runtime_error("Unexpected Kuznyechik CBC block size");
    }

    // Разделяем входной ключ на независимые ключи для CTR и имитовставки (OMAC/CMAC)
    enc_key_ = hkdf_sha256(master_key, {}, "minivpn-v1-kuznyechik-ctr-enc", kKeySize);
    mac_key_ = hkdf_sha256(master_key, {}, "minivpn-v1-kuznyechik-omac-mac", kKeySize);

    // Быстрая проверка работы CMAC поверх grasshopper-cbc при инициализации
    const std::vector<uint8_t> probe_iv(iv_len_, 0);
    (void)compute_mac({}, probe_iv, {});
}

std::vector<uint8_t> GostCipher::make_iv(uint64_t seq_num) const {
    std::vector<uint8_t> iv(iv_len_, 0);
    const uint64_t be_seq = htobe64(seq_num);
    std::memcpy(iv.data(), &be_seq, sizeof(be_seq));
    return iv;
}

std::vector<uint8_t> GostCipher::compute_mac(
    std::span<const uint8_t> aad,
    std::span<const uint8_t> iv,
    std::span<const uint8_t> ciphertext) const {
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    struct CmacCtxDeleter {
        void operator()(CMAC_CTX* p) const noexcept { CMAC_CTX_free(p); }
    };
    std::unique_ptr<CMAC_CTX, CmacCtxDeleter> ctx(CMAC_CTX_new());
    if (!ctx) {
        throw std::runtime_error("CMAC_CTX_new failed");
    }

    if (CMAC_Init(ctx.get(), mac_key_.data(), mac_key_.size(),
                  cbc_cipher_, engine_) != 1) {
        throw std::runtime_error("CMAC_Init(grasshopper-cbc) failed: " +
                                 last_openssl_error());
    }

    const uint64_t aad_len_be = htobe64(static_cast<uint64_t>(aad.size()));
    if (CMAC_Update(ctx.get(), &aad_len_be, sizeof(aad_len_be)) != 1 ||
        (!aad.empty() && CMAC_Update(ctx.get(), aad.data(), aad.size()) != 1) ||
        CMAC_Update(ctx.get(), iv.data(), iv.size()) != 1 ||
        (!ciphertext.empty() &&
         CMAC_Update(ctx.get(), ciphertext.data(), ciphertext.size()) != 1)) {
        throw std::runtime_error("CMAC_Update(grasshopper-cbc) failed: " +
                                 last_openssl_error());
    }

    std::array<uint8_t, EVP_MAX_BLOCK_LENGTH> tag_buf{};
    size_t out_len = 0;
    if (CMAC_Final(ctx.get(), tag_buf.data(), &out_len) != 1 || out_len != kTagSize) {
        throw std::runtime_error("CMAC_Final(grasshopper-cbc) failed: " +
                                 last_openssl_error());
    }
    return std::vector<uint8_t>(tag_buf.begin(), tag_buf.begin() + kTagSize);
#pragma GCC diagnostic pop
}

void GostCipher::encrypt(std::span<const uint8_t> plaintext,
                         std::span<const uint8_t> aad,
                         uint64_t seq_num,
                         std::vector<uint8_t>& out_ciphertext) {
    EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    }

    const auto iv = make_iv(seq_num);
    if (EVP_EncryptInit_ex(ctx.get(), ctr_cipher_, engine_,
                           enc_key_.data(), iv.data()) != 1 ||
        EVP_CIPHER_CTX_set_padding(ctx.get(), 0) != 1) {
        throw std::runtime_error("Kuznyechik CTR encrypt init failed: " +
                                 last_openssl_error());
    }

    out_ciphertext.assign(plaintext.size() + 16, 0);
    int len = 0;
    int total_len = 0;

    if (!plaintext.empty()) {
        if (EVP_EncryptUpdate(ctx.get(), out_ciphertext.data(), &len,
                              plaintext.data(), to_ossl_int(plaintext.size())) != 1) {
            throw std::runtime_error("Kuznyechik CTR encrypt update failed: " +
                                     last_openssl_error());
        }
        total_len += len;
    }

    if (EVP_EncryptFinal_ex(ctx.get(), out_ciphertext.data() + total_len, &len) != 1) {
        throw std::runtime_error("Kuznyechik CTR encrypt final failed: " +
                                 last_openssl_error());
    }
    total_len += len;
    out_ciphertext.resize(static_cast<size_t>(total_len));

    const auto tag = compute_mac(aad, iv, out_ciphertext);
    out_ciphertext.insert(out_ciphertext.end(), tag.begin(), tag.end());
}

bool GostCipher::decrypt(std::span<const uint8_t> ciphertext,
                         std::span<const uint8_t> aad,
                         uint64_t seq_num,
                         std::vector<uint8_t>& out_plaintext) {
    if (ciphertext.size() < kTagSize) {
        out_plaintext.clear();
        return false;
    }

    const size_t ct_len = ciphertext.size() - kTagSize;
    const std::span<const uint8_t> ct_part = ciphertext.first(ct_len);
    const std::span<const uint8_t> received_tag = ciphertext.subspan(ct_len, kTagSize);

    const auto iv = make_iv(seq_num);
    const auto expected_tag = compute_mac(aad, iv, ct_part);
    if (expected_tag.size() != kTagSize ||
        CRYPTO_memcmp(expected_tag.data(), received_tag.data(), kTagSize) != 0) {
        out_plaintext.clear();
        return false;
    }

    EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    }

    if (EVP_DecryptInit_ex(ctx.get(), ctr_cipher_, engine_,
                           enc_key_.data(), iv.data()) != 1 ||
        EVP_CIPHER_CTX_set_padding(ctx.get(), 0) != 1) {
        throw std::runtime_error("Kuznyechik CTR decrypt init failed: " +
                                 last_openssl_error());
    }

    out_plaintext.assign(ct_len + 16, 0);
    int len = 0;
    int total_len = 0;

    if (ct_len > 0) {
        if (EVP_DecryptUpdate(ctx.get(), out_plaintext.data(), &len,
                              ct_part.data(), to_ossl_int(ct_len)) != 1) {
            OPENSSL_cleanse(out_plaintext.data(), out_plaintext.size());
            out_plaintext.clear();
            return false;
        }
        total_len += len;
    }

    if (EVP_DecryptFinal_ex(ctx.get(), out_plaintext.data() + total_len, &len) != 1) {
        OPENSSL_cleanse(out_plaintext.data(), out_plaintext.size());
        out_plaintext.clear();
        return false;
    }
    total_len += len;
    out_plaintext.resize(static_cast<size_t>(total_len));
    return true;
}

}  // namespace minivpn