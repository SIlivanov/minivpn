#include "minivpn/kdf.hpp"

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include <memory>
#include <stdexcept>

namespace minivpn {

namespace {

struct KdfDeleter {
    void operator()(EVP_KDF* p) const noexcept { EVP_KDF_free(p); }
};

struct KdfCtxDeleter {
    void operator()(EVP_KDF_CTX* p) const noexcept { EVP_KDF_CTX_free(p); }
};

std::string last_openssl_error() {
    unsigned long err = ERR_get_error();
    if (err == 0) {
        return "unknown OpenSSL error";
    }
    char buf[256]{};
    ERR_error_string_n(err, buf, sizeof(buf));
    return std::string(buf);
}

}  // namespace

SecureBuffer hkdf_sha256(std::span<const uint8_t> ikm,
                         std::span<const uint8_t> salt,
                         std::string_view info,
                         size_t out_len) {
    if (ikm.empty() || out_len == 0) {
        throw std::invalid_argument("HKDF requires non-empty IKM and out_len > 0");
    }

    std::unique_ptr<EVP_KDF, KdfDeleter> kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr));
    if (!kdf) {
        throw std::runtime_error("EVP_KDF_fetch(HKDF) failed: " + last_openssl_error());
    }

    std::unique_ptr<EVP_KDF_CTX, KdfCtxDeleter> ctx(EVP_KDF_CTX_new(kdf.get()));
    if (!ctx) {
        throw std::runtime_error("EVP_KDF_CTX_new failed: " + last_openssl_error());
    }

    char digest_name[] = "SHA256";
    OSSL_PARAM params[5]{};
    size_t idx = 0;
    params[idx++] = OSSL_PARAM_construct_utf8_string(
        OSSL_KDF_PARAM_DIGEST, digest_name, 0);
    params[idx++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_KEY, const_cast<uint8_t*>(ikm.data()), ikm.size());
    if (!salt.empty()) {
        params[idx++] = OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_SALT, const_cast<uint8_t*>(salt.data()), salt.size());
    }
    if (!info.empty()) {
        params[idx++] = OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_INFO, const_cast<char*>(info.data()), info.size());
    }
    params[idx] = OSSL_PARAM_construct_end();

    SecureBuffer out(out_len);
    if (EVP_KDF_derive(ctx.get(), out.data(), out.size(), params) != 1) {
        throw std::runtime_error("EVP_KDF_derive(HKDF-SHA256) failed: " +
                                 last_openssl_error());
    }
    return out;
}

}  // namespace minivpn