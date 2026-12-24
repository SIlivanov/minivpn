#include "minivpn/gost_engine.hpp"
#include "minivpn/logger.hpp"

#include <openssl/engine.h>
#include <openssl/err.h>
#include <openssl/objects.h>

#include <array>
#include <cstdlib>
#include <initializer_list>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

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

struct EvpCipherCtxDeleter {
    void operator()(EVP_CIPHER_CTX* p) const noexcept { EVP_CIPHER_CTX_free(p); }
};
using EvpCipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, EvpCipherCtxDeleter>;

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

ENGINE* load_gost_engine() {
    ENGINE* eng = ENGINE_by_id("gost");
    if (eng != nullptr) {
        return eng;
    }
    ERR_clear_error();

    std::vector<std::string> candidate_paths;
    if (const char* env_path = std::getenv("GOST_ENGINE_PATH");
        env_path != nullptr && env_path[0] != '\0') {
        candidate_paths.emplace_back(env_path);
    }
    candidate_paths.emplace_back("/usr/lib/x86_64-linux-gnu/engines-3/gost.so");
    candidate_paths.emplace_back("/usr/lib/aarch64-linux-gnu/engines-3/gost.so");
    candidate_paths.emplace_back("/usr/lib/x86_64-linux-gnu/engines-1.1/gost.so");

    for (const auto& path : candidate_paths) {
        ENGINE* dyn = ENGINE_by_id("dynamic");
        if (dyn == nullptr) {
            ERR_clear_error();
            continue;
        }
        if (ENGINE_ctrl_cmd_string(dyn, "SO_PATH", path.c_str(), 0) == 1 &&
            ENGINE_ctrl_cmd_string(dyn, "ID", "gost", 0) == 1 &&
            ENGINE_ctrl_cmd_string(dyn, "LOAD", nullptr, 0) == 1) {
            log_info("Loaded gost-engine dynamically from " + path);
            return dyn;
        }
        ENGINE_free(dyn);
        ERR_clear_error();
    }

    throw std::runtime_error(
        "Failed to load OpenSSL gost-engine. Ensure libengine-gost-openssl is installed "
        "or set GOST_ENGINE_PATH.");
}

const EVP_CIPHER* resolve_cipher(ENGINE* eng,
                                 std::initializer_list<const char*> candidates) {
    for (const char* name : candidates) {
        const int nid = OBJ_sn2nid(name);
        if (nid != NID_undef) {
            if (const EVP_CIPHER* c = ENGINE_get_cipher(eng, nid); c != nullptr) {
                return c;
            }
        }
        if (const EVP_CIPHER* c = EVP_get_cipherbyname(name); c != nullptr) {
            return c;
        }
        ERR_clear_error();
    }
    return nullptr;
}

#pragma GCC diagnostic pop

}  // namespace

GostEngine& GostEngine::instance() {
    static GostEngine inst;
    return inst;
}

GostEngine::GostEngine() {
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    engine_ = load_gost_engine();
    if (ENGINE_init(engine_) != 1) {
        const std::string err = last_openssl_error();
        ENGINE_free(engine_);
        engine_ = nullptr;
        throw std::runtime_error("ENGINE_init(gost) failed: " + err);
    }

    ENGINE_register_ciphers(engine_);

    ecb_cipher_ = resolve_cipher(engine_, {"grasshopper-ecb", "kuznyechik-ecb"});
    cbc_cipher_ = resolve_cipher(engine_, {"grasshopper-cbc", "kuznyechik-cbc"});
    ctr_cipher_ = resolve_cipher(engine_, {"grasshopper-ctr", "kuznyechik-ctr"});

    if (!ecb_cipher_ || !cbc_cipher_ || !ctr_cipher_) {
        ENGINE_finish(engine_);
        ENGINE_free(engine_);
        engine_ = nullptr;
        throw std::runtime_error(
            "gost-engine initialized, but required Kuznyechik ciphers "
            "(grasshopper-ecb/cbc/ctr) were not found. Check `openssl engine gost -c`.");
    }
#pragma GCC diagnostic pop

    log_info("GOST engine initialized (Kuznyechik ECB/CBC/CTR ready)");
}

GostEngine::~GostEngine() {
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    if (engine_ != nullptr) {
        ENGINE_finish(engine_);
        ENGINE_free(engine_);
        engine_ = nullptr;
    }
#pragma GCC diagnostic pop
}

std::array<uint8_t, 16> GostEngine::encrypt_block_ecb(
    std::span<const uint8_t, 32> key,
    std::span<const uint8_t, 16> block) const {
    EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    }

    if (EVP_EncryptInit_ex(ctx.get(), ecb_cipher_, engine_, key.data(), nullptr) != 1 ||
        EVP_CIPHER_CTX_set_padding(ctx.get(), 0) != 1) {
        throw std::runtime_error("Kuznyechik ECB encrypt init failed: " +
                                 last_openssl_error());
    }

    std::array<uint8_t, 16> out{};
    int len = 0;
    int fin_len = 0;
    if (EVP_EncryptUpdate(ctx.get(), out.data(), &len,
                          block.data(), static_cast<int>(block.size())) != 1 ||
        EVP_EncryptFinal_ex(ctx.get(), out.data() + len, &fin_len) != 1 ||
        (len + fin_len) != static_cast<int>(out.size())) {
        throw std::runtime_error("Kuznyechik ECB encrypt failed: " +
                                 last_openssl_error());
    }
    return out;
}

std::array<uint8_t, 16> GostEngine::decrypt_block_ecb(
    std::span<const uint8_t, 32> key,
    std::span<const uint8_t, 16> block) const {
    EvpCipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    }

    if (EVP_DecryptInit_ex(ctx.get(), ecb_cipher_, engine_, key.data(), nullptr) != 1 ||
        EVP_CIPHER_CTX_set_padding(ctx.get(), 0) != 1) {
        throw std::runtime_error("Kuznyechik ECB decrypt init failed: " +
                                 last_openssl_error());
    }

    std::array<uint8_t, 16> out{};
    int len = 0;
    int fin_len = 0;
    if (EVP_DecryptUpdate(ctx.get(), out.data(), &len,
                          block.data(), static_cast<int>(block.size())) != 1 ||
        EVP_DecryptFinal_ex(ctx.get(), out.data() + len, &fin_len) != 1 ||
        (len + fin_len) != static_cast<int>(out.size())) {
        throw std::runtime_error("Kuznyechik ECB decrypt failed: " +
                                 last_openssl_error());
    }
    return out;
}

}  // namespace minivpn