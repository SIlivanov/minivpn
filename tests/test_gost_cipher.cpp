#include "minivpn/gost_cipher.hpp"
#include "minivpn/gost_engine.hpp"
#include "minivpn/secure_buffer.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

TEST(GostEngineTest, OfficialKuznyechikTestVector) {
    // Официальный контрольный вектор ГОСТ Р 34.12-2015 (Кузнечик) / RFC 7801
    const auto key = minivpn::SecureBuffer::from_hex(
        "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef");
    const auto pt = minivpn::SecureBuffer::from_hex(
        "1122334455667700ffeeddccbbaa9988");
    const auto expected_ct = minivpn::SecureBuffer::from_hex(
        "7f679d90bebc24305a468d42b9d4edcd");

    std::array<uint8_t, 32> key_arr{};
    std::array<uint8_t, 16> pt_arr{};
    std::memcpy(key_arr.data(), key.data(), 32);
    std::memcpy(pt_arr.data(), pt.data(), 16);

    auto& engine = minivpn::GostEngine::instance();

    const auto ct = engine.encrypt_block_ecb(key_arr, pt_arr);
    EXPECT_EQ(std::memcmp(ct.data(), expected_ct.data(), 16), 0);

    const auto recovered = engine.decrypt_block_ecb(key_arr, ct);
    EXPECT_EQ(std::memcmp(recovered.data(), pt_arr.data(), 16), 0);
}

TEST(GostCipherTest, EncryptThenMacRoundTripAndTamperRejection) {
    const auto key = minivpn::SecureBuffer::from_hex(
        "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef");
    minivpn::GostCipher cipher(key.span());

    const std::vector<uint8_t> plaintext{0x45, 0x00, 0x00, 0x54, 0xAA, 0xBB, 0xCC, 0xDD};
    std::vector<uint8_t> aad{0x4D, 0x56, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00,
                             0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07};

    std::vector<uint8_t> ciphertext;
    cipher.encrypt(plaintext, aad, 7, ciphertext);
    EXPECT_EQ(ciphertext.size(), plaintext.size() + cipher.overhead());

    std::vector<uint8_t> decrypted;
    EXPECT_TRUE(cipher.decrypt(ciphertext, aad, 7, decrypted));
    EXPECT_EQ(decrypted, plaintext);

    // Неверный seq_num
    EXPECT_FALSE(cipher.decrypt(ciphertext, aad, 8, decrypted));

    // Подмена заголовка (AAD)
    aad[3] ^= 0x02;
    EXPECT_FALSE(cipher.decrypt(ciphertext, aad, 7, decrypted));
    aad[3] ^= 0x02;

    // Подмена шифртекста
    ciphertext[0] ^= 0x01;
    EXPECT_FALSE(cipher.decrypt(ciphertext, aad, 7, decrypted));
    ciphertext[0] ^= 0x01;

    // Подмена имитовставки
    ciphertext.back() ^= 0x01;
    EXPECT_FALSE(cipher.decrypt(ciphertext, aad, 7, decrypted));
}