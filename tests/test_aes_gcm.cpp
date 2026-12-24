#include "minivpn/aes_gcm_cipher.hpp"
#include "minivpn/secure_buffer.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <vector>

TEST(AesGcmCipherTest, RoundTripAndHeaderAuthentication) {
    auto key = minivpn::SecureBuffer::from_hex(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    minivpn::AesGcmCipher cipher(key.span());

    const std::vector<uint8_t> plaintext{'I', 'P', 'v', '4', '-', 'p', 'a', 'c', 'k', 'e', 't'};
    std::vector<uint8_t> aad{0x4D, 0x56, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00,
                             0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2A};

    std::vector<uint8_t> ciphertext;
    cipher.encrypt(plaintext, aad, 42, ciphertext);
    EXPECT_EQ(ciphertext.size(), plaintext.size() + minivpn::AesGcmCipher::kTagSize);

    std::vector<uint8_t> decrypted;
    EXPECT_TRUE(cipher.decrypt(ciphertext, aad, 42, decrypted));
    EXPECT_EQ(decrypted, plaintext);

    // Неверный seq_num (меняет nonce) должен быть отклонен
    EXPECT_FALSE(cipher.decrypt(ciphertext, aad, 43, decrypted));
    EXPECT_TRUE(decrypted.empty());

    // Подмена 1 бита в заголовке (AAD) должна быть отклонена
    aad[4] ^= 0x01;
    EXPECT_FALSE(cipher.decrypt(ciphertext, aad, 42, decrypted));
    EXPECT_TRUE(decrypted.empty());
    aad[4] ^= 0x01;

    // Подмена 1 бита в шифртексте/теге должна быть отклонена
    ciphertext[0] ^= 0x80;
    EXPECT_FALSE(cipher.decrypt(ciphertext, aad, 42, decrypted));
    EXPECT_TRUE(decrypted.empty());
}