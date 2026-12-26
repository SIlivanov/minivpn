#include "minivpn/ecdh.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstring>

TEST(EcdhTest, SharedSecretMatchesOnBothSides) {
    minivpn::EcdhKeyPair alice;
    minivpn::EcdhKeyPair bob;

    const auto alice_secret = alice.derive_shared_secret(bob.public_key());
    const auto bob_secret = bob.derive_shared_secret(alice.public_key());

    ASSERT_TRUE(alice_secret.has_value());
    ASSERT_TRUE(bob_secret.has_value());
    EXPECT_EQ(alice_secret->size(), minivpn::kX25519KeySize);
    EXPECT_EQ(bob_secret->size(), minivpn::kX25519KeySize);
    EXPECT_EQ(std::memcmp(alice_secret->data(), bob_secret->data(),
                          minivpn::kX25519KeySize),
              0);
}

TEST(EcdhTest, RejectsInvalidAndAllZeroPublicKey) {
    minivpn::EcdhKeyPair alice;

    const std::array<uint8_t, minivpn::kX25519KeySize> zeros{};
    EXPECT_FALSE(alice.derive_shared_secret(zeros).has_value());

    const std::array<uint8_t, 16> too_short{};
    EXPECT_FALSE(alice.derive_shared_secret(too_short).has_value());
}