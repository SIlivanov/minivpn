#include "minivpn/secure_buffer.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstring>
#include <stdexcept>
#include <type_traits>

static_assert(!std::is_copy_constructible_v<minivpn::SecureBuffer>);
static_assert(!std::is_copy_assignable_v<minivpn::SecureBuffer>);
static_assert(std::is_nothrow_move_constructible_v<minivpn::SecureBuffer>);
static_assert(std::is_nothrow_move_assignable_v<minivpn::SecureBuffer>);

TEST(SecureBufferTest, DefaultConstructedIsEmpty) {
    minivpn::SecureBuffer buf;
    EXPECT_TRUE(buf.empty());
    EXPECT_EQ(buf.size(), 0U);
    EXPECT_EQ(buf.data(), nullptr);
    EXPECT_FALSE(buf.is_locked());
}

TEST(SecureBufferTest, FromBytesAndMoveSemantics) {
    const std::array<uint8_t, 4> raw{0xDE, 0xAD, 0xBE, 0xEF};
    auto first = minivpn::SecureBuffer::from_bytes(raw);
    ASSERT_EQ(first.size(), raw.size());
    EXPECT_EQ(std::memcmp(first.data(), raw.data(), raw.size()), 0);

    const uint8_t* original_ptr = first.data();
    minivpn::SecureBuffer moved(std::move(first));

    EXPECT_TRUE(first.empty());
    EXPECT_EQ(first.data(), nullptr);
    EXPECT_FALSE(first.is_locked());
    EXPECT_EQ(moved.data(), original_ptr);
    EXPECT_EQ(std::memcmp(moved.data(), raw.data(), raw.size()), 0);

    minivpn::SecureBuffer target(8);
    target = std::move(moved);
    EXPECT_TRUE(moved.empty());
    EXPECT_EQ(target.data(), original_ptr);
}

TEST(SecureBufferTest, ResetReleasesAndZeroesState) {
    auto buf = minivpn::SecureBuffer::from_hex("0011223344556677");
    EXPECT_EQ(buf.size(), 8U);
    buf.reset();
    EXPECT_TRUE(buf.empty());
    EXPECT_EQ(buf.data(), nullptr);
    EXPECT_FALSE(buf.is_locked());
}

TEST(SecureBufferTest, FromHexRejectsInvalidInput) {
    EXPECT_THROW((void)minivpn::SecureBuffer::from_hex("abc"), std::invalid_argument);
    EXPECT_THROW((void)minivpn::SecureBuffer::from_hex("zz11"), std::invalid_argument);
}