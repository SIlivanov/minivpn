#include "minivpn/replay_window.hpp"

#include <gtest/gtest.h>

#include <limits>

TEST(ReplayWindowTest, RejectsZeroAndDuplicates) {
    minivpn::ReplayWindow win;
    EXPECT_FALSE(win.is_acceptable(0));
    EXPECT_FALSE(win.check_and_mark(0));

    EXPECT_TRUE(win.is_acceptable(1));
    EXPECT_TRUE(win.check_and_mark(1));
    EXPECT_FALSE(win.is_acceptable(1));
    EXPECT_FALSE(win.check_and_mark(1));
}

TEST(ReplayWindowTest, HandlesOutOfOrderAndExact64BitBoundary) {
    minivpn::ReplayWindow win;
    ASSERT_TRUE(win.check_and_mark(65));

    // Граница окна: 65 - 2 = 63 (должно приниматься ровно один раз)
    EXPECT_TRUE(win.is_acceptable(2));
    EXPECT_TRUE(win.check_and_mark(2));
    EXPECT_FALSE(win.check_and_mark(2));

    // 65 - 1 = 64 (выходит за пределы окна)
    EXPECT_FALSE(win.is_acceptable(1));
    EXPECT_FALSE(win.check_and_mark(1));

    // Сдвиг ровно на 64 не должен вызывать UB
    EXPECT_TRUE(win.check_and_mark(129));
    EXPECT_FALSE(win.is_acceptable(65));
    EXPECT_TRUE(win.is_acceptable(66));
    EXPECT_TRUE(win.check_and_mark(66));
}

TEST(ReplayWindowTest, LargeJumpAndUint64Max) {
    minivpn::ReplayWindow win;
    ASSERT_TRUE(win.check_and_mark(5));
    EXPECT_TRUE(win.check_and_mark(1000));
    EXPECT_FALSE(win.is_acceptable(936));
    EXPECT_TRUE(win.is_acceptable(937));

    constexpr uint64_t kMax = std::numeric_limits<uint64_t>::max();
    EXPECT_TRUE(win.check_and_mark(kMax));
    EXPECT_FALSE(win.check_and_mark(kMax));
    EXPECT_TRUE(win.check_and_mark(kMax - 63));
    EXPECT_FALSE(win.check_and_mark(kMax - 64));
}

TEST(ReplayWindowTest, IsAcceptableDoesNotMutateState) {
    minivpn::ReplayWindow win;
    ASSERT_TRUE(win.check_and_mark(10));
    EXPECT_TRUE(win.is_acceptable(500));
    EXPECT_EQ(win.max_seq(), 10U);
    EXPECT_TRUE(win.check_and_mark(9));
}