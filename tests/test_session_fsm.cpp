#include "minivpn/session_fsm.hpp"

#include <gtest/gtest.h>

TEST(SessionFsmTest, FullLifecycleAndRekey) {
    minivpn::SessionFSM fsm;
    EXPECT_EQ(fsm.state(), minivpn::SessionState::Init);
    EXPECT_FALSE(fsm.can_send_data());
    EXPECT_FALSE(fsm.on_rekey_started());
    EXPECT_FALSE(fsm.on_handshake_established());

    EXPECT_TRUE(fsm.on_handshake_sent());
    EXPECT_EQ(fsm.state(), minivpn::SessionState::HandshakeSent);
    EXPECT_FALSE(fsm.can_send_data());
    EXPECT_FALSE(fsm.on_handshake_sent());

    EXPECT_TRUE(fsm.on_handshake_established());
    EXPECT_EQ(fsm.state(), minivpn::SessionState::Established);
    EXPECT_TRUE(fsm.can_send_data());
    EXPECT_TRUE(fsm.can_accept_data());

    EXPECT_TRUE(fsm.on_rekey_started());
    EXPECT_EQ(fsm.state(), minivpn::SessionState::Rekeying);
    EXPECT_TRUE(fsm.can_send_data());
    EXPECT_FALSE(fsm.on_rekey_started());

    EXPECT_TRUE(fsm.on_rekey_completed());
    EXPECT_EQ(fsm.state(), minivpn::SessionState::Established);

    EXPECT_TRUE(fsm.on_rekey_started());
    EXPECT_TRUE(fsm.on_rekey_aborted());
    EXPECT_EQ(fsm.state(), minivpn::SessionState::Established);

    fsm.reset();
    EXPECT_EQ(fsm.state(), minivpn::SessionState::Init);
}