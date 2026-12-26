#pragma once

#include <string_view>

namespace minivpn {

enum class SessionState {
    Init,
    HandshakeSent,
    Established,
    Rekeying
};

[[nodiscard]] std::string_view to_string(SessionState state) noexcept;

class SessionFSM {
public:
    [[nodiscard]] SessionState state() const noexcept { return state_; }
    [[nodiscard]] bool can_send_data() const noexcept;
    [[nodiscard]] bool can_accept_data() const noexcept;

    bool on_handshake_sent() noexcept;
    bool on_handshake_established() noexcept;
    bool on_rekey_started() noexcept;
    bool on_rekey_completed() noexcept;
    bool on_rekey_aborted() noexcept;
    void reset() noexcept;

private:
    SessionState state_{SessionState::Init};
};

}  // namespace minivpn