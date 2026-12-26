#include "minivpn/session_fsm.hpp"

namespace minivpn {

std::string_view to_string(SessionState state) noexcept {
    switch (state) {
        case SessionState::Init:
            return "INIT";
        case SessionState::HandshakeSent:
            return "HANDSHAKE_SENT";
        case SessionState::Established:
            return "ESTABLISHED";
        case SessionState::Rekeying:
            return "REKEYING";
    }
    return "UNKNOWN";
}

bool SessionFSM::can_send_data() const noexcept {
    return state_ == SessionState::Established || state_ == SessionState::Rekeying;
}

bool SessionFSM::can_accept_data() const noexcept {
    return state_ == SessionState::Established || state_ == SessionState::Rekeying;
}

bool SessionFSM::on_handshake_sent() noexcept {
    if (state_ != SessionState::Init) {
        return false;
    }
    state_ = SessionState::HandshakeSent;
    return true;
}

bool SessionFSM::on_handshake_established() noexcept {
    if (state_ != SessionState::HandshakeSent) {
        return false;
    }
    state_ = SessionState::Established;
    return true;
}

bool SessionFSM::on_rekey_started() noexcept {
    if (state_ != SessionState::Established) {
        return false;
    }
    state_ = SessionState::Rekeying;
    return true;
}

bool SessionFSM::on_rekey_completed() noexcept {
    if (state_ != SessionState::Rekeying) {
        return false;
    }
    state_ = SessionState::Established;
    return true;
}

bool SessionFSM::on_rekey_aborted() noexcept {
    if (state_ != SessionState::Rekeying) {
        return false;
    }
    state_ = SessionState::Established;
    return true;
}

void SessionFSM::reset() noexcept {
    state_ = SessionState::Init;
}

}  // namespace minivpn