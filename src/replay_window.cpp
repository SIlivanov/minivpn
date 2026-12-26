#include "minivpn/replay_window.hpp"

namespace minivpn {

bool ReplayWindow::is_acceptable(uint64_t seq_num) const noexcept {
    if (seq_num == 0) {
        return false;
    }
    if (!initialized_ || seq_num > max_seq_) {
        return true;
    }

    const uint64_t diff = max_seq_ - seq_num;
    if (diff >= kWindowSize) {
        return false;
    }
    const uint64_t bit = uint64_t{1} << diff;
    return (bitmap_ & bit) == 0;
}

bool ReplayWindow::check_and_mark(uint64_t seq_num) noexcept {
    if (seq_num == 0) {
        return false;
    }
    if (!initialized_) {
        initialized_ = true;
        max_seq_ = seq_num;
        bitmap_ = uint64_t{1};
        return true;
    }

    if (seq_num > max_seq_) {
        const uint64_t diff = seq_num - max_seq_;
        if (diff >= kWindowSize) {
            bitmap_ = uint64_t{1};
        } else {
            bitmap_ = (bitmap_ << diff) | uint64_t{1};
        }
        max_seq_ = seq_num;
        return true;
    }

    const uint64_t diff = max_seq_ - seq_num;
    if (diff >= kWindowSize) {
        return false;
    }
    const uint64_t bit = uint64_t{1} << diff;
    if ((bitmap_ & bit) != 0) {
        return false;
    }
    bitmap_ |= bit;
    return true;
}

void ReplayWindow::reset() noexcept {
    initialized_ = false;
    max_seq_ = 0;
    bitmap_ = 0;
}

}  // namespace minivpn