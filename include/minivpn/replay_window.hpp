#pragma once

#include <cstdint>

namespace minivpn {

class ReplayWindow {
public:
    static constexpr uint64_t kWindowSize = 64;

    [[nodiscard]] bool is_acceptable(uint64_t seq_num) const noexcept;
    [[nodiscard]] bool check_and_mark(uint64_t seq_num) noexcept;
    void reset() noexcept;

    [[nodiscard]] bool initialized() const noexcept { return initialized_; }
    [[nodiscard]] uint64_t max_seq() const noexcept { return max_seq_; }

private:
    bool initialized_{false};
    uint64_t max_seq_{0};
    uint64_t bitmap_{0};
};

}  // namespace minivpn