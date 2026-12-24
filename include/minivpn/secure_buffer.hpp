#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace minivpn {

class SecureBuffer {
public:
    SecureBuffer() noexcept = default;
    explicit SecureBuffer(size_t size);
    ~SecureBuffer();

    SecureBuffer(const SecureBuffer&) = delete;
    SecureBuffer& operator=(const SecureBuffer&) = delete;

    SecureBuffer(SecureBuffer&& other) noexcept;
    SecureBuffer& operator=(SecureBuffer&& other) noexcept;

    [[nodiscard]] static SecureBuffer from_bytes(std::span<const uint8_t> bytes);
    [[nodiscard]] static SecureBuffer from_hex(std::string_view hex);

    [[nodiscard]] uint8_t* data() noexcept { return data_; }
    [[nodiscard]] const uint8_t* data() const noexcept { return data_; }
    [[nodiscard]] size_t size() const noexcept { return size_; }
    [[nodiscard]] bool empty() const noexcept { return size_ == 0; }
    [[nodiscard]] bool is_locked() const noexcept { return locked_; }

    [[nodiscard]] std::span<uint8_t> span() noexcept { return {data_, size_}; }
    [[nodiscard]] std::span<const uint8_t> span() const noexcept { return {data_, size_}; }

    void reset() noexcept;

private:
    uint8_t* data_{nullptr};
    size_t size_{0};
    size_t alloc_size_{0};
    bool locked_{false};
};

}  // namespace minivpn