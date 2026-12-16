#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <sys/types.h>

namespace minivpn {

class TunDevice {
public:
    static constexpr int kDefaultMtu = 1400;

    TunDevice(std::string_view dev_name, std::string_view cidr, int mtu = kDefaultMtu);
    ~TunDevice();

    TunDevice(const TunDevice&) = delete;
    TunDevice& operator=(const TunDevice&) = delete;

    TunDevice(TunDevice&& other) noexcept;
    TunDevice& operator=(TunDevice&& other) noexcept;

    [[nodiscard]] int fd() const noexcept { return fd_; }
    [[nodiscard]] const std::string& name() const noexcept { return actual_name_; }

    // Передает владение дескриптором вызывающему коду (например, Boost.Asio)
    [[nodiscard]] int release_fd() noexcept;

    [[nodiscard]] ssize_t read_packet(std::span<uint8_t> buffer);
    [[nodiscard]] ssize_t write_packet(std::span<const uint8_t> packet);

private:
    void configure_network(std::string_view cidr, int mtu);

    int fd_{-1};
    std::string actual_name_;
};

}  // namespace minivpn