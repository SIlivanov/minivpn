#include "minivpn/tun_device.hpp"
#include "minivpn/logger.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <fcntl.h>
#include <net/if.h>
#include <linux/if_tun.h>
#include <netinet/in.h>
#include <stdexcept>
#include <system_error>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>

namespace minivpn {

namespace {

struct ParsedCidr {
    in_addr ip{};
    in_addr netmask{};
};

ParsedCidr parse_ipv4_cidr(std::string_view cidr) {
    const auto slash_pos = cidr.find('/');
    if (slash_pos == std::string_view::npos) {
        throw std::invalid_argument("CIDR must contain '/': " + std::string(cidr));
    }

    const std::string ip_part(cidr.substr(0, slash_pos));
    const std::string_view prefix_part = cidr.substr(slash_pos + 1);

    uint8_t prefix = 0;
    const auto [ptr, ec] = std::from_chars(
        prefix_part.data(), prefix_part.data() + prefix_part.size(), prefix);
    if (ec != std::errc{} || ptr != prefix_part.data() + prefix_part.size() ||
        prefix > 32) {
        throw std::invalid_argument("Invalid CIDR prefix: " + std::string(cidr));
    }

    ParsedCidr result{};
    if (::inet_pton(AF_INET, ip_part.c_str(), &result.ip) != 1) {
        throw std::invalid_argument("Invalid IPv4 address in CIDR: " + ip_part);
    }

    const uint32_t host_mask =
        (prefix == 0) ? 0U : (~uint32_t{0} << (32U - prefix));
    result.netmask.s_addr = htonl(host_mask);
    return result;
}

class ScopedFd {
public:
    explicit ScopedFd(int fd) noexcept : fd_(fd) {}
    ~ScopedFd() {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }
    ScopedFd(const ScopedFd&) = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;

    [[nodiscard]] int get() const noexcept { return fd_; }

private:
    int fd_;
};

}  // namespace

TunDevice::TunDevice(std::string_view dev_name, std::string_view cidr, int mtu) {
    if (dev_name.empty() || dev_name.size() >= IFNAMSIZ) {
        throw std::invalid_argument("Invalid TUN interface name length");
    }

    fd_ = ::open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fd_ < 0) {
        throw std::system_error(errno, std::generic_category(),
                                "Failed to open /dev/net/tun");
    }

    try {
        struct ifreq ifr {};
        ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
        std::strncpy(ifr.ifr_name, dev_name.data(), dev_name.size());
        ifr.ifr_name[dev_name.size()] = '\0';

        if (::ioctl(fd_, TUNSETIFF, &ifr) < 0) {
            throw std::system_error(errno, std::generic_category(),
                                    "ioctl(TUNSETIFF) failed");
        }

        actual_name_ = ifr.ifr_name;
        configure_network(cidr, mtu);

        log_info("TUN interface '" + actual_name_ + "' configured with " +
                 std::string(cidr) + ", MTU=" + std::to_string(mtu));
    } catch (...) {
        ::close(fd_);
        fd_ = -1;
        throw;
    }
}

TunDevice::~TunDevice() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

TunDevice::TunDevice(TunDevice&& other) noexcept
    : fd_(std::exchange(other.fd_, -1)),
      actual_name_(std::move(other.actual_name_)) {}

TunDevice& TunDevice::operator=(TunDevice&& other) noexcept {
    if (this != &other) {
        if (fd_ >= 0) {
            ::close(fd_);
        }
        fd_ = std::exchange(other.fd_, -1);
        actual_name_ = std::move(other.actual_name_);
    }
    return *this;
}

int TunDevice::release_fd() noexcept {
    return std::exchange(fd_, -1);
}

void TunDevice::configure_network(std::string_view cidr, int mtu) {
    const ParsedCidr parsed = parse_ipv4_cidr(cidr);

    const int raw_sock = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (raw_sock < 0) {
        throw std::system_error(errno, std::generic_category(),
                                "Failed to create control socket for TUN");
    }
    ScopedFd ctrl_sock(raw_sock);

    auto init_ifreq = [this]() {
        struct ifreq ifr {};
        std::strncpy(ifr.ifr_name, actual_name_.c_str(), IFNAMSIZ - 1);
        ifr.ifr_name[IFNAMSIZ - 1] = '\0';
        return ifr;
    };

    // 1. Установка IPv4-адреса
    {
        struct ifreq ifr = init_ifreq();
        auto* addr = reinterpret_cast<struct sockaddr_in*>(&ifr.ifr_addr);
        addr->sin_family = AF_INET;
        addr->sin_addr = parsed.ip;
        if (::ioctl(ctrl_sock.get(), SIOCSIFADDR, &ifr) < 0) {
            throw std::system_error(errno, std::generic_category(),
                                    "ioctl(SIOCSIFADDR) failed");
        }
    }

    // 2. Установка маски подсети (ядро автоматически добавит connected route)
    {
        struct ifreq ifr = init_ifreq();
        auto* mask = reinterpret_cast<struct sockaddr_in*>(&ifr.ifr_netmask);
        mask->sin_family = AF_INET;
        mask->sin_addr = parsed.netmask;
        if (::ioctl(ctrl_sock.get(), SIOCSIFNETMASK, &ifr) < 0) {
            throw std::system_error(errno, std::generic_category(),
                                    "ioctl(SIOCSIFNETMASK) failed");
        }
    }

    // 3. Установка MTU 1400 (запас под UDP + криптозаголовок + имитовставку)
    {
        struct ifreq ifr = init_ifreq();
        ifr.ifr_mtu = mtu;
        if (::ioctl(ctrl_sock.get(), SIOCSIFMTU, &ifr) < 0) {
            throw std::system_error(errno, std::generic_category(),
                                    "ioctl(SIOCSIFMTU) failed");
        }
    }

    // 4. Перевод интерфейса в состояние UP
    {
        struct ifreq ifr = init_ifreq();
        if (::ioctl(ctrl_sock.get(), SIOCGIFFLAGS, &ifr) < 0) {
            throw std::system_error(errno, std::generic_category(),
                                    "ioctl(SIOCGIFFLAGS) failed");
        }
        ifr.ifr_flags |= (IFF_UP | IFF_RUNNING);
        if (::ioctl(ctrl_sock.get(), SIOCSIFFLAGS, &ifr) < 0) {
            throw std::system_error(errno, std::generic_category(),
                                    "ioctl(SIOCSIFFLAGS) failed");
        }
    }
}

ssize_t TunDevice::read_packet(std::span<uint8_t> buffer) {
    const ssize_t n = ::read(fd_, buffer.data(), buffer.size());
    if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        throw std::system_error(errno, std::generic_category(),
                                "Failed to read from TUN device");
    }
    return n;
}

ssize_t TunDevice::write_packet(std::span<const uint8_t> packet) {
    const ssize_t n = ::write(fd_, packet.data(), packet.size());
    if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        throw std::system_error(errno, std::generic_category(),
                                "Failed to write to TUN device");
    }
    return n;
}

}  // namespace minivpn