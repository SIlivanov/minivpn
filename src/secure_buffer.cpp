#include "minivpn/secure_buffer.hpp"
#include "minivpn/logger.hpp"

#include <openssl/crypto.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <new>
#include <stdexcept>
#include <sys/mman.h>
#include <unistd.h>
#include <utility>

namespace minivpn {

namespace {

size_t query_page_size() noexcept {
    const long ps = ::sysconf(_SC_PAGESIZE);
    return (ps > 0) ? static_cast<size_t>(ps) : 4096U;
}

uint8_t hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return static_cast<uint8_t>(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return static_cast<uint8_t>(10 + (c - 'a'));
    }
    if (c >= 'A' && c <= 'F') {
        return static_cast<uint8_t>(10 + (c - 'A'));
    }
    throw std::invalid_argument("Invalid hex character in SecureBuffer::from_hex");
}

}  // namespace

SecureBuffer::SecureBuffer(size_t size) {
    if (size == 0) {
        return;
    }

    const size_t page_size = query_page_size();
    if (size > std::numeric_limits<size_t>::max() - (page_size - 1)) {
        throw std::length_error("SecureBuffer size overflow");
    }
    const size_t aligned_size = ((size + page_size - 1) / page_size) * page_size;

    void* raw_ptr = nullptr;
    if (::posix_memalign(&raw_ptr, page_size, aligned_size) != 0 || !raw_ptr) {
        throw std::bad_alloc();
    }

    data_ = static_cast<uint8_t*>(raw_ptr);
    size_ = size;
    alloc_size_ = aligned_size;
    std::memset(data_, 0, alloc_size_);

#ifdef MADV_DONTDUMP
    (void)::madvise(data_, alloc_size_, MADV_DONTDUMP);
#endif

    if (::mlock(data_, alloc_size_) == 0) {
        locked_ = true;
    } else {
        log_warn("SecureBuffer: mlock() failed (errno=" + std::to_string(errno) +
                 ", " + std::strerror(errno) +
                 "). Check RLIMIT_MEMLOCK or CAP_IPC_LOCK.");
    }
}

SecureBuffer::~SecureBuffer() {
    reset();
}

SecureBuffer::SecureBuffer(SecureBuffer&& other) noexcept
    : data_(std::exchange(other.data_, nullptr)),
      size_(std::exchange(other.size_, 0)),
      alloc_size_(std::exchange(other.alloc_size_, 0)),
      locked_(std::exchange(other.locked_, false)) {}

SecureBuffer& SecureBuffer::operator=(SecureBuffer&& other) noexcept {
    if (this != &other) {
        reset();
        data_ = std::exchange(other.data_, nullptr);
        size_ = std::exchange(other.size_, 0);
        alloc_size_ = std::exchange(other.alloc_size_, 0);
        locked_ = std::exchange(other.locked_, false);
    }
    return *this;
}

SecureBuffer SecureBuffer::from_bytes(std::span<const uint8_t> bytes) {
    SecureBuffer buf(bytes.size());
    if (!bytes.empty()) {
        std::memcpy(buf.data(), bytes.data(), bytes.size());
    }
    return buf;
}

SecureBuffer SecureBuffer::from_hex(std::string_view hex) {
    if ((hex.size() % 2) != 0) {
        throw std::invalid_argument("Hex string length must be even");
    }

    SecureBuffer buf(hex.size() / 2);
    for (size_t i = 0; i < buf.size(); ++i) {
        const uint8_t hi = hex_nibble(hex[i * 2]);
        const uint8_t lo = hex_nibble(hex[i * 2 + 1]);
        buf.data()[i] = static_cast<uint8_t>((hi << 4U) | lo);
    }
    return buf;
}

void SecureBuffer::reset() noexcept {
    if (data_ != nullptr) {
        OPENSSL_cleanse(data_, alloc_size_);
        if (locked_) {
            (void)::munlock(data_, alloc_size_);
        }
        std::free(data_);
        data_ = nullptr;
    }
    size_ = 0;
    alloc_size_ = 0;
    locked_ = false;
}

}  // namespace minivpn