#pragma once

#include "minivpn/secure_buffer.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace minivpn {

[[nodiscard]] SecureBuffer hkdf_sha256(std::span<const uint8_t> ikm,
                                       std::span<const uint8_t> salt,
                                       std::string_view info,
                                       size_t out_len);

}  // namespace minivpn