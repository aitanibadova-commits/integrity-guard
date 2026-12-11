#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace ig {

// SHA-256 (FIPS 180-4), streaming interface.
class Sha256 {
public:
    using Digest = std::array<std::uint8_t, 32>;
    static constexpr std::size_t kBlockSize = 64;

    Sha256() { reset(); }

    void reset();
    void update(const void* data, std::size_t len);
    void update(std::string_view s) { update(s.data(), s.size()); }
    Digest finish();

    static Digest hash(std::string_view s) {
        Sha256 h;
        h.update(s);
        return h.finish();
    }

private:
    void compress(const std::uint8_t* block);

    std::array<std::uint32_t, 8> state_{};
    std::array<std::uint8_t, kBlockSize> buffer_{};
    std::size_t buffered_ = 0;
    std::uint64_t total_bits_ = 0;
};

// HMAC-SHA256 (RFC 2104).
Sha256::Digest hmac_sha256(std::string_view key, std::string_view message);

std::string to_hex(const Sha256::Digest& d);

// Constant-time comparison, so checking a MAC does not leak how many bytes matched.
bool constant_time_equal(std::string_view a, std::string_view b);

}  // namespace ig
