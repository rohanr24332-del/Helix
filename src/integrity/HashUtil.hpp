// src/integrity/HashUtil.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// HashUtil — memory-region hashing over SHA-256 and xxHash3.
//
// Design:
//   HashUtil is a pure-static utility class.  All methods are thread-safe —
//   each call uses local EVP_MD_CTX / XXH3 state with no shared mutable
//   data.
//
//   SHA-256 path (HashAlgorithm::SHA256):
//     Uses OpenSSL EVP_DigestInit_ex / EVP_DigestUpdate / EVP_DigestFinal_ex.
//     Result is a 32-byte HashValue (256 bits).
//     FIPS 140-2 compliant when the OpenSSL FIPS provider is loaded.
//
//   xxHash3 path (HashAlgorithm::XXHASH3):
//     Uses XXH3_64bits() over the region.  The 64-bit result is stored in
//     the first 8 bytes of the 32-byte HashValue; remaining bytes are zero.
//     NOT cryptographically secure — used only for high-frequency spot checks
//     where speed outweighs strength (e.g., every-tick delta detection before
//     a full SHA-256 confirmation pass).
//
//   Both overloads accept:
//     (const void*, size_t)  — raw memory pointer + length
//     (std::span<const std::byte>)  — typed span view
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include "helix/core/HelixFwd.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace helix::integrity {

// ─────────────────────────────────────────────────────────────────────────────
// HashUtil
// ─────────────────────────────────────────────────────────────────────────────
class HashUtil {
public:
    HashUtil() = delete;  // pure-static utility

    // ── Primary hashing interface ─────────────────────────────────────────────

    /// Compute a hash of the given memory region.
    /// Returns std::nullopt if:
    ///   • data is nullptr or length is 0
    ///   • SHA-256 is requested and OpenSSL EVP fails (extremely rare)
    [[nodiscard]] static std::optional<HashValue>
    Hash(const void* data,
         size_t      length,
         HashAlgorithm algo = HashAlgorithm::SHA256) noexcept;

    /// Span overload — delegates to pointer+length overload.
    [[nodiscard]] static std::optional<HashValue>
    Hash(std::span<const std::byte> region,
         HashAlgorithm algo = HashAlgorithm::SHA256) noexcept;

    // ── Convenience single-algorithm calls ────────────────────────────────────

    [[nodiscard]] static std::optional<HashValue>
    Sha256(const void* data, size_t length) noexcept;

    [[nodiscard]] static std::optional<HashValue>
    Sha256(std::span<const std::byte> region) noexcept;

    [[nodiscard]] static std::optional<HashValue>
    XxHash3(const void* data, size_t length) noexcept;

    [[nodiscard]] static std::optional<HashValue>
    XxHash3(std::span<const std::byte> region) noexcept;

    // ── Comparison ────────────────────────────────────────────────────────────

    /// Compare two HashValues in constant time (resistant to timing attacks).
    /// Returns true if they are equal.
    [[nodiscard]] static bool ConstantTimeEqual(const HashValue& a,
                                                const HashValue& b) noexcept;

    // ── Utilities ─────────────────────────────────────────────────────────────

    /// Convert a hex string (64 chars for SHA-256, 16 chars for xxHash3)
    /// back into a HashValue.  Returns nullopt on malformed input.
    [[nodiscard]] static std::optional<HashValue>
    FromHexString(std::string_view hex) noexcept;

private:
    static std::optional<HashValue> ComputeSha256(const void* data,
                                                   size_t length) noexcept;
    static std::optional<HashValue> ComputeXxHash3(const void* data,
                                                    size_t length) noexcept;
};

} // namespace helix::integrity
