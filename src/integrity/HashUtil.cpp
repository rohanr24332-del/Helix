// src/integrity/HashUtil.cpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// HashUtil implementation — OpenSSL SHA-256 + xxHash3.
// ─────────────────────────────────────────────────────────────────────────────
#include "HashUtil.hpp"

#include <cstring>
#include <algorithm>
#include <cctype>

// OpenSSL EVP — SHA-256
#include <openssl/evp.h>

// xxHash3 — header-only when XXH_INLINE_ALL is defined, or via linked library.
// We use the library path (vcpkg installs xxhash as a linkable target).
#include <xxhash.h>

namespace helix::integrity {

// ─────────────────────────────────────────────────────────────────────────────
// Hash — dispatcher
// ─────────────────────────────────────────────────────────────────────────────
std::optional<HashValue> HashUtil::Hash(const void*   data,
                                         size_t        length,
                                         HashAlgorithm algo) noexcept {
    if (!data || length == 0) return std::nullopt;
    switch (algo) {
        case HashAlgorithm::SHA256:  return ComputeSha256(data, length);
        case HashAlgorithm::XXHASH3: return ComputeXxHash3(data, length);
    }
    return std::nullopt;
}

std::optional<HashValue> HashUtil::Hash(std::span<const std::byte> region,
                                         HashAlgorithm algo) noexcept {
    return Hash(region.data(), region.size(), algo);
}

// ─────────────────────────────────────────────────────────────────────────────
// Convenience single-algorithm calls
// ─────────────────────────────────────────────────────────────────────────────
std::optional<HashValue> HashUtil::Sha256(const void* data,
                                           size_t length) noexcept {
    return Hash(data, length, HashAlgorithm::SHA256);
}

std::optional<HashValue> HashUtil::Sha256(std::span<const std::byte> region) noexcept {
    return Hash(region, HashAlgorithm::SHA256);
}

std::optional<HashValue> HashUtil::XxHash3(const void* data,
                                             size_t length) noexcept {
    return Hash(data, length, HashAlgorithm::XXHASH3);
}

std::optional<HashValue> HashUtil::XxHash3(std::span<const std::byte> region) noexcept {
    return Hash(region, HashAlgorithm::XXHASH3);
}

// ─────────────────────────────────────────────────────────────────────────────
// ComputeSha256 — OpenSSL EVP_MD_CTX path (FIPS-compatible)
// ─────────────────────────────────────────────────────────────────────────────
std::optional<HashValue> HashUtil::ComputeSha256(const void* data,
                                                  size_t length) noexcept {
    HashValue result{};

    // Use EVP context so OpenSSL can route through the FIPS provider if loaded.
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return std::nullopt;

    bool ok = false;
    do {
        if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) break;
        if (EVP_DigestUpdate(ctx, data, length) != 1) break;

        unsigned int digestLen = 0;
        if (EVP_DigestFinal_ex(ctx,
                               result.bytes.data(),
                               &digestLen) != 1) break;
        if (digestLen != 32u) break;
        ok = true;
    } while (false);

    EVP_MD_CTX_free(ctx);
    return ok ? std::optional<HashValue>(result) : std::nullopt;
}

// ─────────────────────────────────────────────────────────────────────────────
// ComputeXxHash3 — XXH3 64-bit, stored in first 8 bytes of HashValue.
// ─────────────────────────────────────────────────────────────────────────────
std::optional<HashValue> HashUtil::ComputeXxHash3(const void* data,
                                                   size_t length) noexcept {
    HashValue result{};

    // XXH3_64bits never fails for valid input.
    const XXH64_hash_t h = XXH3_64bits(data, length);

    // Store in little-endian order in the first 8 bytes.
    std::memcpy(result.bytes.data(), &h, sizeof(h));
    // Remaining 24 bytes stay zero — distinguishes from a full SHA-256 value.
    return result;
}

// ─────────────────────────────────────────────────────────────────────────────
// ConstantTimeEqual — timing-attack resistant comparison.
// Branching on individual bytes is avoided; result accumulates via OR.
// ─────────────────────────────────────────────────────────────────────────────
bool HashUtil::ConstantTimeEqual(const HashValue& a,
                                  const HashValue& b) noexcept {
    uint8_t diff = 0;
    for (size_t i = 0; i < HashValue{}.bytes.size(); ++i) {
        diff |= (a.bytes[i] ^ b.bytes[i]);
    }
    return diff == 0u;
}

// ─────────────────────────────────────────────────────────────────────────────
// FromHexString
// ─────────────────────────────────────────────────────────────────────────────
std::optional<HashValue> HashUtil::FromHexString(std::string_view hex) noexcept {
    // Trim leading/trailing whitespace.
    while (!hex.empty() && std::isspace(static_cast<unsigned char>(hex.front())))
        hex.remove_prefix(1);
    while (!hex.empty() && std::isspace(static_cast<unsigned char>(hex.back())))
        hex.remove_suffix(1);

    // Accept 16 hex chars (8 bytes, xxHash3) or 64 hex chars (32 bytes, SHA-256).
    if (hex.size() != 64u && hex.size() != 16u) return std::nullopt;

    HashValue result{};
    const size_t byteCount = hex.size() / 2u;

    for (size_t i = 0; i < byteCount; ++i) {
        const char hi = static_cast<char>(
            std::tolower(static_cast<unsigned char>(hex[i * 2])));
        const char lo = static_cast<char>(
            std::tolower(static_cast<unsigned char>(hex[i * 2 + 1])));

        auto hexDigit = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            return -1;
        };

        const int hiVal = hexDigit(hi);
        const int loVal = hexDigit(lo);
        if (hiVal < 0 || loVal < 0) return std::nullopt;

        result.bytes[i] = static_cast<uint8_t>((hiVal << 4) | loVal);
    }

    return result;
}

} // namespace helix::integrity
