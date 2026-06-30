// include/helix/core/HelixFwd.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// Forward declarations and framework-wide enumerations.
//
// This header has zero dependencies on other Helix headers and may be included
// by any translation unit without creating include cycles.
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include <cstdint>
#include <cstddef>
#include <string_view>
#include <array>
#include <chrono>

namespace helix {

// ─────────────────────────────────────────────────────────────────────────────
// HelixResult — operation outcome codes returned by all subsystem APIs.
// ─────────────────────────────────────────────────────────────────────────────
enum class HelixResult : uint32_t {
    OK                  = 0,
    ALREADY_RUNNING     = 1,
    NOT_INITIALIZED     = 2,
    INVALID_CONFIG      = 3,
    FILE_NOT_FOUND      = 4,
    INVALID_FORMAT      = 5,
    SIGNATURE_INVALID   = 6,
    DECRYPTION_FAILED   = 7,
    LOAD_FAILED         = 8,
    SYMBOL_NOT_FOUND    = 9,
    PERMISSION_DENIED   = 10,
    FAULT               = 11,
};

// ─────────────────────────────────────────────────────────────────────────────
// HealthState — aggregate state of the Helix framework at runtime.
// Published by HealthMonitor; consumed by the Health HTTP API and SIEM.
// ─────────────────────────────────────────────────────────────────────────────
enum class HealthState : uint32_t {
    HEALTHY   = 0,   // all subsystems nominal, all integrity checks passing
    DEGRADED  = 1,   // one or more subsystems reduced; integrity still checked
    FAULTED   = 2,   // integrity violation or critical subsystem failure
    STOPPING  = 3,
};

// ─────────────────────────────────────────────────────────────────────────────
// IntegrityStatus — per-region result of a single validation pass.
// ─────────────────────────────────────────────────────────────────────────────
enum class IntegrityStatus : uint32_t {
    PASS    = 0,
    FAIL    = 1,
    SKIPPED = 2,
    ERROR   = 3,
};

// ─────────────────────────────────────────────────────────────────────────────
// EventPriority — routing priority for the three EventBus queues.
// HIGH queue is always drained completely before NORMAL; NORMAL before LOW.
// ─────────────────────────────────────────────────────────────────────────────
enum class EventPriority : uint32_t {
    LOW    = 0,
    NORMAL = 1,
    HIGH   = 2,
};

// ─────────────────────────────────────────────────────────────────────────────
// HealthSeverity — event severity, mapped to ETW levels and SIEM priorities.
// ─────────────────────────────────────────────────────────────────────────────
enum class HealthSeverity : uint32_t {
    INFO     = 0,   // ETW verbose (5)         | SIEM informational
    NOTICE   = 1,   // ETW informational (4)   | SIEM low
    WARNING  = 2,   // ETW warning (3)         | SIEM medium
    ALERT    = 3,   // ETW error (2)           | SIEM high
    CRITICAL = 4,   // ETW critical (1)        | SIEM critical
};

// ─────────────────────────────────────────────────────────────────────────────
// ResilienceResponse — response options configurable per policy.
// ─────────────────────────────────────────────────────────────────────────────
enum class ResilienceResponse : uint32_t {
    ALERT_ONLY       = 0,   // log + emit telemetry; continue execution
    DEGRADE          = 1,   // disable non-essential subsystems
    ISOLATE          = 2,   // attempt to isolate affected region
    CONTROLLED_HALT  = 3,   // flush logs, emit final telemetry, exit
};

// ─────────────────────────────────────────────────────────────────────────────
// HashAlgorithm — hashing algorithm used for a memory region.
// SHA256 is the default (FIPS 140-2); XXHASH3 is used for high-frequency
// spot checks where cryptographic strength is not required.
// ─────────────────────────────────────────────────────────────────────────────
enum class HashAlgorithm : uint32_t {
    SHA256   = 0,
    XXHASH3  = 1,
};

// ─────────────────────────────────────────────────────────────────────────────
// PluginType — functional category declared in the plugin manifest.
// ─────────────────────────────────────────────────────────────────────────────
enum class PluginType : uint32_t {
    INTEGRITY_SINK,
    TELEMETRY_SINK,
    VALIDATION_STRATEGY,
    HEALTH_ENDPOINT,
    CUSTOM,
};

// ─────────────────────────────────────────────────────────────────────────────
// PluginHealthState — health as reported by the plugin itself.
// ─────────────────────────────────────────────────────────────────────────────
enum class PluginHealthState : uint32_t {
    HEALTHY  = 0,
    DEGRADED = 1,
    FAULTED  = 2,
};

// ─────────────────────────────────────────────────────────────────────────────
// HashValue — a fixed-size 32-byte (256-bit) hash digest.
// Used for both SHA-256 and truncated xxHash3 results stored alongside
// SHA-256 baselines. Provides value semantics and equality comparison.
// ─────────────────────────────────────────────────────────────────────────────
struct HashValue {
    std::array<uint8_t, 32> bytes{};

    [[nodiscard]] bool operator==(const HashValue& other) const noexcept {
        return bytes == other.bytes;
    }
    [[nodiscard]] bool operator!=(const HashValue& other) const noexcept {
        return bytes != other.bytes;
    }

    /// Returns true if all bytes are zero (uninitialized / empty).
    [[nodiscard]] bool IsZero() const noexcept {
        for (auto b : bytes) { if (b != 0) return false; }
        return true;
    }

    /// Hex string representation (lower-case, 64 chars) for logging.
    [[nodiscard]] std::string ToHexString() const;
};

// ─────────────────────────────────────────────────────────────────────────────
// Convenience string conversion helpers — declared here, defined in
// src/util/HelixFwd.cpp (a small shared utility TU).
// ─────────────────────────────────────────────────────────────────────────────
[[nodiscard]] std::string_view HelixResultToString(HelixResult r) noexcept;
[[nodiscard]] std::string_view HealthStateToString(HealthState s) noexcept;
[[nodiscard]] std::string_view IntegrityStatusToString(IntegrityStatus s) noexcept;
[[nodiscard]] std::string_view EventPriorityToString(EventPriority p) noexcept;
[[nodiscard]] std::string_view HealthSeverityToString(HealthSeverity s) noexcept;
[[nodiscard]] std::string_view ResilienceResponseToString(ResilienceResponse r) noexcept;
[[nodiscard]] std::string_view HashAlgorithmToString(HashAlgorithm a) noexcept;
[[nodiscard]] std::string_view PluginTypeToString(PluginType t) noexcept;

} // namespace helix
