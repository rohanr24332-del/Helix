// include/helix/events/HelixEvent.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// HelixEvent — the fundamental inter-subsystem message (§6.2).
//
// Design constraints (from architecture §6.2):
//   • Fixed-size structure — no heap allocation on the hot path.
//   • 128-byte payload inline (covers most structured payloads without
//     spilling to the heap).
//   • 256-char description inline (human-readable for JSON logs).
//   • Sequence IDs are monotonically increasing per-process, generated
//     via an atomic counter in EventBus.
//   • The structure is trivially copyable so it can be stored in the
//     lock-free ring buffer without move-only semantics complications.
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include "helix/core/HelixFwd.hpp"
#include "helix/events/EventTypes.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>
#include <type_traits>

namespace helix::events {

// ─────────────────────────────────────────────────────────────────────────────
// Payload capacity constants — changing these is a breaking binary change.
// ─────────────────────────────────────────────────────────────────────────────
inline constexpr size_t kEventPayloadCapacity    = 128;
inline constexpr size_t kEventDescriptionCapacity = 256;

// ─────────────────────────────────────────────────────────────────────────────
// HelixEvent
// ─────────────────────────────────────────────────────────────────────────────
struct HelixEvent {

    // ── Core fields ────────────────────────────────────────────────────────
    EventType      type        = EventType::UNKNOWN;
    EventPriority  priority    = EventPriority::NORMAL;
    HealthSeverity severity    = HealthSeverity::INFO;
    uint64_t       sequenceId  = 0;                   ///< Assigned by EventBus::Post()
    std::chrono::system_clock::time_point timestamp;  ///< Assigned by EventBus::Post()

    // ── Inline payload ─────────────────────────────────────────────────────
    /// Raw bytes for structured payload. Interpretation is event-type specific.
    /// Producers call SetPayload<T>() to write; consumers call GetPayload<T>()
    /// to read. Unchecked casts are guarded by payloadSize.
    std::array<std::byte, kEventPayloadCapacity> payload{};
    uint32_t payloadSize = 0;

    // ── Human-readable description ─────────────────────────────────────────
    /// Null-terminated UTF-8 description string, used directly by JsonLogger
    /// and SIEM forwarder.  Written by SetDescription().
    std::array<char, kEventDescriptionCapacity> description{};

    // ── Payload helpers ────────────────────────────────────────────────────

    /// Write a trivially-copyable value T into the payload.
    /// Returns false if sizeof(T) > kEventPayloadCapacity.
    template<typename T>
    requires std::is_trivially_copyable_v<T>
    bool SetPayload(const T& value) noexcept {
        static_assert(sizeof(T) <= kEventPayloadCapacity,
            "Payload type exceeds HelixEvent inline storage capacity.");
        if constexpr (sizeof(T) > kEventPayloadCapacity) { return false; }
        std::memcpy(payload.data(), &value, sizeof(T));
        payloadSize = static_cast<uint32_t>(sizeof(T));
        return true;
    }

    /// Read a trivially-copyable value T from the payload.
    /// Returns a default-constructed T if payloadSize does not match.
    template<typename T>
    requires std::is_trivially_copyable_v<T>
    [[nodiscard]] T GetPayload() const noexcept {
        T value{};
        if (payloadSize >= sizeof(T)) {
            std::memcpy(&value, payload.data(), sizeof(T));
        }
        return value;
    }

    // ── Description helpers ─────────────────────────────────────────────────

    /// Write a null-terminated description (truncates silently at capacity-1).
    void SetDescription(std::string_view sv) noexcept {
        const size_t len = std::min(sv.size(),
                                    kEventDescriptionCapacity - 1u);
        std::memcpy(description.data(), sv.data(), len);
        description[len] = '\0';
    }

    [[nodiscard]] std::string_view GetDescription() const noexcept {
        return std::string_view(description.data());
    }

    // ── Factory helpers ─────────────────────────────────────────────────────

    /// Construct a lifecycle event with a description string.
    [[nodiscard]] static HelixEvent Lifecycle(
        EventType         t,
        HealthSeverity    sev,
        std::string_view  desc) noexcept
    {
        HelixEvent ev;
        ev.type     = t;
        ev.priority = events::DefaultPriorityFor(t);
        ev.severity = sev;
        ev.SetDescription(desc);
        return ev;
    }

    /// Construct an integrity event with a typed payload.
    template<typename PayloadT>
    requires std::is_trivially_copyable_v<PayloadT>
    [[nodiscard]] static HelixEvent Integrity(
        EventType         t,
        HealthSeverity    sev,
        const PayloadT&   data,
        std::string_view  desc = {}) noexcept
    {
        HelixEvent ev;
        ev.type     = t;
        ev.priority = events::DefaultPriorityFor(t);
        ev.severity = sev;
        ev.SetPayload(data);
        if (!desc.empty()) ev.SetDescription(desc);
        return ev;
    }
};

static_assert(std::is_trivially_copyable_v<HelixEvent>,
    "HelixEvent must remain trivially copyable to be stored in LockFreeQueue.");

// Rough size guard — if this ever exceeds ~600 bytes the ring buffers start
// consuming significant amounts of cache.  Adjust capacity constants above
// deliberately, not silently.
static_assert(sizeof(HelixEvent) <= 640,
    "HelixEvent has grown unexpectedly large; review payload capacities.");

} // namespace helix::events

namespace helix {
    using events::HelixEvent;
}
