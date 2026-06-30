// src/telemetry/EtwProvider.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// EtwProvider — ETW provider registration and event emission.
//
// Design:
//   EtwProvider owns a single ETW provider handle (REGHANDLE) and exposes
//   a Write() method that maps a HelixEvent to the correct ETW event descriptor
//   and calls EventWrite().
//
//   The provider GUID matches helix_etw.man:
//     {A1B2C3D4-E5F6-7890-ABCD-EF1234567890}
//
//   ETW level mapping from HealthSeverity (§2.6 / helix_etw.man):
//     INFO     → TRACE     (5 / WINEVENT_LEVEL_VERBOSE)
//     NOTICE   → INFO      (4 / WINEVENT_LEVEL_INFO)
//     WARNING  → WARNING   (3 / WINEVENT_LEVEL_WARNING)
//     ALERT    → ERROR     (2 / WINEVENT_LEVEL_ERROR)
//     CRITICAL → CRITICAL  (1 / WINEVENT_LEVEL_CRITICAL)
//
//   Keyword mapping from EventType range (§6.1 / helix_etw.man):
//     0x0001-0x0004 → keyword 0x01 (Lifecycle)
//     0x0100-0x01FF → keyword 0x02 (Integrity)
//     0x0200-0x02FF → keyword 0x04 (Plugins)
//     0x0300-0x03FF → keyword 0x08 (Policy)
//     0x0400-0x04FF → keyword 0x10 (Resilience)
//     0x0500-0x05FF → keyword 0x20 (Telemetry)
//     0x0700-0x07FF → keyword 0x40 (Trust)
//
//   EventWrite() is called with three EVENT_DATA_DESCRIPTORs:
//     [0] uint64  SequenceId
//     [1] string  EventTypeName  (null-terminated)
//     [2] string  Description    (null-terminated)
//   (Health-state-change events add [3] uint32 PreviousState, [4] uint32 NewState.)
//
// Thread safety:
//   EventWrite() is documented as thread-safe when called with a valid
//   REGHANDLE.  EtwProvider may be called from the I/O thread.
//   Register() / Unregister() must be called from the owning thread only
//   (TelemetryMonitor::Initialize / Shutdown on the orchestration thread).
//
// Graceful degradation:
//   If EventRegister() fails (e.g., ETW session not active), EtwProvider
//   records the failure and Write() becomes a no-op.  This ensures telemetry
//   failures never affect integrity checking.
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include "helix/core/HelixFwd.hpp"
#include "helix/events/HelixEvent.hpp"
#include "helix/events/EventTypes.hpp"

#include <atomic>
#include <cstdint>
#include <string_view>

// Windows ETW headers — must come after our clean headers.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <evntrace.h>   // TRACE_LEVEL_* / WINEVENT_LEVEL_* ETW level constants
#include <evntprov.h>   // REGHANDLE, EventRegister, EventWrite, EVENT_DATA_DESCRIPTOR

namespace helix::telemetry {

// ─────────────────────────────────────────────────────────────────────────────
// EtwProvider
// ─────────────────────────────────────────────────────────────────────────────
class EtwProvider {
public:
    // Provider GUID — must match helix_etw.man.
    // {A1B2C3D4-E5F6-7890-ABCD-EF1234567890}
    static constexpr GUID kProviderGuid = {
        0xA1B2C3D4,
        0xE5F6,
        0x7890,
        { 0xAB, 0xCD, 0xEF, 0x12, 0x34, 0x56, 0x78, 0x90 }
    };

    EtwProvider()  = default;
    ~EtwProvider() { Unregister(); }

    // Non-copyable, non-movable.
    EtwProvider(const EtwProvider&)            = delete;
    EtwProvider& operator=(const EtwProvider&) = delete;

    // ── Lifecycle ─────────────────────────────────────────────────────────────

    /// Register the ETW provider.  Returns true on success.
    /// On failure, Write() becomes a no-op — all callers continue safely.
    bool Register() noexcept;

    /// Unregister the ETW provider.  Safe to call even if Register() failed.
    void Unregister() noexcept;

    [[nodiscard]] bool IsRegistered() const noexcept {
        return regHandle_ != 0;
    }

    // ── Emission ──────────────────────────────────────────────────────────────

    /// Write a HelixEvent to ETW.
    /// Non-blocking, thread-safe.  No-op if not registered.
    void Write(const events::HelixEvent& event) noexcept;

    /// Write a free-form diagnostic string directly to ETW.
    /// Used by TelemetryMonitor for startup/shutdown annotations.
    void WriteDiagnostic(HealthSeverity severity,
                         std::string_view message) noexcept;

    // ── Statistics ────────────────────────────────────────────────────────────

    [[nodiscard]] uint64_t EventsWritten() const noexcept {
        return eventsWritten_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t WriteErrors() const noexcept {
        return writeErrors_.load(std::memory_order_relaxed);
    }

private:
    // Map HealthSeverity to an ETW level byte.
    static UCHAR SeverityToEtwLevel(HealthSeverity sev) noexcept;

    // Map EventType to an ETW keyword bitmask.
    static ULONGLONG EventTypeToKeyword(events::EventType t) noexcept;

    // Map EventType value to the ETW event ID declared in helix_etw.man.
    // The mapping is: EventType uint32 value → ETW event ID.
    // For EventType ranges that don't have a 1:1 entry, the range base is used.
    static USHORT EventTypeToEtwId(events::EventType t) noexcept;

    REGHANDLE              regHandle_    {0};
    std::atomic<uint64_t>  eventsWritten_{0};
    std::atomic<uint64_t>  writeErrors_  {0};
};

} // namespace helix::telemetry
