// include/helix/events/EventTypes.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// Complete event type taxonomy (§6.1).
//
// These values are stable across Helix versions — changing a numeric value is
// a breaking change that requires bumping the major version.
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include "helix/core/HelixFwd.hpp"

#include <cstdint>
#include <string_view>

namespace helix::events {

// ─────────────────────────────────────────────────────────────────────────────
// EventType — each value maps to a distinct ETW event ID and JSON event_type
// string.  Values are grouped into ranges by subsystem to make filter rules
// easy to write (e.g. "all integrity events" = 0x0100–0x01FF).
// ─────────────────────────────────────────────────────────────────────────────
enum class EventType : uint32_t {

    // ── Lifecycle ──────────────────────────────────────────────────────────
    HELIX_STARTED              = 0x0001,
    HELIX_STOPPED              = 0x0002,
    SUBSYSTEM_INITIALIZED      = 0x0003,
    SUBSYSTEM_FAULT            = 0x0004,

    // ── Integrity ─────────────────────────────────────────────────────────
    BASELINE_ESTABLISHED       = 0x0100,
    INTEGRITY_PASS             = 0x0101,
    INTEGRITY_FAIL             = 0x0102,   // HealthSeverity::ALERT
    INTEGRITY_DEGRADED         = 0x0103,   // HealthSeverity::WARNING

    // ── Plugins ───────────────────────────────────────────────────────────
    PLUGIN_LOADED              = 0x0200,
    PLUGIN_UNLOADED            = 0x0201,
    PLUGIN_FAULT               = 0x0202,   // HealthSeverity::WARNING
    PLUGIN_LOAD_REJECTED       = 0x0203,   // HealthSeverity::ALERT
    PLUGIN_INCOMPATIBLE        = 0x0204,   // HealthSeverity::WARNING
    PLUGIN_NOT_ALLOWED         = 0x0205,   // HealthSeverity::ALERT
    PLUGIN_PERMISSION_DENIED   = 0x0206,   // HealthSeverity::ALERT

    // ── Policy ────────────────────────────────────────────────────────────
    POLICY_LOADED              = 0x0300,
    POLICY_RELOADED            = 0x0301,
    POLICY_VIOLATION           = 0x0302,   // HealthSeverity::ALERT

    // ── Resilience / Health ───────────────────────────────────────────────
    RESPONSE_TAKEN             = 0x0400,
    HEALTH_STATE_CHANGED       = 0x0401,
    RECOVERY_ATTEMPTED         = 0x0402,

    // ── Telemetry infrastructure ──────────────────────────────────────────
    TELEMETRY_SINK_FAULT       = 0x0500,   // e.g. SIEM connection lost
    TELEMETRY_FLUSH            = 0x0501,

    // ── MTD Research Layer ────────────────────────────────────────────────
    SCHEDULE_VARIED            = 0x0600,   // logged scheduling variation
    TOPOLOGY_CHANGED           = 0x0601,

    // ── Trust chain ───────────────────────────────────────────────────────
    TRUST_CHAIN_ESTABLISHED    = 0x0700,
    TRUST_CHAIN_BROKEN         = 0x0701,   // HealthSeverity::CRITICAL
    TPM_SEAL_MISMATCH          = 0x0702,   // HealthSeverity::CRITICAL

    // ── Sentinel ──────────────────────────────────────────────────────────
    UNKNOWN                    = 0xFFFF,
};

// ─────────────────────────────────────────────────────────────────────────────
// EventType helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Human-readable name of an EventType (for JSON logs and diagnostics).
[[nodiscard]] std::string_view EventTypeToString(EventType t) noexcept;

/// Default EventPriority for a given EventType, per architecture §6.3.
/// Callers may override, but the defaults implement the spec's queue sizing.
[[nodiscard]] EventPriority DefaultPriorityFor(EventType t) noexcept;

/// Default HealthSeverity for a given EventType, per architecture §2.6.
[[nodiscard]] HealthSeverity DefaultSeverityFor(EventType t) noexcept;

} // namespace helix::events

// Pull these into helix:: so callers that do `using namespace helix;` get them.
namespace helix {
    using events::EventType;
}
