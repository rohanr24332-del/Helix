// src/events/EventTypes.cpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// EventType string helpers and default priority / severity mappings.
// ─────────────────────────────────────────────────────────────────────────────
#include "helix/events/EventTypes.hpp"
#include "helix/core/HelixFwd.hpp"

namespace helix::events {

// ─────────────────────────────────────────────────────────────────────────────
// EventTypeToString
// ─────────────────────────────────────────────────────────────────────────────
std::string_view EventTypeToString(EventType t) noexcept {
    switch (t) {
        // Lifecycle
        case EventType::HELIX_STARTED:             return "HELIX_STARTED";
        case EventType::HELIX_STOPPED:             return "HELIX_STOPPED";
        case EventType::SUBSYSTEM_INITIALIZED:     return "SUBSYSTEM_INITIALIZED";
        case EventType::SUBSYSTEM_FAULT:           return "SUBSYSTEM_FAULT";

        // Integrity
        case EventType::BASELINE_ESTABLISHED:      return "BASELINE_ESTABLISHED";
        case EventType::INTEGRITY_PASS:            return "INTEGRITY_PASS";
        case EventType::INTEGRITY_FAIL:            return "INTEGRITY_FAIL";
        case EventType::INTEGRITY_DEGRADED:        return "INTEGRITY_DEGRADED";

        // Plugins
        case EventType::PLUGIN_LOADED:             return "PLUGIN_LOADED";
        case EventType::PLUGIN_UNLOADED:           return "PLUGIN_UNLOADED";
        case EventType::PLUGIN_FAULT:              return "PLUGIN_FAULT";
        case EventType::PLUGIN_LOAD_REJECTED:      return "PLUGIN_LOAD_REJECTED";
        case EventType::PLUGIN_INCOMPATIBLE:       return "PLUGIN_INCOMPATIBLE";
        case EventType::PLUGIN_NOT_ALLOWED:        return "PLUGIN_NOT_ALLOWED";
        case EventType::PLUGIN_PERMISSION_DENIED:  return "PLUGIN_PERMISSION_DENIED";

        // Policy
        case EventType::POLICY_LOADED:             return "POLICY_LOADED";
        case EventType::POLICY_RELOADED:           return "POLICY_RELOADED";
        case EventType::POLICY_VIOLATION:          return "POLICY_VIOLATION";

        // Resilience / Health
        case EventType::RESPONSE_TAKEN:            return "RESPONSE_TAKEN";
        case EventType::HEALTH_STATE_CHANGED:      return "HEALTH_STATE_CHANGED";
        case EventType::RECOVERY_ATTEMPTED:        return "RECOVERY_ATTEMPTED";

        // Telemetry
        case EventType::TELEMETRY_SINK_FAULT:      return "TELEMETRY_SINK_FAULT";
        case EventType::TELEMETRY_FLUSH:           return "TELEMETRY_FLUSH";

        // MTD
        case EventType::SCHEDULE_VARIED:           return "SCHEDULE_VARIED";
        case EventType::TOPOLOGY_CHANGED:          return "TOPOLOGY_CHANGED";

        // Trust chain
        case EventType::TRUST_CHAIN_ESTABLISHED:   return "TRUST_CHAIN_ESTABLISHED";
        case EventType::TRUST_CHAIN_BROKEN:        return "TRUST_CHAIN_BROKEN";
        case EventType::TPM_SEAL_MISMATCH:         return "TPM_SEAL_MISMATCH";

        case EventType::UNKNOWN:
        default:
            return "UNKNOWN";
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// DefaultPriorityFor
//
// Priority assignment follows the architecture §6.3:
//   HIGH   — integrity violations, critical faults, trust chain breakage
//   NORMAL — integrity passes, policy changes, plugin lifecycle
//   LOW    — health checks, telemetry flush signals, MTD scheduling
// ─────────────────────────────────────────────────────────────────────────────
helix::EventPriority DefaultPriorityFor(EventType t) noexcept {
    switch (t) {
        // HIGH priority — always drained first, queue capacity 256
        case EventType::INTEGRITY_FAIL:
        case EventType::SUBSYSTEM_FAULT:
        case EventType::POLICY_VIOLATION:
        case EventType::TRUST_CHAIN_BROKEN:
        case EventType::TPM_SEAL_MISMATCH:
        case EventType::PLUGIN_LOAD_REJECTED:
        case EventType::PLUGIN_NOT_ALLOWED:
        case EventType::PLUGIN_PERMISSION_DENIED:
        case EventType::RESPONSE_TAKEN:
            return helix::EventPriority::HIGH;

        // LOW priority — background telemetry, health ticks
        case EventType::INTEGRITY_PASS:
        case EventType::HEALTH_STATE_CHANGED:
        case EventType::TELEMETRY_FLUSH:
        case EventType::SCHEDULE_VARIED:
        case EventType::TOPOLOGY_CHANGED:
        case EventType::RECOVERY_ATTEMPTED:
            return helix::EventPriority::LOW;

        // NORMAL priority — everything else
        default:
            return helix::EventPriority::NORMAL;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// DefaultSeverityFor
//
// Severity assignment follows the architecture §2.6 severity mapping table.
// ─────────────────────────────────────────────────────────────────────────────
helix::HealthSeverity DefaultSeverityFor(EventType t) noexcept {
    switch (t) {
        // CRITICAL
        case EventType::TRUST_CHAIN_BROKEN:
        case EventType::TPM_SEAL_MISMATCH:
        case EventType::SUBSYSTEM_FAULT:
            return helix::HealthSeverity::CRITICAL;

        // ALERT
        case EventType::INTEGRITY_FAIL:
        case EventType::POLICY_VIOLATION:
        case EventType::PLUGIN_LOAD_REJECTED:
        case EventType::PLUGIN_NOT_ALLOWED:
        case EventType::PLUGIN_PERMISSION_DENIED:
        case EventType::TELEMETRY_SINK_FAULT:
            return helix::HealthSeverity::ALERT;

        // WARNING
        case EventType::INTEGRITY_DEGRADED:
        case EventType::PLUGIN_FAULT:
        case EventType::PLUGIN_INCOMPATIBLE:
        case EventType::HEALTH_STATE_CHANGED:
        case EventType::RESPONSE_TAKEN:
            return helix::HealthSeverity::WARNING;

        // NOTICE
        case EventType::PLUGIN_LOADED:
        case EventType::PLUGIN_UNLOADED:
        case EventType::POLICY_LOADED:
        case EventType::POLICY_RELOADED:
        case EventType::HELIX_STARTED:
        case EventType::HELIX_STOPPED:
        case EventType::SUBSYSTEM_INITIALIZED:
        case EventType::TRUST_CHAIN_ESTABLISHED:
        case EventType::BASELINE_ESTABLISHED:
        case EventType::RECOVERY_ATTEMPTED:
            return helix::HealthSeverity::NOTICE;

        // INFO — routine telemetry
        default:
            return helix::HealthSeverity::INFO;
    }
}

} // namespace helix::events
