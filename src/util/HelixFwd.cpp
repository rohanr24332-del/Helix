// src/util/HelixFwd.cpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// String conversion helpers for HelixFwd.hpp types.
// ─────────────────────────────────────────────────────────────────────────────
#include "helix/core/HelixFwd.hpp"

#include <cstdio>
#include <string>

namespace helix {

// ─────────────────────────────────────────────────────────────────────────────
// HashValue::ToHexString
// ─────────────────────────────────────────────────────────────────────────────
std::string HashValue::ToHexString() const {
    std::string result;
    result.reserve(64);
    static constexpr char kHex[] = "0123456789abcdef";
    for (uint8_t b : bytes) {
        result.push_back(kHex[(b >> 4) & 0xF]);
        result.push_back(kHex[b & 0xF]);
    }
    return result;
}

// ─────────────────────────────────────────────────────────────────────────────
// Enum → string_view helpers
// ─────────────────────────────────────────────────────────────────────────────

std::string_view HelixResultToString(HelixResult r) noexcept {
    switch (r) {
        case HelixResult::OK:                 return "OK";
        case HelixResult::ALREADY_RUNNING:    return "ALREADY_RUNNING";
        case HelixResult::NOT_INITIALIZED:    return "NOT_INITIALIZED";
        case HelixResult::INVALID_CONFIG:     return "INVALID_CONFIG";
        case HelixResult::FILE_NOT_FOUND:     return "FILE_NOT_FOUND";
        case HelixResult::INVALID_FORMAT:     return "INVALID_FORMAT";
        case HelixResult::SIGNATURE_INVALID:  return "SIGNATURE_INVALID";
        case HelixResult::DECRYPTION_FAILED:  return "DECRYPTION_FAILED";
        case HelixResult::LOAD_FAILED:        return "LOAD_FAILED";
        case HelixResult::SYMBOL_NOT_FOUND:   return "SYMBOL_NOT_FOUND";
        case HelixResult::PERMISSION_DENIED:  return "PERMISSION_DENIED";
        case HelixResult::FAULT:              return "FAULT";
    }
    return "UNKNOWN_RESULT";
}

std::string_view HealthStateToString(HealthState s) noexcept {
    switch (s) {
        case HealthState::HEALTHY:  return "HEALTHY";
        case HealthState::DEGRADED: return "DEGRADED";
        case HealthState::FAULTED:  return "FAULTED";
        case HealthState::STOPPING: return "STOPPING";
    }
    return "UNKNOWN_HEALTH_STATE";
}

std::string_view IntegrityStatusToString(IntegrityStatus s) noexcept {
    switch (s) {
        case IntegrityStatus::PASS:    return "PASS";
        case IntegrityStatus::FAIL:    return "FAIL";
        case IntegrityStatus::SKIPPED: return "SKIPPED";
        case IntegrityStatus::ERROR:   return "ERROR";
    }
    return "UNKNOWN_INTEGRITY_STATUS";
}

std::string_view EventPriorityToString(EventPriority p) noexcept {
    switch (p) {
        case EventPriority::LOW:    return "LOW";
        case EventPriority::NORMAL: return "NORMAL";
        case EventPriority::HIGH:   return "HIGH";
    }
    return "UNKNOWN_PRIORITY";
}

std::string_view HealthSeverityToString(HealthSeverity s) noexcept {
    switch (s) {
        case HealthSeverity::INFO:     return "INFO";
        case HealthSeverity::NOTICE:   return "NOTICE";
        case HealthSeverity::WARNING:  return "WARNING";
        case HealthSeverity::ALERT:    return "ALERT";
        case HealthSeverity::CRITICAL: return "CRITICAL";
    }
    return "UNKNOWN_SEVERITY";
}

std::string_view ResilienceResponseToString(ResilienceResponse r) noexcept {
    switch (r) {
        case ResilienceResponse::ALERT_ONLY:      return "ALERT_ONLY";
        case ResilienceResponse::DEGRADE:         return "DEGRADE";
        case ResilienceResponse::ISOLATE:         return "ISOLATE";
        case ResilienceResponse::CONTROLLED_HALT: return "CONTROLLED_HALT";
    }
    return "UNKNOWN_RESILIENCE_RESPONSE";
}

std::string_view HashAlgorithmToString(HashAlgorithm a) noexcept {
    switch (a) {
        case HashAlgorithm::SHA256:  return "SHA-256";
        case HashAlgorithm::XXHASH3: return "xxHash3";
    }
    return "UNKNOWN_HASH_ALGORITHM";
}

std::string_view PluginTypeToString(PluginType t) noexcept {
    switch (t) {
        case PluginType::INTEGRITY_SINK:       return "INTEGRITY_SINK";
        case PluginType::TELEMETRY_SINK:       return "TELEMETRY_SINK";
        case PluginType::VALIDATION_STRATEGY:  return "VALIDATION_STRATEGY";
        case PluginType::HEALTH_ENDPOINT:      return "HEALTH_ENDPOINT";
        case PluginType::CUSTOM:               return "CUSTOM";
    }
    return "UNKNOWN_PLUGIN_TYPE";
}

} // namespace helix
