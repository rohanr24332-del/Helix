// src/telemetry/EtwProvider.cpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// EtwProvider implementation.
// ─────────────────────────────────────────────────────────────────────────────
#include "EtwProvider.hpp"

#include "helix/events/EventTypes.hpp"

#include <cstring>
#include <cstdio>

// evntprov.h helper macro not present in all SDK versions — define guard.
#ifndef EventDataDescCreate
#define EventDataDescCreate(DataDescriptor, DataPointer, DataSize) \
    do {                                                           \
        (DataDescriptor)->Ptr = (ULONGLONG)(DataPointer);         \
        (DataDescriptor)->Size = (ULONG)(DataSize);               \
        (DataDescriptor)->Reserved = 0;                           \
    } while (0)
#endif

// ETW level constants — defined in evntrace.h as TRACE_LEVEL_* on all SDK versions.
// Some older SDKs also expose them as WINEVENT_LEVEL_*; we use the TRACE_LEVEL_ form
// which is universally available from SDK 7 onwards.
#ifndef TRACE_LEVEL_CRITICAL
#  define TRACE_LEVEL_CRITICAL    1
#  define TRACE_LEVEL_ERROR       2
#  define TRACE_LEVEL_WARNING     3
#  define TRACE_LEVEL_INFORMATION 4
#  define TRACE_LEVEL_VERBOSE     5
#endif

namespace helix::telemetry {

using namespace helix::events;

// ─────────────────────────────────────────────────────────────────────────────
// ETW level mapping
// ─────────────────────────────────────────────────────────────────────────────
UCHAR EtwProvider::SeverityToEtwLevel(HealthSeverity sev) noexcept {
    switch (sev) {
        case HealthSeverity::CRITICAL: return TRACE_LEVEL_CRITICAL;      // 1
        case HealthSeverity::ALERT:    return TRACE_LEVEL_ERROR;         // 2
        case HealthSeverity::WARNING:  return TRACE_LEVEL_WARNING;       // 3
        case HealthSeverity::NOTICE:   return TRACE_LEVEL_INFORMATION;   // 4
        case HealthSeverity::INFO:
        default:                       return TRACE_LEVEL_VERBOSE;       // 5
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// ETW keyword mapping (matches helix_etw.man keyword masks)
// ─────────────────────────────────────────────────────────────────────────────
ULONGLONG EtwProvider::EventTypeToKeyword(EventType t) noexcept {
    const uint32_t v = static_cast<uint32_t>(t);
    if      (v <= 0x00FF) return 0x0000000000000001ULL; // Lifecycle
    else if (v <= 0x01FF) return 0x0000000000000002ULL; // Integrity
    else if (v <= 0x02FF) return 0x0000000000000004ULL; // Plugins
    else if (v <= 0x03FF) return 0x0000000000000008ULL; // Policy
    else if (v <= 0x04FF) return 0x0000000000000010ULL; // Resilience
    else if (v <= 0x05FF) return 0x0000000000000020ULL; // Telemetry
    else if (v <= 0x07FF) return 0x0000000000000040ULL; // Trust
    return 0x0000000000000001ULL; // default: Lifecycle
}

// ─────────────────────────────────────────────────────────────────────────────
// ETW event ID mapping (numeric EventType → manifest event value)
// Values that don't have a 1:1 entry in the manifest use the range base.
// ─────────────────────────────────────────────────────────────────────────────
USHORT EtwProvider::EventTypeToEtwId(EventType t) noexcept {
    switch (t) {
        // Lifecycle
        case EventType::HELIX_STARTED:            return 1;
        case EventType::HELIX_STOPPED:            return 2;
        case EventType::SUBSYSTEM_INITIALIZED:    return 3;
        case EventType::SUBSYSTEM_FAULT:          return 4;
        // Integrity
        case EventType::BASELINE_ESTABLISHED:     return 256;
        case EventType::INTEGRITY_PASS:           return 257;
        case EventType::INTEGRITY_FAIL:           return 258;
        case EventType::INTEGRITY_DEGRADED:       return 259;
        // Plugins
        case EventType::PLUGIN_LOADED:            return 512;
        case EventType::PLUGIN_UNLOADED:          return 513;
        case EventType::PLUGIN_FAULT:             return 514;
        case EventType::PLUGIN_LOAD_REJECTED:     return 515;
        case EventType::PLUGIN_INCOMPATIBLE:      return 516;
        case EventType::PLUGIN_NOT_ALLOWED:       return 517;
        case EventType::PLUGIN_PERMISSION_DENIED: return 518;
        // Policy
        case EventType::POLICY_LOADED:            return 768;
        case EventType::POLICY_RELOADED:          return 769;
        case EventType::POLICY_VIOLATION:         return 770;
        // Resilience
        case EventType::RESPONSE_TAKEN:           return 1024;
        case EventType::HEALTH_STATE_CHANGED:     return 1025;
        case EventType::RECOVERY_ATTEMPTED:       return 1026;
        // Telemetry
        case EventType::TELEMETRY_SINK_FAULT:     return 1280;
        case EventType::TELEMETRY_FLUSH:          return 1281;
        // Trust
        case EventType::TRUST_CHAIN_ESTABLISHED:  return 1792;
        case EventType::TRUST_CHAIN_BROKEN:       return 1793;
        case EventType::TPM_SEAL_MISMATCH:        return 1794;
        // MTD — no manifest entry, use Lifecycle base
        case EventType::SCHEDULE_VARIED:
        case EventType::TOPOLOGY_CHANGED:
        default:
            return 3; // SUBSYSTEM_INITIALIZED as generic info
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Register
// ─────────────────────────────────────────────────────────────────────────────
bool EtwProvider::Register() noexcept {
    if (regHandle_ != 0) return true;

    const ULONG status = ::EventRegister(
        &kProviderGuid,
        nullptr,    // No enable callback needed for Phase 3
        nullptr,
        &regHandle_);

    if (status != ERROR_SUCCESS) {
        regHandle_ = 0;
        return false;
    }
    return true;
}

// ─────────────────────────────────────────────────────────────────────────────
// Unregister
// ─────────────────────────────────────────────────────────────────────────────
void EtwProvider::Unregister() noexcept {
    if (regHandle_ != 0) {
        ::EventUnregister(regHandle_);
        regHandle_ = 0;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Write
// ─────────────────────────────────────────────────────────────────────────────
void EtwProvider::Write(const events::HelixEvent& event) noexcept {
    if (regHandle_ == 0) return;

    // Build event descriptor.
    const USHORT    etw_id      = EventTypeToEtwId(event.type);
    const UCHAR     etw_level   = SeverityToEtwLevel(event.severity);
    const ULONGLONG etw_keyword = EventTypeToKeyword(event.type);

    EVENT_DESCRIPTOR desc{};
    desc.Id      = etw_id;
    desc.Version = 0;
    desc.Channel = 0;
    desc.Level   = etw_level;
    desc.Opcode  = 0;
    desc.Task    = 0;
    desc.Keyword = etw_keyword;

    // Event type name string (null-terminated).
    const std::string_view typeName = EventTypeToString(event.type);
    const std::string_view descStr  = event.GetDescription();

    // Build data descriptors.
    // T_Standard template: [0] SequenceId (uint64), [1] TypeName (str), [2] Desc (str)
    // T_HealthChange:  [0] SequenceId, [1] PrevState (u32), [2] NewState (u32), [3] Desc
    constexpr ULONG kMaxDescriptors = 4;
    EVENT_DATA_DESCRIPTOR data[kMaxDescriptors]{};
    ULONG descriptorCount = 0;

    // Sequence ID
    EventDataDescCreate(&data[0], &event.sequenceId, sizeof(event.sequenceId));

    if (event.type == EventType::HEALTH_STATE_CHANGED) {
        // T_HealthChange: PreviousState (u32), NewState (u32), Description
        struct StatePayload { uint32_t prev; uint32_t next; };
        const auto sp = event.GetPayload<StatePayload>();

        // We need stable storage for the two uint32 values.
        // Use thread-local to avoid heap; these are copied by EventWrite before return.
        static thread_local uint32_t tl_prev, tl_next;
        tl_prev = sp.prev;
        tl_next = sp.next;

        EventDataDescCreate(&data[1], &tl_prev,       sizeof(uint32_t));
        EventDataDescCreate(&data[2], &tl_next,       sizeof(uint32_t));
        EventDataDescCreate(&data[3], descStr.data(),
                            static_cast<ULONG>(descStr.size() + 1));
        descriptorCount = 4;
    } else {
        // T_Standard: EventTypeName, Description
        EventDataDescCreate(&data[1], typeName.data(),
                            static_cast<ULONG>(typeName.size() + 1));
        EventDataDescCreate(&data[2], descStr.data(),
                            static_cast<ULONG>(descStr.size() + 1));
        descriptorCount = 3;
    }

    const ULONG status = ::EventWrite(regHandle_, &desc, descriptorCount, data);
    if (status == ERROR_SUCCESS) {
        eventsWritten_.fetch_add(1u, std::memory_order_relaxed);
    } else {
        writeErrors_.fetch_add(1u, std::memory_order_relaxed);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// WriteDiagnostic
// ─────────────────────────────────────────────────────────────────────────────
void EtwProvider::WriteDiagnostic(HealthSeverity severity,
                                   std::string_view message) noexcept {
    if (regHandle_ == 0) return;

    EVENT_DESCRIPTOR desc{};
    desc.Id      = 3; // SUBSYSTEM_INITIALIZED — generic informational
    desc.Version = 0;
    desc.Channel = 0;
    desc.Level   = SeverityToEtwLevel(severity);
    desc.Opcode  = 0;
    desc.Task    = 0;
    desc.Keyword = 0x0000000000000001ULL; // Lifecycle

    // [0] SequenceId=0, [1] TypeName="DIAGNOSTIC", [2] Message
    static const uint64_t kZeroSeq = 0;
    static const char     kDiagName[] = "DIAGNOSTIC";

    EVENT_DATA_DESCRIPTOR data[3]{};
    EventDataDescCreate(&data[0], &kZeroSeq,      sizeof(kZeroSeq));
    EventDataDescCreate(&data[1], kDiagName,       sizeof(kDiagName));
    EventDataDescCreate(&data[2], message.data(),
                        static_cast<ULONG>(message.size() + 1));

    const ULONG status = ::EventWrite(regHandle_, &desc, 3, data);
    if (status == ERROR_SUCCESS) {
        eventsWritten_.fetch_add(1u, std::memory_order_relaxed);
    } else {
        writeErrors_.fetch_add(1u, std::memory_order_relaxed);
    }
}

} // namespace helix::telemetry
