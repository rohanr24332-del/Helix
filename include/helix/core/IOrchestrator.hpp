// include/helix/core/IOrchestrator.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// IOrchestrator — the facade interface exposed to plugins and subsystems (§8).
//
// Design position:
//   The orchestrator itself (HelixOrchestrator) owns and coordinates all
//   subsystems.  Plugins and subsystems that need cross-cutting services
//   call through this interface rather than holding concrete pointers.
//   This keeps the plugin SDK independent of the full orchestrator
//   implementation and makes unit-testing subsystems straightforward
//   (mock IOrchestrator, inject concrete subsystem under test).
//
//   IOrchestrator is intentionally narrow.  It exposes:
//     • GetEventBus()      — post events, subscribe handlers
//     • GetHealthState()   — read aggregate health
//     • GetSubsystemByName() — typed (via template wrapper) subsystem lookup
//     • Version / identity helpers
//
//   Subsystems that need to coordinate with each other (e.g. IntegrityEngine
//   calling TaskScheduler for re-scheduling) should do so through events
//   on the EventBus, not by calling each other directly.  Direct access via
//   GetSubsystemByName() is reserved for HelixOrchestrator itself and the
//   Resilience/Recovery path where event latency is unacceptable.
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include "helix/core/HelixFwd.hpp"
#include "helix/core/ISubsystem.hpp"
#include "helix/events/EventBus.hpp"

#include <string_view>
#include <cstdint>

namespace helix::core {

// ─────────────────────────────────────────────────────────────────────────────
// OrchestratorInfo — static identity / version information.
// Returned by IOrchestrator::GetInfo().
// ─────────────────────────────────────────────────────────────────────────────
struct OrchestratorInfo {
    std::string_view helixVersion;      ///< "3.0.0"
    std::string_view profileId;         ///< active profile identifier
    uint64_t         processId;         ///< ::GetCurrentProcessId()
    std::string_view processName;       ///< basename of the process image
};

// ─────────────────────────────────────────────────────────────────────────────
// IOrchestrator
// ─────────────────────────────────────────────────────────────────────────────
class IOrchestrator {
public:
    virtual ~IOrchestrator() = default;

    // ── Event bus ─────────────────────────────────────────────────────────────

    /// Reference to the framework-wide EventBus.
    /// Valid from the moment EventBus::Initialize() returns OK (step 2 of
    /// the startup sequence §5.1) until Shutdown() completes.
    [[nodiscard]] virtual events::EventBus& GetEventBus() noexcept = 0;

    // ── Health ────────────────────────────────────────────────────────────────

    /// Aggregate health state as maintained by HealthMonitor.
    /// Thread-safe (backed by std::atomic<HealthState>).
    [[nodiscard]] virtual HealthState GetHealthState() const noexcept = 0;

    // ── Subsystem lookup ──────────────────────────────────────────────────────

    /// Look up a registered subsystem by name.
    /// Returns nullptr if no subsystem with that name is registered.
    ///
    /// Prefer the typed template wrapper GetSubsystem<T>() where the caller
    /// knows the concrete type.  The raw pointer cast is unchecked — callers
    /// must know the actual type.
    [[nodiscard]] virtual ISubsystem* GetSubsystemByName(
        std::string_view name) const noexcept = 0;

    /// Typed subsystem lookup.  Returns nullptr if not found or if the
    /// subsystem does not derive from T.
    ///
    /// Usage:
    ///   auto* ie = orchestrator.GetSubsystem<IntegrityEngine>();
    template<typename T>
    [[nodiscard]] T* GetSubsystem() noexcept {
        return dynamic_cast<T*>(GetSubsystemByName(T::kSubsystemName));
    }

    // ── Identity ──────────────────────────────────────────────────────────────

    [[nodiscard]] virtual OrchestratorInfo GetInfo() const noexcept = 0;

    // ── Lifecycle ─────────────────────────────────────────────────────────────

    /// Initiate a controlled halt (equivalent to
    /// ResilienceResponse::CONTROLLED_HALT).
    /// Posts HELIX_STOPPED, flushes telemetry, stops all subsystems.
    /// Thread-safe; may be called from any subsystem or plugin.
    virtual void RequestControlledHalt(std::string_view reason) noexcept = 0;
};

} // namespace helix::core

namespace helix {
    using core::IOrchestrator;
    using core::OrchestratorInfo;
}
