// include/helix/core/ISubsystem.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// ISubsystem — pure interface that every Helix subsystem implements (§4).
//
// Lifecycle contract (mirrors the startup sequence §5.1):
//
//   1. HelixOrchestrator constructs the subsystem (via factory or direct).
//   2. Initialize(cfg)  — allocate resources; no background threads yet.
//   3. Start()          — launch background threads; begin work.
//   4. [steady-state]   — subsystem runs until Stop() is called.
//   5. Stop()           — signal background threads to stop; join them.
//   6. Shutdown()       — release all resources; destructor may follow.
//
//   Initialize() and Shutdown() are called exactly once.
//   Start() / Stop() may be called in pairs (e.g., for controlled halt +
//   restart in resilience scenarios), but Stop() is always called before
//   a second Start() or before Shutdown().
//
// Thread safety contract:
//   • GetName(), GetHealth() are safe to call from any thread at any time.
//   • All other methods are called only from the orchestration thread,
//     with the exception of Reconfigure() which may be called from the
//     PolicyEngine thread during a live profile reload.
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include "helix/core/HelixFwd.hpp"
#include "helix/core/SubsystemConfig.hpp"

#include <atomic>
#include <string_view>

namespace helix::core {

// ─────────────────────────────────────────────────────────────────────────────
// SubsystemState — internal lifecycle state tracked by each subsystem.
// Stored as an atomic so HelixOrchestrator can query it safely from any thread
// during health aggregation.
// ─────────────────────────────────────────────────────────────────────────────
enum class SubsystemState : uint32_t {
    UNINITIALIZED = 0,
    INITIALIZED   = 1,
    RUNNING       = 2,
    STOPPED       = 3,
    FAULTED       = 4,
};

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem
// ─────────────────────────────────────────────────────────────────────────────
class ISubsystem {
public:
    virtual ~ISubsystem() = default;

    // ── Identity ─────────────────────────────────────────────────────────────

    /// Short, stable ASCII name used in log records and event descriptions.
    /// Must not allocate; implementations return a string literal.
    [[nodiscard]] virtual std::string_view GetName() const noexcept = 0;

    // ── Lifecycle ─────────────────────────────────────────────────────────────

    /// Allocate resources and parse configuration.  Must be idempotent:
    /// calling Initialize() on an already-initialized subsystem returns
    /// ALREADY_RUNNING without side effects.
    ///
    /// On failure the subsystem must leave itself in a clean, destructible
    /// state — the orchestrator will not call Shutdown() if Initialize()
    /// returns an error.
    [[nodiscard]] virtual HelixResult Initialize(const SubsystemConfig& cfg) = 0;

    /// Launch background threads and begin active work.
    /// Precondition: Initialize() returned OK.
    [[nodiscard]] virtual HelixResult Start() = 0;

    /// Signal background threads to stop; blocks until they have joined.
    /// Safe to call even if Start() was not called (no-op).
    virtual void Stop() = 0;

    /// Release all resources.  Called by the orchestrator in reverse
    /// initialization order after Stop() has returned.
    virtual void Shutdown() = 0;

    // ── Health ────────────────────────────────────────────────────────────────

    /// Current health of this subsystem.  Thread-safe.
    /// Combines the internal SubsystemState with any fault flags the
    /// subsystem has set via its own logic.
    [[nodiscard]] virtual HealthState GetHealth() const noexcept = 0;

    /// Current lifecycle state.  Thread-safe.
    [[nodiscard]] virtual SubsystemState GetState() const noexcept = 0;

    // ── Live reconfiguration ──────────────────────────────────────────────────

    /// Apply changed configuration settings without restarting.
    /// Called by PolicyEngine during a live profile reload (§12.2).
    ///
    /// Settings that require a restart (e.g. changing hash algorithm) must
    /// be detected here and logged as a WARNING; they are NOT silently applied.
    ///
    /// Default implementation: returns OK (subsystem has no reconfigurable
    /// settings).
    [[nodiscard]] virtual HelixResult Reconfigure(const SubsystemConfig& newCfg) {
        (void)newCfg;
        return HelixResult::OK;
    }
};

} // namespace helix::core

namespace helix {
    using core::ISubsystem;
    using core::SubsystemState;
}
