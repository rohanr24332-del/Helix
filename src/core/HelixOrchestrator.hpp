// src/core/HelixOrchestrator.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// HelixOrchestrator — owns all subsystems; coordinates lifecycle and routing.
//
// Architecture role (§2.1):
//   "The HOC is stateless regarding protection logic.
//    It does not make integrity decisions. It routes information between
//    subsystems that do."
//
// Startup sequence implemented here (§5.1):
//   Start(cfg):
//     1.  ProfileLoader::Load            (Phase 6 — stubbed for Phase 2)
//     2.  EventBus::Initialize
//     3.  TelemetryMonitor::Initialize   (Phase 3 — deferred)
//     4.  TrustedExecution::Initialize   (Phase 8 — deferred)
//     5.  IntegrityEngine::Initialize    (Phase 4 — deferred)
//     6.  AdaptiveValidator::Initialize  (Phase 5 — deferred)
//     7.  ResilienceEngine::Initialize   (Phase 9 — deferred)
//     8.  MtdResearchLayer::Initialize   (Phase 10 — deferred)
//     9.  PluginLifecycleManager::LoadAll (Phase 7 — deferred)
//    10.  HealthMonitor::Start
//    11.  TaskScheduler::Start
//    12.  Emit HELIX_STARTED
//
//   Deferred steps are no-ops in Phase 2 but the startup slots exist and will
//   be wired in by later phases via RegisterSubsystem().
//
// Thread safety:
//   All public methods (Start, Stop, RegisterSubsystem) are called from the
//   host application thread.  After Start() returns, the orchestration thread
//   is running inside TaskScheduler.  GetEventBus(), GetHealthState() are
//   thread-safe at all times.
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include "helix/core/IOrchestrator.hpp"
#include "helix/core/ISubsystem.hpp"
#include "helix/core/SubsystemConfig.hpp"
#include "helix/core/HelixFwd.hpp"
#include "helix/events/EventBus.hpp"

#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>
#include <mutex>
#include <atomic>

namespace helix::core {

// Forward declarations of Phase 2 concrete subsystems.
class TaskScheduler;
class HealthMonitor;

// ─────────────────────────────────────────────────────────────────────────────
// OrchestratorConfig — passed to HelixOrchestrator::Start().
// Wraps SubsystemConfig instances keyed by subsystem name plus a few
// orchestrator-level settings.
// ─────────────────────────────────────────────────────────────────────────────
struct OrchestratorConfig {
    std::string profileId    = "default";
    std::string processName  = "";          // filled automatically if empty

    // Per-subsystem config overrides.
    // Key = subsystem name (e.g. "TaskScheduler").
    // If a subsystem name is not present, it receives an empty SubsystemConfig.
    std::unordered_map<std::string, SubsystemConfig> subsystemConfigs;

    [[nodiscard]] const SubsystemConfig& For(std::string_view name) const {
        static const SubsystemConfig kEmpty;
        auto it = subsystemConfigs.find(std::string(name));
        return (it != subsystemConfigs.end()) ? it->second : kEmpty;
    }
};

// ─────────────────────────────────────────────────────────────────────────────
// HelixOrchestrator
// ─────────────────────────────────────────────────────────────────────────────
class HelixOrchestrator final : public IOrchestrator {
public:
    HelixOrchestrator();
    ~HelixOrchestrator() override;

    // Non-copyable, non-movable.
    HelixOrchestrator(const HelixOrchestrator&)            = delete;
    HelixOrchestrator& operator=(const HelixOrchestrator&) = delete;

    // ── Top-level lifecycle ───────────────────────────────────────────────────

    /// Initialize all subsystems and start the orchestration engine.
    /// Implements startup sequence §5.1 steps 2, 10, 11, 12.
    /// Later phases wire in steps 3–9 via RegisterSubsystem().
    [[nodiscard]] HelixResult Start(const OrchestratorConfig& cfg = {});

    /// Controlled shutdown — implements §5.3.
    void Stop();

    [[nodiscard]] bool IsRunning() const noexcept {
        return running_.load(std::memory_order_acquire);
    }

    // ── IOrchestrator ─────────────────────────────────────────────────────────
    [[nodiscard]] events::EventBus& GetEventBus() noexcept override;
    [[nodiscard]] HealthState       GetHealthState() const noexcept override;
    [[nodiscard]] ISubsystem* GetSubsystemByName(
        std::string_view name) const noexcept override;
    [[nodiscard]] OrchestratorInfo  GetInfo() const noexcept override;
    void RequestControlledHalt(std::string_view reason) noexcept override;

    // ── Subsystem registration ────────────────────────────────────────────────

    /// Register an externally-constructed subsystem.
    /// Must be called before Start().  Later phases (3–10) call this to inject
    /// their subsystems into the startup sequence without modifying this file.
    ///
    /// Phase-specific subsystems are started/stopped in registration order
    /// (after the built-in Phase 2 subsystems which run first).
    void RegisterSubsystem(std::shared_ptr<ISubsystem> subsystem);

    // ── Direct accessors for Phase 2 subsystems ───────────────────────────────
    [[nodiscard]] TaskScheduler& GetTaskScheduler() noexcept;
    [[nodiscard]] HealthMonitor& GetHealthMonitor() noexcept;

private:
    // Initialize and start a single subsystem, posting SUBSYSTEM_INITIALIZED
    // or SUBSYSTEM_FAULT to the EventBus.
    [[nodiscard]] HelixResult InitAndStart(ISubsystem& sub,
                                            const SubsystemConfig& cfg);

    // Stop and shutdown a single subsystem.
    void StopAndShutdown(ISubsystem& sub) noexcept;

    // ── Core subsystems (Phase 2, always present) ─────────────────────────────
    std::unique_ptr<events::EventBus> bus_;
    std::unique_ptr<TaskScheduler>    scheduler_;
    std::unique_ptr<HealthMonitor>    healthMonitor_;

    // ── Phase 3–10 subsystems registered externally ───────────────────────────
    mutable std::mutex                                     subsMutex_;
    std::vector<std::shared_ptr<ISubsystem>>               registeredSubsystems_;
    std::unordered_map<std::string, ISubsystem*>           subsystemIndex_;

    // ── Identity (set in Start()) ─────────────────────────────────────────────
    std::string   profileId_;
    std::string   processName_;
    uint64_t      processId_{0};

    // ── Lifecycle state ───────────────────────────────────────────────────────
    std::atomic<bool> running_{false};
    std::atomic<bool> haltRequested_{false};
};

} // namespace helix::core

namespace helix {
    using core::HelixOrchestrator;
    using core::OrchestratorConfig;
}
