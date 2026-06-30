// src/integrity/IntegrityEngine.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// IntegrityEngine — ISubsystem orchestrating the full integrity check pipeline.
//
// Architecture role (§4):
//   IntegrityEngine is the central Phase 4 ISubsystem.  It owns:
//     • BaselineManager    — stores and verifies hash baselines
//     • CodeSectionVerifier — discovers and registers PE .text sections
//     • MemoryIntegrityScanner — per-tick fast delta detection
//     • Integrity Worker Thread Pool (configurable size, default 2)
//
//   On Initialize():
//     1. Create BaselineManager with a reference to the EventBus.
//     2. Create CodeSectionVerifier and register all target sections
//        into BaselineManager (controlled by config).
//     3. Establish() the baseline (initial SHA-256 hash of all sections).
//     4. Register ValidateCallback with TaskScheduler so that each
//        orchestration tick triggers RunValidationCycle().
//
//   On each validation cycle (ValidateCallback, from orchestration thread):
//     1. Submit work to the integrity worker thread pool.
//     2. Worker thread A: ScanTick() (xxHash3 fast check).
//        If deltaDetected:
//          Worker thread B: BaselineManager::Verify() (full SHA-256).
//     3. Publish INTEGRITY_PASS / INTEGRITY_FAIL / INTEGRITY_DEGRADED
//        to EventBus.
//     4. Call HealthMonitor::UpdateFromIntegrityResult().
//
// Threading (§7.1):
//   Orchestration Thread → ValidateCallback → submits to Integrity Workers
//   Integrity Worker Thread 1 — fast xxHash3 scan
//   Integrity Worker Thread 2 — SHA-256 full verify (on delta)
//   All EventBus posts from worker threads (Post() is thread-safe).
//
// Configuration keys (SubsystemConfig):
//   "worker_threads"       — number of integrity worker threads (default 2)
//   "scan_all_modules"     — bool, scan all loaded modules (default false)
//   "module_filter"        — substring filter for module names (default "")
//   "self_only"            — bool, only scan helix_core.dll (default true)
//   "hash_algorithm"       — "sha256" | "xxhash3" (default "sha256")
//   "fast_scan_enabled"    — bool, enable xxHash3 tick scan (default true)
//   "validation_interval_ms" — override TaskScheduler base interval
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include "helix/core/ISubsystem.hpp"
#include "helix/core/SubsystemConfig.hpp"
#include "helix/core/HelixFwd.hpp"
#include "helix/events/EventBus.hpp"

#include "BaselineManager.hpp"
#include "CodeSectionVerifier.hpp"
#include "MemoryIntegrityScanner.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <queue>
#include <string_view>
#include <thread>
#include <vector>

namespace helix::core {
    class TaskScheduler;
    class HealthMonitor;
}

namespace helix::integrity {

// ─────────────────────────────────────────────────────────────────────────────
// IntegrityEngine
// ─────────────────────────────────────────────────────────────────────────────
class IntegrityEngine final : public helix::core::ISubsystem {
public:
    static constexpr std::string_view kSubsystemName = "IntegrityEngine";

    /// Constructor — requires EventBus for event posting, TaskScheduler to
    /// register the ValidateCallback, and HealthMonitor for health updates.
    IntegrityEngine(helix::events::EventBus&    bus,
                    helix::core::TaskScheduler& scheduler,
                    helix::core::HealthMonitor& healthMonitor) noexcept;

    ~IntegrityEngine() override;

    // Non-copyable, non-movable.
    IntegrityEngine(const IntegrityEngine&)            = delete;
    IntegrityEngine& operator=(const IntegrityEngine&) = delete;

    // ── ISubsystem ────────────────────────────────────────────────────────────
    [[nodiscard]] std::string_view GetName()   const noexcept override;
    [[nodiscard]] HelixResult Initialize(const helix::core::SubsystemConfig& cfg) override;
    [[nodiscard]] HelixResult Start()    override;
    void                      Stop()     override;
    void                      Shutdown() override;
    [[nodiscard]] HealthState  GetHealth() const noexcept override;
    [[nodiscard]] helix::core::SubsystemState GetState() const noexcept override;

    // ── Direct access for testing / Phase 5 ───────────────────────────────────
    [[nodiscard]] BaselineManager&        GetBaselineManager()   noexcept;
    [[nodiscard]] CodeSectionVerifier&    GetCodeSectionVerifier() noexcept;
    [[nodiscard]] MemoryIntegrityScanner& GetMemoryScanner()    noexcept;

    // ── Metrics ───────────────────────────────────────────────────────────────
    [[nodiscard]] uint64_t TotalPassCount() const noexcept {
        return totalPass_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t TotalFailCount() const noexcept {
        return totalFail_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t TotalCyclesRun() const noexcept {
        return totalCycles_.load(std::memory_order_relaxed);
    }

private:
    // Called by TaskScheduler on the orchestration thread each validation tick.
    // Submits work to the worker pool; returns immediately (non-blocking).
    void TriggerValidationCycle();

    // Worker thread body — drains the work queue.
    void WorkerThreadBody();

    // Perform one full validation cycle: fast scan + conditional SHA-256 verify.
    void RunValidationCycle();

    // Publish integrity results to EventBus and update HealthMonitor.
    void PublishResults(const std::vector<VerifyResult>& results,
                        bool fastScanOnly = false);

    // ── Dependencies ──────────────────────────────────────────────────────────
    helix::events::EventBus&    bus_;
    helix::core::TaskScheduler& scheduler_;
    helix::core::HealthMonitor& healthMonitor_;

    // ── Owned subsystem components ────────────────────────────────────────────
    std::unique_ptr<BaselineManager>        baseline_;
    std::unique_ptr<CodeSectionVerifier>    codeVerifier_;
    std::unique_ptr<MemoryIntegrityScanner> scanner_;

    // ── Configuration ─────────────────────────────────────────────────────────
    uint32_t         workerThreadCount_{2};
    std::string      moduleFilter_;
    bool             selfOnly_         {true};
    HashAlgorithm    hashAlgo_         {HashAlgorithm::SHA256};
    bool             fastScanEnabled_  {true};

    // ── Worker thread pool ────────────────────────────────────────────────────
    std::vector<std::thread>       workers_;
    std::queue<std::function<void()>> workQueue_;
    std::mutex                     workMutex_;
    std::condition_variable        workCv_;
    std::atomic<bool>              workerStop_{false};

    // ── Cycle state ───────────────────────────────────────────────────────────
    // Guards against concurrent cycle execution (only one cycle at a time).
    std::atomic<bool>     cycleInFlight_{false};

    // ── Lifecycle state ───────────────────────────────────────────────────────
    std::atomic<uint32_t> state_{
        static_cast<uint32_t>(helix::core::SubsystemState::UNINITIALIZED)};

    // ── Metrics ───────────────────────────────────────────────────────────────
    std::atomic<uint64_t> totalPass_   {0};
    std::atomic<uint64_t> totalFail_   {0};
    std::atomic<uint64_t> totalCycles_ {0};
};

} // namespace helix::integrity
