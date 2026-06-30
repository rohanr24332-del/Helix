// src/core/TaskScheduler.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// TaskScheduler — drives the orchestration tick loop (§5.1 step 11, §7.1).
//
// Responsibilities:
//   • Run the single Orchestration Thread (§7.1).
//   • Each tick: drain the EventBus, check whether a validation task is due,
//     and submit the validation work-item.
//   • The actual integrity validation is CPU-bound and runs on the Integrity
//     Worker Thread Pool (Phase 4).  TaskScheduler only fires the trigger;
//     it holds a std::function<void()> callback (ValidateCallback) that
//     Phase 4's IntegrityEngine sets via SetValidateCallback().
//   • Supports configurable tick interval (default 10 ms) and validation
//     base interval (default 5000 ms, overridden by AdaptiveValidator in
//     Phase 5).
//
// Threading:
//   Orchestration Thread — TaskScheduler::Start() launches it.
//   The thread runs RunOrchestrationLoop() until stopRequested_ is set.
//   Stop() sets the flag and joins.
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include "helix/core/ISubsystem.hpp"
#include "helix/core/SubsystemConfig.hpp"
#include "helix/core/HelixFwd.hpp"
#include "helix/events/EventBus.hpp"

#include <atomic>
#include <chrono>
#include <functional>
#include <mutex>
#include <thread>
#include <string_view>

namespace helix::core {

// ─────────────────────────────────────────────────────────────────────────────
// TaskScheduler
// ─────────────────────────────────────────────────────────────────────────────
class TaskScheduler final : public ISubsystem {
public:
    static constexpr std::string_view kSubsystemName = "TaskScheduler";

    // Callback type invoked each time a validation cycle is due.
    // Phase 4 IntegrityEngine sets this.  Until then it is null and no
    // validation is dispatched (TaskScheduler just keeps ticking / draining).
    using ValidateCallback = std::function<void()>;

    explicit TaskScheduler(events::EventBus& bus) noexcept;
    ~TaskScheduler() override;

    // Non-copyable, non-movable.
    TaskScheduler(const TaskScheduler&)            = delete;
    TaskScheduler& operator=(const TaskScheduler&) = delete;

    // ── ISubsystem ────────────────────────────────────────────────────────────
    [[nodiscard]] std::string_view GetName()    const noexcept override;
    [[nodiscard]] HelixResult      Initialize(const SubsystemConfig& cfg) override;
    [[nodiscard]] HelixResult      Start()      override;
    void                           Stop()       override;
    void                           Shutdown()   override;
    [[nodiscard]] HealthState      GetHealth()  const noexcept override;
    [[nodiscard]] SubsystemState   GetState()   const noexcept override;

    // ── Scheduling configuration ──────────────────────────────────────────────

    /// Set the callback that fires when a validation task is due.
    /// Thread-safe; may be called before Start().
    void SetValidateCallback(ValidateCallback cb) noexcept;

    /// Override the base validation interval (used by AdaptiveValidator in
    /// Phase 5 to implement scheduling variation).
    void SetNextValidationInterval(std::chrono::milliseconds interval) noexcept;

    // ── Diagnostics ───────────────────────────────────────────────────────────
    [[nodiscard]] uint64_t TickCount()             const noexcept;
    [[nodiscard]] uint64_t ValidationTasksFired()  const noexcept;

private:
    void RunOrchestrationLoop();

    // ── Dependencies ──────────────────────────────────────────────────────────
    events::EventBus& bus_;

    // ── Configuration ─────────────────────────────────────────────────────────
    std::chrono::milliseconds tickInterval_{10};           // orchestration tick
    std::chrono::milliseconds validationInterval_{5000};   // how often to validate

    // ── Validation callback (set by IntegrityEngine in Phase 4) ──────────────
    ValidateCallback          validateCb_;
    mutable std::mutex        cbMutex_;   // guards validateCb_ during Set/call

    // ── State ─────────────────────────────────────────────────────────────────
    std::atomic<uint32_t>     state_{
        static_cast<uint32_t>(SubsystemState::UNINITIALIZED)};
    std::atomic<bool>         stopRequested_{false};

    // ── Next validation deadline ──────────────────────────────────────────────
    std::atomic<int64_t>      nextValidationNs_{0}; // steady_clock nanoseconds

    // ── Metrics ───────────────────────────────────────────────────────────────
    std::atomic<uint64_t>     tickCount_{0};
    std::atomic<uint64_t>     validationTasksFired_{0};

    // ── Thread ────────────────────────────────────────────────────────────────
    std::thread               orchThread_;
};

} // namespace helix::core
