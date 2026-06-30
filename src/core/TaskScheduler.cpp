// src/core/TaskScheduler.cpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// TaskScheduler implementation.
// ─────────────────────────────────────────────────────────────────────────────
#include "TaskScheduler.hpp"

#include <cassert>
#include <chrono>
#include <cstdio>

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

namespace helix::core {

using namespace helix::events;
using Clock = std::chrono::steady_clock;

// ─────────────────────────────────────────────────────────────────────────────
// Construction / destruction
// ─────────────────────────────────────────────────────────────────────────────
TaskScheduler::TaskScheduler(EventBus& bus) noexcept
    : bus_(bus)
{}

TaskScheduler::~TaskScheduler() {
    Stop();
    Shutdown();
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — identity
// ─────────────────────────────────────────────────────────────────────────────
std::string_view TaskScheduler::GetName() const noexcept {
    return kSubsystemName;
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — Initialize
// ─────────────────────────────────────────────────────────────────────────────
HelixResult TaskScheduler::Initialize(const SubsystemConfig& cfg) {
    const auto current = static_cast<SubsystemState>(
        state_.load(std::memory_order_acquire));
    if (current != SubsystemState::UNINITIALIZED) {
        return HelixResult::ALREADY_RUNNING;
    }

    const uint64_t tickMs = cfg.GetUInt64Or(
        SubsystemConfig::kTickIntervalMs, 10u);
    tickInterval_ = std::chrono::milliseconds(tickMs);

    // Base validation interval — may be overridden by AdaptiveValidator (Phase 5).
    // Read from profile key "base_interval_ms" if present.
    const uint64_t valMs = cfg.GetUInt64Or("base_interval_ms", 5000u);
    validationInterval_ = std::chrono::milliseconds(valMs);

    state_.store(static_cast<uint32_t>(SubsystemState::INITIALIZED),
                 std::memory_order_release);
    return HelixResult::OK;
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — Start
// ─────────────────────────────────────────────────────────────────────────────
HelixResult TaskScheduler::Start() {
    const auto current = static_cast<SubsystemState>(
        state_.load(std::memory_order_acquire));
    if (current != SubsystemState::INITIALIZED &&
        current != SubsystemState::STOPPED) {
        return HelixResult::NOT_INITIALIZED;
    }

    stopRequested_.store(false, std::memory_order_release);

    // Set the first validation deadline.
    const auto now = Clock::now();
    const int64_t deadlineNs =
        (now + validationInterval_).time_since_epoch().count();
    nextValidationNs_.store(deadlineNs, std::memory_order_release);

    orchThread_ = std::thread([this] { RunOrchestrationLoop(); });

    state_.store(static_cast<uint32_t>(SubsystemState::RUNNING),
                 std::memory_order_release);
    return HelixResult::OK;
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — Stop
// ─────────────────────────────────────────────────────────────────────────────
void TaskScheduler::Stop() {
    stopRequested_.store(true, std::memory_order_release);
    if (orchThread_.joinable()) {
        orchThread_.join();
    }
    const auto current = static_cast<SubsystemState>(
        state_.load(std::memory_order_acquire));
    if (current == SubsystemState::RUNNING) {
        state_.store(static_cast<uint32_t>(SubsystemState::STOPPED),
                     std::memory_order_release);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — Shutdown
// ─────────────────────────────────────────────────────────────────────────────
void TaskScheduler::Shutdown() {
    // Nothing to release beyond the thread (already joined in Stop()).
    state_.store(static_cast<uint32_t>(SubsystemState::UNINITIALIZED),
                 std::memory_order_release);
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — health / state
// ─────────────────────────────────────────────────────────────────────────────
HealthState TaskScheduler::GetHealth() const noexcept {
    const auto s = static_cast<SubsystemState>(
        state_.load(std::memory_order_acquire));
    switch (s) {
        case SubsystemState::RUNNING:       return HealthState::HEALTHY;
        case SubsystemState::INITIALIZED:
        case SubsystemState::STOPPED:       return HealthState::DEGRADED;
        case SubsystemState::FAULTED:       return HealthState::FAULTED;
        default:                            return HealthState::DEGRADED;
    }
}

SubsystemState TaskScheduler::GetState() const noexcept {
    return static_cast<SubsystemState>(
        state_.load(std::memory_order_acquire));
}

// ─────────────────────────────────────────────────────────────────────────────
// Scheduling helpers
// ─────────────────────────────────────────────────────────────────────────────
void TaskScheduler::SetValidateCallback(ValidateCallback cb) noexcept {
    std::lock_guard lock(cbMutex_);
    validateCb_ = std::move(cb);
}

void TaskScheduler::SetNextValidationInterval(
    std::chrono::milliseconds interval) noexcept
{
    const auto deadline = Clock::now() + interval;
    nextValidationNs_.store(deadline.time_since_epoch().count(),
                             std::memory_order_release);
}

// ─────────────────────────────────────────────────────────────────────────────
// Diagnostics
// ─────────────────────────────────────────────────────────────────────────────
uint64_t TaskScheduler::TickCount() const noexcept {
    return tickCount_.load(std::memory_order_relaxed);
}

uint64_t TaskScheduler::ValidationTasksFired() const noexcept {
    return validationTasksFired_.load(std::memory_order_relaxed);
}

// ─────────────────────────────────────────────────────────────────────────────
// RunOrchestrationLoop — Orchestration Thread body
//
// Each tick:
//   1. Drain EventBus (HIGH fully, up to kNormalBatchSize NORMAL,
//      up to kLowBatchSize LOW) — §6.3.
//   2. Check whether the next validation deadline has passed.
//   3. If so: invoke validate callback (if registered) and reset deadline.
//   4. Sleep for the remainder of the tick interval.
// ─────────────────────────────────────────────────────────────────────────────
void TaskScheduler::RunOrchestrationLoop() {
    // Orchestration thread runs at NORMAL priority (§7.1).
    ::SetThreadPriority(::GetCurrentThread(), THREAD_PRIORITY_NORMAL);

    while (!stopRequested_.load(std::memory_order_acquire)) {
        const auto tickStart = Clock::now();

        // ── 1. Drain EventBus ─────────────────────────────────────────────
        bus_.Drain();
        tickCount_.fetch_add(1u, std::memory_order_relaxed);

        // ── 2/3. Check validation deadline ───────────────────────────────
        const auto nowNs = Clock::now().time_since_epoch().count();
        const auto deadlineNs =
            nextValidationNs_.load(std::memory_order_acquire);

        if (nowNs >= deadlineNs) {
            // Advance deadline first so we don't re-trigger if the callback
            // is slow (though it should be non-blocking / async).
            const auto nextDeadline =
                Clock::now() + validationInterval_;
            nextValidationNs_.store(
                nextDeadline.time_since_epoch().count(),
                std::memory_order_release);

            // Invoke validation callback if set.
            ValidateCallback cb;
            {
                std::lock_guard lock(cbMutex_);
                cb = validateCb_;
            }
            if (cb) {
                cb();
                validationTasksFired_.fetch_add(1u, std::memory_order_relaxed);
            }
        }

        // ── 4. Sleep for remainder of tick interval ───────────────────────
        const auto elapsed = Clock::now() - tickStart;
        if (elapsed < tickInterval_) {
            std::this_thread::sleep_for(tickInterval_ - elapsed);
        }
    }
}

} // namespace helix::core
