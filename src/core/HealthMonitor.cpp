// src/core/HealthMonitor.cpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// HealthMonitor implementation.
// ─────────────────────────────────────────────────────────────────────────────
#include "HealthMonitor.hpp"

#include <cassert>
#include <cstdio>
#include <thread>
#include <chrono>

// Windows thread priority API.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

namespace helix::core {

using namespace helix::events;

// ─────────────────────────────────────────────────────────────────────────────
// Construction / destruction
// ─────────────────────────────────────────────────────────────────────────────
HealthMonitor::HealthMonitor(EventBus& bus) noexcept
    : bus_(bus)
{}

HealthMonitor::~HealthMonitor() {
    Stop();
    Shutdown();
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — identity
// ─────────────────────────────────────────────────────────────────────────────
std::string_view HealthMonitor::GetName() const noexcept {
    return kSubsystemName;
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — Initialize
// ─────────────────────────────────────────────────────────────────────────────
HelixResult HealthMonitor::Initialize(const SubsystemConfig& cfg) {
    const auto current = static_cast<SubsystemState>(
        state_.load(std::memory_order_acquire));
    if (current != SubsystemState::UNINITIALIZED) {
        return HelixResult::ALREADY_RUNNING;
    }

    const uint64_t pollMs = cfg.GetUInt64Or(
        SubsystemConfig::kHealthPollIntervalMs, 5000u);
    pollInterval_ = std::chrono::milliseconds(pollMs);

    // Register as EventBus handler for the types we care about.
    bus_.RegisterHandler(this);

    state_.store(static_cast<uint32_t>(SubsystemState::INITIALIZED),
                 std::memory_order_release);
    return HelixResult::OK;
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — Start
// ─────────────────────────────────────────────────────────────────────────────
HelixResult HealthMonitor::Start() {
    const auto current = static_cast<SubsystemState>(
        state_.load(std::memory_order_acquire));
    if (current != SubsystemState::INITIALIZED &&
        current != SubsystemState::STOPPED) {
        return HelixResult::NOT_INITIALIZED;
    }

    stopRequested_.store(false, std::memory_order_release);
    healthThread_ = std::thread([this] { RunHealthThread(); });

    state_.store(static_cast<uint32_t>(SubsystemState::RUNNING),
                 std::memory_order_release);
    return HelixResult::OK;
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — Stop
// ─────────────────────────────────────────────────────────────────────────────
void HealthMonitor::Stop() {
    stopRequested_.store(true, std::memory_order_release);
    if (healthThread_.joinable()) {
        healthThread_.join();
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
void HealthMonitor::Shutdown() {
    bus_.UnregisterHandler(this);
    state_.store(static_cast<uint32_t>(SubsystemState::UNINITIALIZED),
                 std::memory_order_release);
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — health / state queries
// ─────────────────────────────────────────────────────────────────────────────
HealthState HealthMonitor::GetHealth() const noexcept {
    return static_cast<HealthState>(
        healthState_.load(std::memory_order_acquire));
}

SubsystemState HealthMonitor::GetState() const noexcept {
    return static_cast<SubsystemState>(
        state_.load(std::memory_order_acquire));
}

// ─────────────────────────────────────────────────────────────────────────────
// IEventHandler
// ─────────────────────────────────────────────────────────────────────────────
const char* HealthMonitor::HandlerName() const noexcept {
    return "HealthMonitor";
}

std::span<const EventType> HealthMonitor::SubscribedTypes() const noexcept {
    return std::span<const EventType>(kSubscribedTypes.data(),
                                      kSubscribedTypes.size());
}

void HealthMonitor::OnEvent(const HelixEvent& event) noexcept {
    switch (event.type) {
        case EventType::INTEGRITY_FAIL:
            UpdateFromIntegrityResult(IntegrityStatus::FAIL);
            break;

        case EventType::INTEGRITY_PASS:
            UpdateFromIntegrityResult(IntegrityStatus::PASS);
            break;

        case EventType::SUBSYSTEM_FAULT:
            // Any subsystem fault pushes us to at least DEGRADED.
            TransitionHealth(HealthState::DEGRADED, "SUBSYSTEM_FAULT received");
            break;

        case EventType::RESPONSE_TAKEN: {
            // ResilienceEngine chose CONTROLLED_HALT — honour it.
            // The ResilienceResponse is packed in the payload as uint32_t.
            struct ResponsePayload { uint32_t response; };
            auto rp = event.GetPayload<ResponsePayload>();
            if (rp.response ==
                static_cast<uint32_t>(ResilienceResponse::CONTROLLED_HALT))
            {
                TransitionHealth(HealthState::FAULTED, "CONTROLLED_HALT");
            } else if (rp.response ==
                       static_cast<uint32_t>(ResilienceResponse::DEGRADE))
            {
                TransitionHealth(HealthState::DEGRADED, "DEGRADE response taken");
            }
            break;
        }

        case EventType::HEALTH_STATE_CHANGED:
            // Self-posted; ignore to avoid recursion.
            break;

        default:
            break;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Public health API
// ─────────────────────────────────────────────────────────────────────────────
void HealthMonitor::UpdateFromIntegrityResult(IntegrityStatus status) noexcept {
    if (status == IntegrityStatus::FAIL) {
        const uint32_t prev =
            consecutiveFailures_.fetch_add(1u, std::memory_order_relaxed);

        // First failure → DEGRADED.  Additional failures → FAULTED.
        if (prev == 0) {
            TransitionHealth(HealthState::DEGRADED, "Integrity check failed");
        } else {
            TransitionHealth(HealthState::FAULTED,
                             "Integrity check failed (consecutive)");
        }
    } else if (status == IntegrityStatus::PASS) {
        consecutiveFailures_.store(0u, std::memory_order_relaxed);
        // Recover from DEGRADED if no other fault is present.
        const auto hs = static_cast<HealthState>(
            healthState_.load(std::memory_order_acquire));
        if (hs == HealthState::DEGRADED) {
            TransitionHealth(HealthState::HEALTHY, "Integrity checks passing");
        }
    }
}

void HealthMonitor::SetFaulted(std::string_view reason) noexcept {
    TransitionHealth(HealthState::FAULTED, reason);
}

void HealthMonitor::SetHealthy() noexcept {
    consecutiveFailures_.store(0u, std::memory_order_relaxed);

    // Force transition to HEALTHY regardless of current state.
    // This path is only called by RecoveryOrchestrator (Phase 9) after a
    // successful recovery action — the caller has already verified it is safe.
    const uint32_t newVal  = static_cast<uint32_t>(HealthState::HEALTHY);
    const uint32_t prevVal = healthState_.exchange(newVal, std::memory_order_acq_rel);

    if (prevVal != newVal) {
        struct StateChangePayload { uint32_t previousState; uint32_t newState; };
        StateChangePayload p{prevVal, newVal};

        HelixEvent ev;
        ev.type     = EventType::HEALTH_STATE_CHANGED;
        ev.priority = EventPriority::LOW;
        ev.severity = HealthSeverity::NOTICE;
        ev.SetPayload(p);
        ev.SetDescription("Recovery — health restored to HEALTHY");
        bus_.Post(ev);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// TransitionHealth (private)
// ─────────────────────────────────────────────────────────────────────────────
void HealthMonitor::TransitionHealth(HealthState newState,
                                      std::string_view reason) noexcept {
    const uint32_t newVal = static_cast<uint32_t>(newState);

    // We accept any transition to FAULTED unconditionally.
    // We only advance HEALTHY → DEGRADED or HEALTHY/DEGRADED → FAULTED.
    // We never go FAULTED → DEGRADED or FAULTED → HEALTHY via this path
    // (SetHealthy() does the explicit recovery).
    const uint32_t prev = healthState_.load(std::memory_order_acquire);

    if (prev == newVal) return;   // no change

    // Enforce monotone-downgrade rule: only increase severity.
    // HEALTHY=0, DEGRADED=1, FAULTED=2, STOPPING=3
    const bool shouldTransition = (newVal > prev) ||
        (newState == HealthState::HEALTHY &&
         prev != static_cast<uint32_t>(HealthState::FAULTED));

    if (!shouldTransition) return;

    // Attempt CAS — only one winner posts the event.
    uint32_t expected = prev;
    if (!healthState_.compare_exchange_strong(expected, newVal,
                                               std::memory_order_acq_rel)) {
        return;  // another thread won
    }

    // Post HEALTH_STATE_CHANGED to EventBus.
    struct StateChangePayload {
        uint32_t previousState;
        uint32_t newState;
    };
    StateChangePayload p{prev, newVal};

    HelixEvent ev;
    ev.type     = EventType::HEALTH_STATE_CHANGED;
    ev.priority = EventPriority::LOW;
    ev.severity = (newState == HealthState::FAULTED)
                    ? HealthSeverity::ALERT
                    : HealthSeverity::WARNING;
    ev.SetPayload(p);
    ev.SetDescription(reason);
    bus_.Post(ev);
}

// ─────────────────────────────────────────────────────────────────────────────
// RunHealthThread (private) — Health Monitor Thread
// ─────────────────────────────────────────────────────────────────────────────
void HealthMonitor::RunHealthThread() {
    // Lower the thread priority (architecture §7.1 — LOW priority).
    ::SetThreadPriority(::GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);

    while (!stopRequested_.load(std::memory_order_acquire)) {
        // Sleep in small increments to remain responsive to Stop().
        const auto sliceMs = std::chrono::milliseconds(100);
        auto remaining = pollInterval_;

        while (remaining > std::chrono::milliseconds(0) &&
               !stopRequested_.load(std::memory_order_acquire))
        {
            const auto sleep = (remaining < sliceMs) ? remaining : sliceMs;
            std::this_thread::sleep_for(sleep);
            remaining -= sleep;
        }

        if (stopRequested_.load(std::memory_order_acquire)) break;

        // Periodic health tick — currently a no-op aggregation pass.
        // Phase 4+ will register subsystem health queries here.
        // For now: if STOPPING has been signalled, move to STOPPING state.
        const auto hs = static_cast<HealthState>(
            healthState_.load(std::memory_order_acquire));
        (void)hs;  // reserved for future subsystem walk
    }
}

} // namespace helix::core
