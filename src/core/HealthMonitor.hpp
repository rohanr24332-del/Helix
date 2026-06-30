// src/core/HealthMonitor.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// HealthMonitor — maintains aggregate HealthState and runs the periodic
// health aggregation thread (§5.1 step 10, §7.1).
//
// Responsibilities:
//   • Own the std::atomic<HealthState> that all other subsystems read.
//   • Subscribe to EventBus for INTEGRITY_FAIL, SUBSYSTEM_FAULT,
//     HEALTH_STATE_CHANGED, INTEGRITY_PASS, RESPONSE_TAKEN events.
//   • On relevant events: update health state and emit HEALTH_STATE_CHANGED
//     back to the EventBus if the aggregate state changes.
//   • Run a low-priority background thread that performs periodic health
//     aggregation independent of the event stream (dead subsystem detection).
//
// Threading (§7.1):
//   Thread:   Health Monitor Thread, priority LOW
//   State:    HealthState is std::atomic<uint32_t> — readable from any thread
//   EventBus callbacks: on orchestration thread (non-blocking)
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include "helix/core/ISubsystem.hpp"
#include "helix/core/SubsystemConfig.hpp"
#include "helix/core/HelixFwd.hpp"
#include "helix/events/IEventHandler.hpp"
#include "helix/events/EventBus.hpp"
#include "helix/events/HelixEvent.hpp"
#include "helix/events/EventTypes.hpp"

#include <atomic>
#include <thread>
#include <chrono>
#include <array>
#include <span>
#include <string_view>
#include <cstdint>

namespace helix::core {

// ─────────────────────────────────────────────────────────────────────────────
// HealthMonitor
// ─────────────────────────────────────────────────────────────────────────────
class HealthMonitor final
    : public ISubsystem
    , public events::IEventHandler
{
public:
    // Subsystem name used by IOrchestrator::GetSubsystem<HealthMonitor>().
    static constexpr std::string_view kSubsystemName = "HealthMonitor";

    explicit HealthMonitor(events::EventBus& bus) noexcept;
    ~HealthMonitor() override;

    // Non-copyable, non-movable.
    HealthMonitor(const HealthMonitor&)            = delete;
    HealthMonitor& operator=(const HealthMonitor&) = delete;

    // ── ISubsystem ────────────────────────────────────────────────────────────
    [[nodiscard]] std::string_view GetName()    const noexcept override;
    [[nodiscard]] HelixResult      Initialize(const SubsystemConfig& cfg) override;
    [[nodiscard]] HelixResult      Start()      override;
    void                           Stop()       override;
    void                           Shutdown()   override;
    [[nodiscard]] HealthState      GetHealth()  const noexcept override;
    [[nodiscard]] SubsystemState   GetState()   const noexcept override;

    // ── IEventHandler ─────────────────────────────────────────────────────────
    void OnEvent(const events::HelixEvent& event) noexcept override;
    [[nodiscard]] const char* HandlerName() const noexcept override;
    [[nodiscard]] std::span<const events::EventType>
        SubscribedTypes() const noexcept override;

    // ── Public health API ─────────────────────────────────────────────────────

    /// Update aggregate health in response to an integrity result.
    /// Called by OnEvent() for INTEGRITY_FAIL / INTEGRITY_PASS.
    void UpdateFromIntegrityResult(IntegrityStatus status) noexcept;

    /// Force health state to FAULTED — used by ResilienceEngine (Phase 9).
    void SetFaulted(std::string_view reason) noexcept;

    /// Reset health to HEALTHY — called by RecoveryOrchestrator on recovery.
    void SetHealthy() noexcept;

    /// Consecutive INTEGRITY_FAIL count since last PASS.
    [[nodiscard]] uint32_t ConsecutiveFailureCount() const noexcept {
        return consecutiveFailures_.load(std::memory_order_relaxed);
    }

private:
    void RunHealthThread();

    // Transition and emit HEALTH_STATE_CHANGED if the state changes.
    void TransitionHealth(HealthState newState, std::string_view reason) noexcept;

    // ── Dependencies ──────────────────────────────────────────────────────────
    events::EventBus& bus_;

    // ── Configuration ─────────────────────────────────────────────────────────
    std::chrono::milliseconds pollInterval_{5000};

    // ── State ─────────────────────────────────────────────────────────────────
    std::atomic<uint32_t> state_{
        static_cast<uint32_t>(SubsystemState::UNINITIALIZED)};
    std::atomic<uint32_t> healthState_{
        static_cast<uint32_t>(HealthState::HEALTHY)};
    std::atomic<uint32_t> consecutiveFailures_{0};
    std::atomic<bool>     stopRequested_{false};

    // ── Background thread ─────────────────────────────────────────────────────
    std::thread healthThread_;

    // ── Subscribed event types (static array storage, span points here) ───────
    static constexpr std::array<events::EventType, 5> kSubscribedTypes = {
        events::EventType::INTEGRITY_FAIL,
        events::EventType::INTEGRITY_PASS,
        events::EventType::SUBSYSTEM_FAULT,
        events::EventType::HEALTH_STATE_CHANGED,
        events::EventType::RESPONSE_TAKEN,
    };
};

} // namespace helix::core
