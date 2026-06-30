// src/core/HelixOrchestrator.cpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// HelixOrchestrator implementation.
// ─────────────────────────────────────────────────────────────────────────────
#include "HelixOrchestrator.hpp"
#include "TaskScheduler.hpp"
#include "HealthMonitor.hpp"

#include "HelixVersion.hpp"  // generated into CMAKE_BINARY_DIR; provides HELIX_VERSION_STRING

#include <cassert>
#include <cstdio>
#include <algorithm>

// Windows process identity.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <Psapi.h>
#pragma comment(lib, "Psapi.lib")

namespace helix::core {

using namespace helix::events;

// ─────────────────────────────────────────────────────────────────────────────
// Construction / destruction
// ─────────────────────────────────────────────────────────────────────────────
HelixOrchestrator::HelixOrchestrator()
    : bus_(std::make_unique<EventBus>())
    , scheduler_(std::make_unique<TaskScheduler>(*bus_))
    , healthMonitor_(std::make_unique<HealthMonitor>(*bus_))
{}

HelixOrchestrator::~HelixOrchestrator() {
    if (running_.load(std::memory_order_acquire)) {
        Stop();
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Start — implements startup sequence §5.1
// ─────────────────────────────────────────────────────────────────────────────
HelixResult HelixOrchestrator::Start(const OrchestratorConfig& cfg) {
    bool expected = false;
    if (!running_.compare_exchange_strong(expected, true,
                                          std::memory_order_acq_rel)) {
        return HelixResult::ALREADY_RUNNING;
    }

    profileId_   = cfg.profileId;
    processId_   = static_cast<uint64_t>(::GetCurrentProcessId());

    // Determine process name.
    if (!cfg.processName.empty()) {
        processName_ = cfg.processName;
    } else {
        char buf[MAX_PATH] = {};
        ::GetModuleFileNameA(nullptr, buf, MAX_PATH);
        processName_ = buf;
        // Basename only.
        const auto pos = processName_.find_last_of("\\/");
        if (pos != std::string::npos) {
            processName_ = processName_.substr(pos + 1);
        }
    }

    // ── Step 2: EventBus::Initialize ─────────────────────────────────────────
    if (const auto r = bus_->Initialize(); r != HelixResult::OK) {
        running_.store(false, std::memory_order_release);
        return r;
    }

    // ── Steps 3–9 are deferred to later phases.
    //    Registered external subsystems are initialised here in order.
    {
        std::lock_guard lock(subsMutex_);
        for (auto& sub : registeredSubsystems_) {
            const auto r = InitAndStart(*sub, cfg.For(sub->GetName()));
            if (r != HelixResult::OK) {
                // Non-fatal: emit fault event and continue.
                // Subsystem will mark itself FAULTED.
                char desc[256];
                std::snprintf(desc, sizeof(desc),
                    "Subsystem '%.*s' failed to start: %.*s",
                    static_cast<int>(sub->GetName().size()),
                    sub->GetName().data(),
                    static_cast<int>(HelixResultToString(r).size()),
                    HelixResultToString(r).data());
                bus_->PostLifecycle(EventType::SUBSYSTEM_FAULT,
                                    HealthSeverity::CRITICAL,
                                    desc);
            }
        }
    }

    // ── Step 10: HealthMonitor::Initialize + Start ────────────────────────────
    if (const auto r = InitAndStart(*healthMonitor_,
                                     cfg.For(healthMonitor_->GetName()));
        r != HelixResult::OK)
    {
        running_.store(false, std::memory_order_release);
        return r;
    }

    // ── Step 11: TaskScheduler::Initialize + Start ────────────────────────────
    if (const auto r = InitAndStart(*scheduler_,
                                     cfg.For(scheduler_->GetName()));
        r != HelixResult::OK)
    {
        running_.store(false, std::memory_order_release);
        return r;
    }

    // ── Step 12: Emit HELIX_STARTED ───────────────────────────────────────────
    char startedDesc[256];
    std::snprintf(startedDesc, sizeof(startedDesc),
        "Helix v" HELIX_VERSION_STRING " started. "
        "Profile: %s. Process: %s (PID %llu)",
        profileId_.c_str(),
        processName_.c_str(),
        static_cast<unsigned long long>(processId_));

    bus_->PostLifecycle(EventType::HELIX_STARTED,
                        HealthSeverity::NOTICE,
                        startedDesc);

    return HelixResult::OK;
}

// ─────────────────────────────────────────────────────────────────────────────
// Stop — implements controlled shutdown §5.3
// ─────────────────────────────────────────────────────────────────────────────
void HelixOrchestrator::Stop() {
    if (!running_.exchange(false, std::memory_order_acq_rel)) {
        return;  // not running
    }

    // Transition health to STOPPING before emitting the event.
    healthMonitor_->SetFaulted("STOPPING");
    const auto hs = static_cast<uint32_t>(HealthState::STOPPING);
    // Direct post — the bus is still up at this point.
    HelixEvent stopEv;
    stopEv.type     = EventType::HEALTH_STATE_CHANGED;
    stopEv.priority = EventPriority::HIGH;
    stopEv.severity = HealthSeverity::NOTICE;
    stopEv.SetDescription("Helix stopping");
    bus_->Post(stopEv);

    // ── §5.3 Step 1: TaskScheduler::Stop ─────────────────────────────────────
    scheduler_->Stop();
    scheduler_->Shutdown();

    // ── §5.3 Step 2: Complete in-flight validation
    //    (Phase 4 IntegrityEngine handles this via its own stop flag.)

    // ── §5.3 Step 3: PluginLifecycleManager::UnloadAll (Phase 7 — deferred)

    // ── §5.3 Step 4: TelemetryMonitor::Flush (Phase 3 — deferred)
    //    For now: drain remaining EventBus events.
    bus_->Drain();
    bus_->Drain();  // two passes to flush any events posted during Stop()

    // ── §5.3 Step 5: Emit HELIX_STOPPED ──────────────────────────────────────
    char stoppedDesc[128];
    std::snprintf(stoppedDesc, sizeof(stoppedDesc),
        "Helix stopped. Profile: %s", profileId_.c_str());
    bus_->PostLifecycle(EventType::HELIX_STOPPED,
                        HealthSeverity::NOTICE,
                        stoppedDesc);
    bus_->Drain();

    // ── §5.3 Reverse shutdown order ────────────────────────────────────────────
    healthMonitor_->Stop();
    healthMonitor_->Shutdown();

    // External subsystems in reverse registration order.
    {
        std::lock_guard lock(subsMutex_);
        for (auto it = registeredSubsystems_.rbegin();
             it != registeredSubsystems_.rend(); ++it)
        {
            StopAndShutdown(**it);
        }
    }

    bus_->Shutdown();
}

// ─────────────────────────────────────────────────────────────────────────────
// IOrchestrator
// ─────────────────────────────────────────────────────────────────────────────
EventBus& HelixOrchestrator::GetEventBus() noexcept {
    return *bus_;
}

HealthState HelixOrchestrator::GetHealthState() const noexcept {
    return healthMonitor_->GetHealth();
}

ISubsystem* HelixOrchestrator::GetSubsystemByName(
    std::string_view name) const noexcept
{
    // Check built-in Phase 2 subsystems first.
    if (name == TaskScheduler::kSubsystemName)  return scheduler_.get();
    if (name == HealthMonitor::kSubsystemName)  return healthMonitor_.get();

    std::lock_guard lock(subsMutex_);
    auto it = subsystemIndex_.find(std::string(name));
    return (it != subsystemIndex_.end()) ? it->second : nullptr;
}

OrchestratorInfo HelixOrchestrator::GetInfo() const noexcept {
    return OrchestratorInfo{
        .helixVersion = HELIX_VERSION_STRING,
        .profileId    = profileId_,
        .processId    = processId_,
        .processName  = processName_,
    };
}

void HelixOrchestrator::RequestControlledHalt(std::string_view reason) noexcept {
    if (!haltRequested_.exchange(true, std::memory_order_acq_rel)) {
        // Post a RESPONSE_TAKEN event with CONTROLLED_HALT payload, then stop.
        struct ResponsePayload { uint32_t response; };
        HelixEvent ev;
        ev.type     = EventType::RESPONSE_TAKEN;
        ev.priority = EventPriority::HIGH;
        ev.severity = HealthSeverity::CRITICAL;
        ev.SetPayload(ResponsePayload{
            static_cast<uint32_t>(ResilienceResponse::CONTROLLED_HALT)});
        ev.SetDescription(reason);
        bus_->Post(ev);

        // Actual Stop() call deferred to avoid re-entrance from within an
        // OnEvent() callback — the orchestration loop will see the halt flag.
        scheduler_->SetValidateCallback(nullptr);  // no more validation tasks
        scheduler_->Stop();
        // The calling thread (or the orchestration loop) will call Stop().
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// RegisterSubsystem
// ─────────────────────────────────────────────────────────────────────────────
void HelixOrchestrator::RegisterSubsystem(
    std::shared_ptr<ISubsystem> subsystem)
{
    if (!subsystem) return;
    std::lock_guard lock(subsMutex_);
    const std::string name(subsystem->GetName());
    subsystemIndex_[name] = subsystem.get();
    registeredSubsystems_.push_back(std::move(subsystem));
}

// ─────────────────────────────────────────────────────────────────────────────
// Direct accessors
// ─────────────────────────────────────────────────────────────────────────────
TaskScheduler& HelixOrchestrator::GetTaskScheduler() noexcept {
    return *scheduler_;
}

HealthMonitor& HelixOrchestrator::GetHealthMonitor() noexcept {
    return *healthMonitor_;
}

// ─────────────────────────────────────────────────────────────────────────────
// InitAndStart (private)
// ─────────────────────────────────────────────────────────────────────────────
HelixResult HelixOrchestrator::InitAndStart(ISubsystem& sub,
                                             const SubsystemConfig& cfg)
{
    if (const auto r = sub.Initialize(cfg); r != HelixResult::OK) {
        return r;
    }

    if (const auto r = sub.Start(); r != HelixResult::OK) {
        sub.Shutdown();
        return r;
    }

    char desc[256];
    std::snprintf(desc, sizeof(desc),
        "Subsystem '%.*s' initialized",
        static_cast<int>(sub.GetName().size()),
        sub.GetName().data());

    bus_->PostLifecycle(EventType::SUBSYSTEM_INITIALIZED,
                        HealthSeverity::NOTICE,
                        desc);
    return HelixResult::OK;
}

// ─────────────────────────────────────────────────────────────────────────────
// StopAndShutdown (private)
// ─────────────────────────────────────────────────────────────────────────────
void HelixOrchestrator::StopAndShutdown(ISubsystem& sub) noexcept {
    sub.Stop();
    sub.Shutdown();
}

} // namespace helix::core
