// src/telemetry/TelemetryMonitor.cpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// TelemetryMonitor implementation.
// ─────────────────────────────────────────────────────────────────────────────
#include "TelemetryMonitor.hpp"

#include <cstdio>
#include <chrono>
#include <thread>

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

namespace helix::telemetry {

using namespace helix::events;
using namespace helix::core;

// ─────────────────────────────────────────────────────────────────────────────
// Construction / destruction
// ─────────────────────────────────────────────────────────────────────────────
TelemetryMonitor::TelemetryMonitor(EventBus& bus) noexcept
    : bus_(bus)
{}

TelemetryMonitor::~TelemetryMonitor() {
    Stop();
    Shutdown();
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — GetName
// ─────────────────────────────────────────────────────────────────────────────
std::string_view TelemetryMonitor::GetName() const noexcept {
    return kSubsystemName;
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — Initialize
// ─────────────────────────────────────────────────────────────────────────────
HelixResult TelemetryMonitor::Initialize(const SubsystemConfig& cfg) {
    const auto current = static_cast<SubsystemState>(
        state_.load(std::memory_order_acquire));
    if (current != SubsystemState::UNINITIALIZED) {
        return HelixResult::ALREADY_RUNNING;
    }

    // ── Parse sink enable flags ───────────────────────────────────────────────
    etwEnabled_  = cfg.GetBoolOr("etw_enabled",  true);
    jsonEnabled_ = cfg.GetBoolOr("json_enabled", true);
    siemEnabled_ = cfg.GetBoolOr("siem_enabled", true);

    // ── EtwProvider ───────────────────────────────────────────────────────────
    if (etwEnabled_) {
        if (!etw_.Register()) {
            // ETW failure is non-fatal — log to debug output and disable.
            ::OutputDebugStringA(
                "Helix TelemetryMonitor: ETW registration failed; "
                "ETW sink disabled.\n");
            etwEnabled_ = false;
        }
    }

    // ── JsonLogger ────────────────────────────────────────────────────────────
    if (jsonEnabled_) {
        const std::string logDir = cfg.GetStringOr("log_directory",
                                                    ".\\helix_logs");
        jsonLogger_ = std::make_unique<JsonLogger>(logDir);

        const uint64_t maxSizeMb = cfg.GetUInt64Or("max_log_size_mb", 64u);
        jsonLogger_->SetMaxFileSizeBytes(maxSizeMb * 1024u * 1024u);

        const uint64_t maxFiles = cfg.GetUInt64Or("max_log_files", 8u);
        jsonLogger_->SetMaxRotatedFiles(static_cast<uint32_t>(maxFiles));

        if (!jsonLogger_->Open()) {
            ::OutputDebugStringA(
                "Helix TelemetryMonitor: JSON log open failed; "
                "JSON sink disabled.\n");
            jsonEnabled_ = false;
            jsonLogger_.reset();
        }
    }

    // ── SiemForwarder ─────────────────────────────────────────────────────────
    if (siemEnabled_) {
        if (!siem_.Open(cfg)) {
            ::OutputDebugStringA(
                "Helix TelemetryMonitor: SIEM forwarder open failed; "
                "SIEM sink disabled.\n");
            siemEnabled_ = false;
        }
    }

    // ── Register as EventBus catch-all handler ────────────────────────────────
    bus_.RegisterHandler(this);

    state_.store(static_cast<uint32_t>(SubsystemState::INITIALIZED),
                 std::memory_order_release);
    return HelixResult::OK;
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — Start
// ─────────────────────────────────────────────────────────────────────────────
HelixResult TelemetryMonitor::Start() {
    const auto current = static_cast<SubsystemState>(
        state_.load(std::memory_order_acquire));
    if (current != SubsystemState::INITIALIZED &&
        current != SubsystemState::STOPPED) {
        return HelixResult::NOT_INITIALIZED;
    }

    stopRequested_.store(false, std::memory_order_release);
    ioThread_ = std::thread([this] { RunIoThread(); });

    state_.store(static_cast<uint32_t>(SubsystemState::RUNNING),
                 std::memory_order_release);

    // Annotate ETW that telemetry is now live.
    if (etwEnabled_) {
        etw_.WriteDiagnostic(HealthSeverity::NOTICE,
                             "TelemetryMonitor started");
    }

    return HelixResult::OK;
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — Stop
// ─────────────────────────────────────────────────────────────────────────────
void TelemetryMonitor::Stop() {
    stopRequested_.store(true, std::memory_order_release);
    if (ioThread_.joinable()) {
        ioThread_.join();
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
void TelemetryMonitor::Shutdown() {
    bus_.UnregisterHandler(this);

    if (etwEnabled_) {
        etw_.WriteDiagnostic(HealthSeverity::NOTICE,
                             "TelemetryMonitor shutdown");
        etw_.Unregister();
        etwEnabled_ = false;
    }

    if (jsonEnabled_ && jsonLogger_) {
        jsonLogger_->Flush();
        jsonLogger_->Close();
        jsonEnabled_ = false;
    }

    if (siemEnabled_) {
        siem_.Close();
        siemEnabled_ = false;
    }

    state_.store(static_cast<uint32_t>(SubsystemState::UNINITIALIZED),
                 std::memory_order_release);
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — GetHealth / GetState
// ─────────────────────────────────────────────────────────────────────────────
HealthState TelemetryMonitor::GetHealth() const noexcept {
    const auto s = static_cast<SubsystemState>(
        state_.load(std::memory_order_acquire));
    switch (s) {
        case SubsystemState::RUNNING:      return HealthState::HEALTHY;
        case SubsystemState::INITIALIZED:
        case SubsystemState::STOPPED:      return HealthState::DEGRADED;
        case SubsystemState::FAULTED:      return HealthState::FAULTED;
        default:                           return HealthState::DEGRADED;
    }
}

SubsystemState TelemetryMonitor::GetState() const noexcept {
    return static_cast<SubsystemState>(
        state_.load(std::memory_order_acquire));
}

// ─────────────────────────────────────────────────────────────────────────────
// IEventHandler — OnEvent (orchestration thread, must be < 1 ms)
// ─────────────────────────────────────────────────────────────────────────────
void TelemetryMonitor::OnEvent(const HelixEvent& event) noexcept {
    if (!ioQueue_.TryPush(event)) {
        eventsDropped_.fetch_add(1u, std::memory_order_relaxed);

        // If the queue is full and the event is critical, post a
        // TELEMETRY_SINK_FAULT warning back to the bus.
        // Guard with a counter to avoid a fault storm.
        static std::atomic<uint64_t> faultThrottle{0};
        const uint64_t prev =
            faultThrottle.fetch_add(1u, std::memory_order_relaxed);
        if (prev % 100u == 0u) {
            // Post asynchronously — if this fails too that's acceptable.
            HelixEvent fault;
            fault.type     = EventType::TELEMETRY_SINK_FAULT;
            fault.priority = EventPriority::NORMAL;
            fault.severity = HealthSeverity::WARNING;
            fault.SetDescription("TelemetryMonitor I/O queue full — events dropped");
            bus_.Post(fault);
        }
        return;
    }
    eventsQueued_.fetch_add(1u, std::memory_order_relaxed);
}

const char* TelemetryMonitor::HandlerName() const noexcept {
    return "TelemetryMonitor";
}

std::span<const EventType> TelemetryMonitor::SubscribedTypes() const noexcept {
    return {};  // empty → catch-all
}

// ─────────────────────────────────────────────────────────────────────────────
// Flush — drain the I/O queue synchronously, then fsync the JSON log.
// Called from HelixOrchestrator::Stop() on the orchestration thread after
// the TaskScheduler has stopped (so no new events are being posted).
// ─────────────────────────────────────────────────────────────────────────────
void TelemetryMonitor::Flush() noexcept {
    // Drain whatever is left in the queue directly on the calling thread.
    // The I/O thread is still running but that's fine — LockFreeQueue
    // supports multiple consumers safely.
    while (auto ev = ioQueue_.TryPop()) {
        DispatchToSinks(*ev);
    }

    if (jsonEnabled_ && jsonLogger_) {
        jsonLogger_->Flush();
    }

    if (etwEnabled_) {
        etw_.WriteDiagnostic(HealthSeverity::INFO,
                             "TelemetryMonitor flush complete");
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// RunIoThread — I/O thread body
// ─────────────────────────────────────────────────────────────────────────────
void TelemetryMonitor::RunIoThread() {
    ::SetThreadPriority(::GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);

    constexpr auto kSleepBetweenDrains = std::chrono::milliseconds{1};

    while (!stopRequested_.load(std::memory_order_acquire)) {
        bool processedAny = false;

        // Drain up to 64 events per iteration to stay responsive to stop.
        for (int i = 0; i < 64; ++i) {
            auto ev = ioQueue_.TryPop();
            if (!ev) break;
            DispatchToSinks(*ev);
            processedAny = true;
        }

        if (!processedAny) {
            std::this_thread::sleep_for(kSleepBetweenDrains);
        }
    }

    // Drain remaining events after stop signal.
    while (auto ev = ioQueue_.TryPop()) {
        DispatchToSinks(*ev);
    }

    // Final JSON flush.
    if (jsonEnabled_ && jsonLogger_) {
        jsonLogger_->Flush();
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// DispatchToSinks — deliver one event to all enabled sinks
// ─────────────────────────────────────────────────────────────────────────────
void TelemetryMonitor::DispatchToSinks(const HelixEvent& event) noexcept {
    if (etwEnabled_) {
        etw_.Write(event);
    }
    if (jsonEnabled_ && jsonLogger_) {
        jsonLogger_->Write(event);
    }
    if (siemEnabled_) {
        siem_.Forward(event);
    }
}

} // namespace helix::telemetry
