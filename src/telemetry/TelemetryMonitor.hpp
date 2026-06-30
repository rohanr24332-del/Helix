// src/telemetry/TelemetryMonitor.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// TelemetryMonitor — telemetry subsystem, ISubsystem + IEventHandler.
//
// Architecture role (§3.1):
//   TelemetryMonitor is the single telemetry aggregation point.  It registers
//   as a catch-all EventBus handler, receives every HelixEvent on the
//   orchestration thread (OnEvent), enqueues it to an internal I/O thread,
//   and the I/O thread feeds the three sink implementations:
//     1. EtwProvider  — writes to the Windows ETW session.
//     2. JsonLogger   — appends JSON records to rotating log files.
//     3. SiemForwarder — forwards to external SIEM via TCP/UDP/HTTP.
//
// Non-blocking contract:
//   OnEvent() must return in < 1 ms.  It performs a single lock-free push
//   to the I/O queue (LockFreeQueue<HelixEvent, 4096>) and returns.
//   All I/O is done by the TelemetryMonitor I/O Thread.
//
// Threading (§7.1):
//   Orchestration thread → OnEvent() → LockFreeQueue<> → I/O Thread
//   I/O Thread: below-normal priority; drains queue; calls EtwProvider,
//               JsonLogger, SiemForwarder sequentially.
//
// Startup sequence integration:
//   TelemetryMonitor implements ISubsystem and is registered with
//   HelixOrchestrator via RegisterSubsystem() (step 3 of §5.1).
//   It is started/stopped in registration order — before HealthMonitor
//   and TaskScheduler — so that the first SUBSYSTEM_INITIALIZED events
//   are captured.
//
// Configuration keys (SubsystemConfig):
//   "log_directory"    — path for JsonLogger output (default: ".\helix_logs")
//   "max_log_size_mb"  — JsonLogger rotation threshold in MiB (default: 64)
//   "max_log_files"    — JsonLogger max rotated files (default: 8)
//   "siem_protocol"    — SiemForwarder protocol string
//   "siem_host"        — SiemForwarder host
//   "siem_port"        — SiemForwarder port
//   "siem_url"         — SiemForwarder HTTP(S) URL
//   "min_severity"     — SiemForwarder minimum severity filter (0-4)
//   "etw_enabled"      — bool, default true
//   "json_enabled"     — bool, default true
//   "siem_enabled"     — bool, default true
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include "helix/core/ISubsystem.hpp"
#include "helix/core/SubsystemConfig.hpp"
#include "helix/core/HelixFwd.hpp"
#include "helix/events/IEventHandler.hpp"
#include "helix/events/EventBus.hpp"
#include "helix/events/HelixEvent.hpp"
#include "helix/events/EventTypes.hpp"
#include "helix/util/LockFreeQueue.hpp"

#include "EtwProvider.hpp"
#include "JsonLogger.hpp"
#include "SiemForwarder.hpp"

#include <atomic>
#include <thread>
#include <memory>
#include <string_view>
#include <span>

namespace helix::telemetry {

// ─────────────────────────────────────────────────────────────────────────────
// TelemetryMonitor
// ─────────────────────────────────────────────────────────────────────────────
class TelemetryMonitor final
    : public helix::core::ISubsystem
    , public helix::events::IEventHandler
{
public:
    static constexpr std::string_view kSubsystemName = "TelemetryMonitor";

    // I/O queue capacity — 4096 events absorbs burst traffic without blocking
    // the orchestration thread even if the SIEM connection is slow.
    static constexpr size_t kIoQueueCapacity = 4096;

    explicit TelemetryMonitor(helix::events::EventBus& bus) noexcept;
    ~TelemetryMonitor() override;

    // Non-copyable, non-movable.
    TelemetryMonitor(const TelemetryMonitor&)            = delete;
    TelemetryMonitor& operator=(const TelemetryMonitor&) = delete;

    // ── ISubsystem ────────────────────────────────────────────────────────────
    [[nodiscard]] std::string_view  GetName()   const noexcept override;
    [[nodiscard]] HelixResult Initialize(const helix::core::SubsystemConfig& cfg) override;
    [[nodiscard]] HelixResult Start()     override;
    void                      Stop()      override;
    void                      Shutdown()  override;
    [[nodiscard]] HealthState  GetHealth() const noexcept override;
    [[nodiscard]] helix::core::SubsystemState GetState() const noexcept override;

    // ── IEventHandler ─────────────────────────────────────────────────────────
    /// Called on the orchestration thread.  Enqueues to the I/O queue.
    /// Must return in < 1 ms.
    void OnEvent(const helix::events::HelixEvent& event) noexcept override;
    [[nodiscard]] const char* HandlerName() const noexcept override;
    /// Empty span → catch-all (receives every event type).
    [[nodiscard]] std::span<const helix::events::EventType>
        SubscribedTypes() const noexcept override;

    // ── Telemetry control ─────────────────────────────────────────────────────

    /// Flush all pending telemetry synchronously.
    /// Called by HelixOrchestrator::Stop() (§5.3 step 4).
    /// Drains the I/O queue and forces an OS-level flush on the JSON log.
    void Flush() noexcept;

    // ── Accessors for testing / diagnostics ───────────────────────────────────
    [[nodiscard]] EtwProvider&    GetEtwProvider()    noexcept { return etw_; }
    [[nodiscard]] JsonLogger&     GetJsonLogger()     noexcept { return *jsonLogger_; }
    [[nodiscard]] SiemForwarder&  GetSiemForwarder()  noexcept { return siem_; }

    // ── Statistics ────────────────────────────────────────────────────────────
    [[nodiscard]] uint64_t EventsQueued()   const noexcept {
        return eventsQueued_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t EventsDropped()  const noexcept {
        return eventsDropped_.load(std::memory_order_relaxed);
    }

private:
    // I/O thread body.
    void RunIoThread();

    // Drain one event from the queue and deliver to all enabled sinks.
    void DispatchToSinks(const helix::events::HelixEvent& event) noexcept;

    // ── Dependencies ──────────────────────────────────────────────────────────
    helix::events::EventBus& bus_;

    // ── Sinks ─────────────────────────────────────────────────────────────────
    EtwProvider               etw_;
    std::unique_ptr<JsonLogger> jsonLogger_;
    SiemForwarder             siem_;

    // ── Sink enable flags (set in Initialize) ─────────────────────────────────
    bool etwEnabled_  {true};
    bool jsonEnabled_ {true};
    bool siemEnabled_ {true};

    // ── I/O queue ─────────────────────────────────────────────────────────────
    using IoQueue = helix::util::LockFreeQueue<
        helix::events::HelixEvent, kIoQueueCapacity>;
    IoQueue ioQueue_;

    // ── I/O thread ────────────────────────────────────────────────────────────
    std::thread       ioThread_;
    std::atomic<bool> stopRequested_{false};

    // ── State ─────────────────────────────────────────────────────────────────
    std::atomic<uint32_t> state_{
        static_cast<uint32_t>(helix::core::SubsystemState::UNINITIALIZED)};

    // ── Metrics ───────────────────────────────────────────────────────────────
    std::atomic<uint64_t> eventsQueued_  {0};
    std::atomic<uint64_t> eventsDropped_ {0};
};

} // namespace helix::telemetry
