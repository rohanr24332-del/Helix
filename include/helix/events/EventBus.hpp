// include/helix/events/EventBus.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// EventBus — three-priority-queue MPMC event bus (§6.3, §6.4, §7.2).
//
// Architecture constraints:
//   HIGH   queue — capacity 256.   Integrity violations, critical faults.
//   NORMAL queue — capacity 1024.  Integrity pass reports, policy changes.
//   LOW    queue — capacity 4096.  Health checks, telemetry flush signals.
//
// Drain order per orchestration tick (§6.3):
//   1. All HIGH events (no cap per tick).
//   2. Up to kNormalBatchSize NORMAL events (default 32).
//   3. Up to kLowBatchSize LOW events (default 16).
//
// Thread safety (§7.2):
//   • Post() is safe to call from any thread concurrently (lock-free).
//   • Drain() is intended to be called from the single orchestration thread.
//     Calling Drain() from multiple threads simultaneously is undefined.
//   • Subscribe() / Unsubscribe() are protected by a shared_mutex and may be
//     called from any thread, including plugin load/unload threads.
//
// Sequence IDs:
//   Every event receives a monotonically increasing sequenceId and a
//   timestamp assigned atomically inside Post().  The sequence counter
//   never wraps in a process lifetime (uint64_t at ~10 million events/s
//   would take ~58,000 years).
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include "helix/events/HelixEvent.hpp"
#include "helix/events/EventTypes.hpp"
#include "helix/events/IEventHandler.hpp"
#include "helix/util/LockFreeQueue.hpp"

#include <atomic>
#include <functional>
#include <memory>
#include <shared_mutex>
#include <unordered_map>
#include <vector>
#include <cstdint>
#include <cstddef>

namespace helix::events {

// ─────────────────────────────────────────────────────────────────────────────
// Forward declaration
// ─────────────────────────────────────────────────────────────────────────────
class EventDispatcher;

// ─────────────────────────────────────────────────────────────────────────────
// DrainStats — returned by Drain() for observability and testing.
// ─────────────────────────────────────────────────────────────────────────────
struct DrainStats {
    uint32_t highProcessed   = 0;
    uint32_t normalProcessed = 0;
    uint32_t lowProcessed    = 0;

    [[nodiscard]] uint32_t TotalProcessed() const noexcept {
        return highProcessed + normalProcessed + lowProcessed;
    }
};

// ─────────────────────────────────────────────────────────────────────────────
// EventBus
// ─────────────────────────────────────────────────────────────────────────────
class EventBus {
public:
    // ── Drain-batch limits (tunable but architecture-specified defaults) ─────
    static constexpr uint32_t kNormalBatchSize = 32;
    static constexpr uint32_t kLowBatchSize    = 16;

    // ── Construction / destruction ──────────────────────────────────────────

    EventBus();
    ~EventBus();

    // Non-copyable, non-movable.
    EventBus(const EventBus&)            = delete;
    EventBus& operator=(const EventBus&) = delete;
    EventBus(EventBus&&)                 = delete;
    EventBus& operator=(EventBus&&)      = delete;

    // ── Lifecycle ────────────────────────────────────────────────────────────

    /// Initialize the bus.  Must be called before Post() or Drain().
    /// Called by HelixOrchestrator as the first subsystem step.
    [[nodiscard]] HelixResult Initialize() noexcept;

    /// Shutdown: stop accepting new posts; let in-flight Drain() complete.
    void Shutdown() noexcept;

    [[nodiscard]] bool IsInitialized() const noexcept {
        return initialized_.load(std::memory_order_acquire);
    }

    // ── Producer API (thread-safe, lock-free) ────────────────────────────────

    /// Enqueue an event.  The event is placed in the queue matching
    /// event.priority.  sequenceId and timestamp are assigned here
    /// under a single atomic increment.
    ///
    /// Returns false if the target queue is full.  A full HIGH queue is a
    /// critical condition — the caller should log this to ETW directly.
    [[nodiscard]] bool Post(HelixEvent event) noexcept;

    /// Convenience: post a simple lifecycle event with description.
    [[nodiscard]] bool PostLifecycle(EventType         type,
                                     HealthSeverity    sev,
                                     std::string_view  desc) noexcept;

    // ── Orchestration thread API ─────────────────────────────────────────────

    /// Drain queues in priority order, dispatching to registered handlers.
    /// Called once per orchestration tick by HelixOrchestrator.
    ///
    /// Drain order:
    ///   1. All HIGH events.
    ///   2. Up to kNormalBatchSize NORMAL events.
    ///   3. Up to kLowBatchSize LOW events.
    ///
    /// Returns counts of events processed in this tick.
    DrainStats Drain() noexcept;

    // ── Subscription API (protected by shared_mutex) ─────────────────────────

    /// Register a handler.  The handler must outlive the EventBus, or be
    /// unregistered before it is destroyed.
    ///
    /// Multiple handlers may subscribe to the same EventType.
    /// A single handler may subscribe to multiple EventTypes (its
    /// SubscribedTypes() span is enumerated on registration).
    ///
    /// If SubscribedTypes() returns an empty span, the handler is registered
    /// as a catch-all and receives every event.
    void RegisterHandler(IEventHandler* handler);

    /// Unregister a handler from all EventTypes it subscribed to.
    void UnregisterHandler(IEventHandler* handler);

    /// Returns the number of currently registered handlers (for diagnostics).
    [[nodiscard]] size_t HandlerCount() const noexcept;

    // ── Diagnostics ──────────────────────────────────────────────────────────

    /// Approximate queue depths (not linearizable; diagnostic only).
    [[nodiscard]] size_t ApproximateHighDepth()   const noexcept;
    [[nodiscard]] size_t ApproximateNormalDepth() const noexcept;
    [[nodiscard]] size_t ApproximateLowDepth()    const noexcept;

    /// Total events posted since Initialize() (atomic, monotonic).
    [[nodiscard]] uint64_t TotalPosted() const noexcept {
        return sequenceCounter_.load(std::memory_order_relaxed);
    }

    // ── Overflow tracking ────────────────────────────────────────────────────

    /// Number of events dropped due to full queues since Initialize().
    [[nodiscard]] uint64_t TotalDropped() const noexcept {
        return droppedCounter_.load(std::memory_order_relaxed);
    }

private:
    // Assign sequence ID and timestamp atomically.
    void StampEvent(HelixEvent& ev) noexcept;

    // ── Queue storage ────────────────────────────────────────────────────────
    using HighQueue   = util::LockFreeQueue<HelixEvent,
                            util::kEventQueueHighCapacity>;
    using NormalQueue = util::LockFreeQueue<HelixEvent,
                            util::kEventQueueNormalCapacity>;
    using LowQueue    = util::LockFreeQueue<HelixEvent,
                            util::kEventQueueLowCapacity>;

    std::unique_ptr<HighQueue>   highQueue_;
    std::unique_ptr<NormalQueue> normalQueue_;
    std::unique_ptr<LowQueue>    lowQueue_;

    // ── Dispatcher ───────────────────────────────────────────────────────────
    std::unique_ptr<EventDispatcher> dispatcher_;

    // ── Atomics ──────────────────────────────────────────────────────────────
    std::atomic<uint64_t> sequenceCounter_{0};
    std::atomic<uint64_t> droppedCounter_{0};
    std::atomic<bool>     initialized_{false};
    std::atomic<bool>     shutdown_{false};
};

} // namespace helix::events

namespace helix {
    using events::EventBus;
}
