// src/events/EventBus.cpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// EventBus implementation.
// ─────────────────────────────────────────────────────────────────────────────
#include "helix/events/EventBus.hpp"
#include "helix/events/EventDispatcher.hpp"

#include <cassert>

namespace helix::events {

// ─────────────────────────────────────────────────────────────────────────────
// Construction / destruction
// ─────────────────────────────────────────────────────────────────────────────
EventBus::EventBus()
    : highQueue_(std::make_unique<HighQueue>())
    , normalQueue_(std::make_unique<NormalQueue>())
    , lowQueue_(std::make_unique<LowQueue>())
    , dispatcher_(std::make_unique<EventDispatcher>())
{
    dispatcher_->SetOwnerBus(this);
}

EventBus::~EventBus() {
    // Ensure shutdown is marked so no post-destruct posts slip through.
    shutdown_.store(true, std::memory_order_release);
}

// ─────────────────────────────────────────────────────────────────────────────
// Initialize
// ─────────────────────────────────────────────────────────────────────────────
HelixResult EventBus::Initialize() noexcept {
    bool expected = false;
    if (!initialized_.compare_exchange_strong(expected, true,
                                              std::memory_order_acq_rel))
    {
        return HelixResult::ALREADY_RUNNING;
    }
    // Queues and dispatcher are constructed in the ctor; nothing more to do.
    return HelixResult::OK;
}

// ─────────────────────────────────────────────────────────────────────────────
// Shutdown
// ─────────────────────────────────────────────────────────────────────────────
void EventBus::Shutdown() noexcept {
    shutdown_.store(true, std::memory_order_release);
}

// ─────────────────────────────────────────────────────────────────────────────
// StampEvent (private)
// ─────────────────────────────────────────────────────────────────────────────
void EventBus::StampEvent(HelixEvent& ev) noexcept {
    // Assign a monotonically increasing sequence ID.
    ev.sequenceId = sequenceCounter_.fetch_add(1u, std::memory_order_relaxed);
    ev.timestamp  = std::chrono::system_clock::now();
}

// ─────────────────────────────────────────────────────────────────────────────
// Post
// ─────────────────────────────────────────────────────────────────────────────
bool EventBus::Post(HelixEvent event) noexcept {
    if (!initialized_.load(std::memory_order_acquire)) return false;
    if (shutdown_.load(std::memory_order_acquire))     return false;

    StampEvent(event);

    bool pushed = false;
    switch (event.priority) {
        case EventPriority::HIGH:
            pushed = highQueue_->TryPush(event);
            break;
        case EventPriority::NORMAL:
            pushed = normalQueue_->TryPush(event);
            break;
        case EventPriority::LOW:
            pushed = lowQueue_->TryPush(event);
            break;
    }

    if (!pushed) {
        droppedCounter_.fetch_add(1u, std::memory_order_relaxed);
        // If the HIGH queue itself is full, there is no higher-priority queue
        // to escalate to.  The architecture's response to this condition is
        // documented as a critical condition; the caller's layer (the
        // IntegrityEngine or ResilienceEngine) is responsible for any fallback
        // behaviour (e.g. direct ETW write bypassing the bus).
    }

    return pushed;
}

// ─────────────────────────────────────────────────────────────────────────────
// PostLifecycle
// ─────────────────────────────────────────────────────────────────────────────
bool EventBus::PostLifecycle(EventType      type,
                              HealthSeverity sev,
                              std::string_view desc) noexcept {
    HelixEvent ev = HelixEvent::Lifecycle(type, sev, desc);
    return Post(ev);
}

// ─────────────────────────────────────────────────────────────────────────────
// Drain
//
// Drain order per architecture §6.3:
//   1. All HIGH events (no batch cap — HIGH queue is 256 max).
//   2. Up to kNormalBatchSize NORMAL events.
//   3. Up to kLowBatchSize LOW events.
// ─────────────────────────────────────────────────────────────────────────────
DrainStats EventBus::Drain() noexcept {
    DrainStats stats{};

    // ── 1. HIGH — drain completely ──────────────────────────────────────────
    {
        std::optional<HelixEvent> ev;
        while ((ev = highQueue_->TryPop()).has_value()) {
            dispatcher_->Dispatch(*ev);
            ++stats.highProcessed;
        }
    }

    // ── 2. NORMAL — up to kNormalBatchSize ──────────────────────────────────
    {
        std::optional<HelixEvent> ev;
        uint32_t n = 0;
        while (n < kNormalBatchSize && (ev = normalQueue_->TryPop()).has_value()) {
            dispatcher_->Dispatch(*ev);
            ++stats.normalProcessed;
            ++n;
        }
    }

    // ── 3. LOW — up to kLowBatchSize ─────────────────────────────────────────
    {
        std::optional<HelixEvent> ev;
        uint32_t n = 0;
        while (n < kLowBatchSize && (ev = lowQueue_->TryPop()).has_value()) {
            dispatcher_->Dispatch(*ev);
            ++stats.lowProcessed;
            ++n;
        }
    }

    return stats;
}

// ─────────────────────────────────────────────────────────────────────────────
// Subscription forwarding
// ─────────────────────────────────────────────────────────────────────────────
void EventBus::RegisterHandler(IEventHandler* handler) {
    dispatcher_->Register(handler);
}

void EventBus::UnregisterHandler(IEventHandler* handler) {
    dispatcher_->Unregister(handler);
}

size_t EventBus::HandlerCount() const noexcept {
    return dispatcher_->HandlerCount();
}

// ─────────────────────────────────────────────────────────────────────────────
// Diagnostics
// ─────────────────────────────────────────────────────────────────────────────
size_t EventBus::ApproximateHighDepth() const noexcept {
    return highQueue_->ApproximateSize();
}

size_t EventBus::ApproximateNormalDepth() const noexcept {
    return normalQueue_->ApproximateSize();
}

size_t EventBus::ApproximateLowDepth() const noexcept {
    return lowQueue_->ApproximateSize();
}

} // namespace helix::events
