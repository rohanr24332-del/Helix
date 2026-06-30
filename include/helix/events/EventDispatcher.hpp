// include/helix/events/EventDispatcher.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// EventDispatcher — maps events to subscribed handlers (§6.4).
//
// The EventDispatcher is owned by EventBus and is not exposed directly to
// most callers.  HelixOrchestrator calls EventBus::RegisterHandler() which
// delegates here.
//
// Design:
//   • Two subscription maps:
//       typeMap_    — EventType → vector<IEventHandler*>
//       catchAllHandlers_ — handlers with empty SubscribedTypes() span
//   • Both maps are protected by a single std::shared_mutex.
//     Dispatch() holds a shared (read) lock; Register/Unregister hold
//     an exclusive (write) lock.
//   • Dispatch() invokes handlers in registration order.  Order is stable
//     within a single session but is NOT guaranteed across restarts.
//   • Exceptions thrown by OnEvent() are caught; a SUBSYSTEM_FAULT event is
//     posted back to the EventBus (the pointer is set by EventBus after
//     construction to avoid a circular dependency at construction time).
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include "helix/events/HelixEvent.hpp"
#include "helix/events/EventTypes.hpp"
#include "helix/events/IEventHandler.hpp"

#include <shared_mutex>
#include <unordered_map>
#include <vector>
#include <cstddef>

namespace helix::events {

// Forward declaration — EventDispatcher needs to post back to EventBus on
// handler fault, but EventBus owns EventDispatcher, so we use a raw pointer
// set after construction.
class EventBus;

// ─────────────────────────────────────────────────────────────────────────────
// EventDispatcher
// ─────────────────────────────────────────────────────────────────────────────
class EventDispatcher {
public:
    EventDispatcher() = default;
    ~EventDispatcher() = default;

    EventDispatcher(const EventDispatcher&)            = delete;
    EventDispatcher& operator=(const EventDispatcher&) = delete;

    // ── Back-reference to owning bus (set by EventBus after construction) ────
    void SetOwnerBus(EventBus* bus) noexcept { ownerBus_ = bus; }

    // ── Subscription management (write-exclusive) ─────────────────────────────

    /// Register a handler for all EventTypes in its SubscribedTypes() span.
    /// If the span is empty, the handler is added to catchAllHandlers_.
    void Register(IEventHandler* handler);

    /// Remove a handler from all type subscriptions and catch-all list.
    void Unregister(IEventHandler* handler);

    /// Total number of unique registered handlers (including catch-all).
    [[nodiscard]] size_t HandlerCount() const noexcept;

    // ── Dispatch (read-shared, called on orchestration thread) ───────────────

    /// Invoke all handlers subscribed to event.type, followed by catch-all
    /// handlers.  Exceptions are caught per handler and turned into
    /// SUBSYSTEM_FAULT events posted back to ownerBus_.
    void Dispatch(const HelixEvent& event) noexcept;

private:
    /// Check whether a given handler is already registered for a type.
    bool IsRegisteredFor(EventType type, IEventHandler* handler) const;

    /// Internal: post a SUBSYSTEM_FAULT back to the bus when a handler throws.
    void PostHandlerFault(const IEventHandler* handler,
                          const HelixEvent&    triggerEvent,
                          const char*          what) noexcept;

    mutable std::shared_mutex                                    mutex_;
    std::unordered_map<uint32_t, std::vector<IEventHandler*>>    typeMap_;
    std::vector<IEventHandler*>                                  catchAllHandlers_;

    EventBus* ownerBus_ = nullptr;
};

} // namespace helix::events
