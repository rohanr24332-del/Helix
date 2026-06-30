// include/helix/events/IEventHandler.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// IEventHandler — pure subscriber interface.
//
// All EventBus consumers implement this interface.  OnEvent() is called on the
// orchestration thread that calls EventBus::Drain() (§6.4).  Implementations
// MUST be non-blocking: if substantial work is needed (e.g. an HTTP POST to
// a SIEM), the handler enqueues the work to a dedicated I/O thread.
//
// Thread safety requirement on implementations:
//   • OnEvent() may be called from the orchestration thread concurrently with
//     the handler's own I/O thread.  Use appropriate synchronisation for any
//     shared state.
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include "helix/events/HelixEvent.hpp"
#include "helix/events/EventTypes.hpp"

#include <span>

namespace helix::events {

// ─────────────────────────────────────────────────────────────────────────────
// IEventHandler
// ─────────────────────────────────────────────────────────────────────────────
class IEventHandler {
public:
    virtual ~IEventHandler() = default;

    // ── Primary callback ────────────────────────────────────────────────────

    /// Called by EventDispatcher for every event this handler is subscribed to.
    ///
    /// Constraints:
    ///   • Must return quickly (< 1 ms target on the orchestration hot path).
    ///   • Must NOT call EventBus::Post() or EventBus::Drain() re-entrantly.
    ///   • Must NOT throw — exceptions from OnEvent() are caught and turned
    ///     into SUBSYSTEM_FAULT events by EventDispatcher.
    virtual void OnEvent(const HelixEvent& event) noexcept = 0;

    // ── Identity ─────────────────────────────────────────────────────────────

    /// Short ASCII identifier used in diagnostic logs (e.g. "TelemetryMonitor").
    /// Must not allocate; return a string literal.
    [[nodiscard]] virtual const char* HandlerName() const noexcept = 0;

    // ── Subscription filter ──────────────────────────────────────────────────

    /// Return a span of EventTypes this handler wants to receive.
    /// EventDispatcher checks this list on every Dispatch() call.
    ///
    /// Returning an empty span means "subscribe to ALL events".  This is
    /// appropriate for catch-all handlers (e.g. the JSON logger that writes
    /// every event to disk) but should be used sparingly.
    ///
    /// The returned span must remain valid for the lifetime of the handler.
    [[nodiscard]] virtual std::span<const EventType> SubscribedTypes()
        const noexcept = 0;

    // ── Lifecycle ────────────────────────────────────────────────────────────

    /// Called by EventDispatcher when the handler is registered.
    /// Default implementation does nothing.
    virtual void OnRegistered() noexcept {}

    /// Called by EventDispatcher when the handler is unregistered (e.g. during
    /// subsystem shutdown).  Default implementation does nothing.
    virtual void OnUnregistered() noexcept {}
};

// ─────────────────────────────────────────────────────────────────────────────
// SubscribeAll — sentinel value returned from SubscribedTypes() to opt in to
// every event type.  Handlers that log all events use this.
// ─────────────────────────────────────────────────────────────────────────────
/// Return from SubscribedTypes() to receive every event without filtering.
inline constexpr std::span<const EventType> SubscribeAll() noexcept {
    return {};   // empty span signals "catch-all" to EventDispatcher
}

} // namespace helix::events
