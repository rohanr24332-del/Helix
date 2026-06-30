// src/events/EventDispatcher.cpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// EventDispatcher implementation.
// ─────────────────────────────────────────────────────────────────────────────
#include "helix/events/EventDispatcher.hpp"
#include "helix/events/EventBus.hpp"

#include <algorithm>
#include <stdexcept>
#include <format>

namespace helix::events {

// ─────────────────────────────────────────────────────────────────────────────
// Register
// ─────────────────────────────────────────────────────────────────────────────
void EventDispatcher::Register(IEventHandler* handler) {
    if (handler == nullptr) return;

    std::unique_lock lock(mutex_);

    auto subscribedTypes = handler->SubscribedTypes();

    if (subscribedTypes.empty()) {
        // Catch-all: receives every event.
        auto it = std::find(catchAllHandlers_.begin(),
                            catchAllHandlers_.end(), handler);
        if (it == catchAllHandlers_.end()) {
            catchAllHandlers_.push_back(handler);
        }
    } else {
        // Per-type subscription.
        for (EventType et : subscribedTypes) {
            uint32_t key = static_cast<uint32_t>(et);
            auto& vec = typeMap_[key];
            auto it = std::find(vec.begin(), vec.end(), handler);
            if (it == vec.end()) {
                vec.push_back(handler);
            }
        }
    }

    handler->OnRegistered();
}

// ─────────────────────────────────────────────────────────────────────────────
// Unregister
// ─────────────────────────────────────────────────────────────────────────────
void EventDispatcher::Unregister(IEventHandler* handler) {
    if (handler == nullptr) return;

    std::unique_lock lock(mutex_);

    // Remove from catch-all list.
    auto it = std::find(catchAllHandlers_.begin(),
                        catchAllHandlers_.end(), handler);
    if (it != catchAllHandlers_.end()) {
        catchAllHandlers_.erase(it);
    }

    // Remove from every per-type bucket.
    for (auto& [key, vec] : typeMap_) {
        auto vit = std::find(vec.begin(), vec.end(), handler);
        if (vit != vec.end()) {
            vec.erase(vit);
        }
    }

    handler->OnUnregistered();
}

// ─────────────────────────────────────────────────────────────────────────────
// HandlerCount
// ─────────────────────────────────────────────────────────────────────────────
size_t EventDispatcher::HandlerCount() const noexcept {
    std::shared_lock lock(mutex_);
    size_t count = catchAllHandlers_.size();
    // Count unique handlers across all type buckets.
    // (A handler subscribed to N types appears in N buckets but is one handler.)
    // For a precise unique count we'd need a set, but this approximate count
    // is for diagnostics only, so just sum bucket sizes.
    for (auto& [key, vec] : typeMap_) {
        count += vec.size();
    }
    return count;
}

// ─────────────────────────────────────────────────────────────────────────────
// Dispatch
//
// Called on the orchestration thread from EventBus::Drain().
// We hold a shared (read) lock so concurrent Register/Unregister from plugin
// load threads block briefly but Dispatch() calls do not block each other
// (there is only one caller thread, but the lock still prevents torn reads
//  when a plugin is being loaded concurrently).
// ─────────────────────────────────────────────────────────────────────────────
void EventDispatcher::Dispatch(const HelixEvent& event) noexcept {
    // Build a local snapshot of handlers to invoke while holding the lock,
    // then invoke them after releasing, to minimise lock hold time and
    // eliminate the possibility of a handler calling Register/Unregister
    // re-entrantly (which would deadlock on the shared_mutex).
    //
    // This snapshot approach copies pointers (not handlers), so it is cheap.

    std::vector<IEventHandler*> toInvoke;
    toInvoke.reserve(16);

    {
        std::shared_lock lock(mutex_);

        // Per-type handlers.
        uint32_t key = static_cast<uint32_t>(event.type);
        auto it = typeMap_.find(key);
        if (it != typeMap_.end()) {
            toInvoke.insert(toInvoke.end(),
                            it->second.begin(), it->second.end());
        }

        // Catch-all handlers.
        toInvoke.insert(toInvoke.end(),
                        catchAllHandlers_.begin(), catchAllHandlers_.end());
    }

    // Invoke outside the lock.
    for (IEventHandler* h : toInvoke) {
        if (h == nullptr) continue;

#if defined(__cpp_exceptions)
        try {
            h->OnEvent(event);
        } catch (const std::exception& ex) {
            PostHandlerFault(h, event, ex.what());
        } catch (...) {
            PostHandlerFault(h, event, "unknown exception");
        }
#else
        // Exceptions disabled — call directly; faults propagate silently.
        h->OnEvent(event);
#endif
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// PostHandlerFault (private)
// ─────────────────────────────────────────────────────────────────────────────
void EventDispatcher::PostHandlerFault(const IEventHandler* handler,
                                        const HelixEvent&    triggerEvent,
                                        const char*          what) noexcept {
    if (ownerBus_ == nullptr) return;

    // Build a fault event.  We must not throw here, so use snprintf.
    HelixEvent fault;
    fault.type     = EventType::SUBSYSTEM_FAULT;
    fault.priority = EventPriority::HIGH;
    fault.severity = HealthSeverity::CRITICAL;

    char buf[kEventDescriptionCapacity];
    std::snprintf(buf, sizeof(buf),
        "EventHandler fault in '%s' while processing event 0x%04X: %s",
        handler ? handler->HandlerName() : "<null>",
        static_cast<uint32_t>(triggerEvent.type),
        what ? what : "");
    fault.SetDescription(buf);

    // Payload: store the faulting event type and trigger sequence ID.
    struct FaultPayload {
        uint32_t faultingEventType;
        uint64_t triggerSequenceId;
    };
    FaultPayload fp{
        static_cast<uint32_t>(triggerEvent.type),
        triggerEvent.sequenceId
    };
    fault.SetPayload(fp);

    ownerBus_->Post(fault);
}

// ─────────────────────────────────────────────────────────────────────────────
// IsRegisteredFor (private helper for diagnostics / testing)
// ─────────────────────────────────────────────────────────────────────────────
bool EventDispatcher::IsRegisteredFor(EventType type,
                                       IEventHandler* handler) const {
    std::shared_lock lock(mutex_);
    uint32_t key = static_cast<uint32_t>(type);
    auto it = typeMap_.find(key);
    if (it != typeMap_.end()) {
        auto vit = std::find(it->second.begin(), it->second.end(), handler);
        if (vit != it->second.end()) return true;
    }
    auto cit = std::find(catchAllHandlers_.begin(),
                         catchAllHandlers_.end(), handler);
    return cit != catchAllHandlers_.end();
}

} // namespace helix::events
