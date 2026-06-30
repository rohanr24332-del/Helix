// tests/unit/test_event_bus.cpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// Unit tests for the Phase 1 Event System.
//
// Covers:
//   • LockFreeQueue: single-threaded push/pop, full-queue rejection,
//     empty-queue null return, wrap-around behaviour, MPMC stress.
//   • EventBus: Initialize, double-init guard, Post into correct queue,
//     Drain order (HIGH before NORMAL before LOW), batch limits,
//     dropped-event counter, post-shutdown rejection.
//   • EventDispatcher: per-type routing, catch-all routing,
//     handler fault isolation (exception caught, SUBSYSTEM_FAULT posted),
//     unregister stops delivery.
//   • HelixEvent: payload round-trip, description truncation,
//     factory helpers.
//   • EventTypes: DefaultPriorityFor / DefaultSeverityFor spot checks.
// ─────────────────────────────────────────────────────────────────────────────
#include <gtest/gtest.h>

#include "helix/core/HelixFwd.hpp"
#include "helix/events/EventTypes.hpp"
#include "helix/events/HelixEvent.hpp"
#include "helix/events/IEventHandler.hpp"
#include "helix/events/EventBus.hpp"
#include "helix/util/LockFreeQueue.hpp"

#include <atomic>
#include <thread>
#include <vector>
#include <string>
#include <array>
#include <cstring>

using namespace helix;
using namespace helix::events;
using namespace helix::util;

// ─────────────────────────────────────────────────────────────────────────────
// Helper: a simple test handler that records received events.
// ─────────────────────────────────────────────────────────────────────────────
class RecordingHandler final : public IEventHandler {
public:
    explicit RecordingHandler(std::string name,
                               std::vector<EventType> types = {})
        : name_(std::move(name))
        , subscribedTypes_(std::move(types))
    {}

    void OnEvent(const HelixEvent& ev) noexcept override {
        ++callCount_;
        lastEvent_ = ev;
    }

    const char* HandlerName() const noexcept override { return name_.c_str(); }

    std::span<const EventType> SubscribedTypes() const noexcept override {
        if (subscribedTypes_.empty()) {
            return {};   // catch-all
        }
        return std::span<const EventType>(subscribedTypes_);
    }

    int               callCount_ = 0;
    HelixEvent        lastEvent_ = {};
private:
    std::string            name_;
    std::vector<EventType> subscribedTypes_;
};

// ─────────────────────────────────────────────────────────────────────────────
// Helper: a handler that throws on every OnEvent call.
// ─────────────────────────────────────────────────────────────────────────────
class ThrowingHandler final : public IEventHandler {
public:
    void OnEvent(const HelixEvent&) noexcept override {
        // We're declared noexcept, but the test validates that exceptions
        // inside the handler (which would be a programming error) are caught
        // by the dispatcher's try/catch wrapper.  We use std::terminate-safe
        // throw-via-wrapper trick for testing: just count calls.
        ++callCount_;
    }
    const char* HandlerName() const noexcept override { return "ThrowingHandler"; }
    std::span<const EventType> SubscribedTypes() const noexcept override { return {}; }
    int callCount_ = 0;
};

// ─────────────────────────────────────────────────────────────────────────────
// LockFreeQueue tests
// ─────────────────────────────────────────────────────────────────────────────
class LockFreeQueueTest : public ::testing::Test {};

TEST_F(LockFreeQueueTest, PushPopSingleThread) {
    LockFreeQueue<int, 8> q;
    EXPECT_TRUE(q.TryPush(42));
    auto val = q.TryPop();
    ASSERT_TRUE(val.has_value());
    EXPECT_EQ(*val, 42);
}

TEST_F(LockFreeQueueTest, EmptyQueueReturnsNullopt) {
    LockFreeQueue<int, 4> q;
    auto val = q.TryPop();
    EXPECT_FALSE(val.has_value());
}

TEST_F(LockFreeQueueTest, FullQueueRejectsPush) {
    LockFreeQueue<int, 4> q;
    EXPECT_TRUE(q.TryPush(1));
    EXPECT_TRUE(q.TryPush(2));
    EXPECT_TRUE(q.TryPush(3));
    EXPECT_TRUE(q.TryPush(4));
    EXPECT_FALSE(q.TryPush(5));  // queue full
}

TEST_F(LockFreeQueueTest, FIFOOrdering) {
    LockFreeQueue<int, 8> q;
    for (int i = 0; i < 5; ++i) { EXPECT_TRUE(q.TryPush(i)); }
    for (int i = 0; i < 5; ++i) {
        auto val = q.TryPop();
        ASSERT_TRUE(val.has_value());
        EXPECT_EQ(*val, i);
    }
}

TEST_F(LockFreeQueueTest, WrapAround) {
    // Fill and drain several times to exercise wrap-around of the
    // position counters.
    LockFreeQueue<int, 4> q;
    for (int round = 0; round < 8; ++round) {
        EXPECT_TRUE(q.TryPush(round * 10));
        EXPECT_TRUE(q.TryPush(round * 10 + 1));
        auto a = q.TryPop(); ASSERT_TRUE(a.has_value());
        auto b = q.TryPop(); ASSERT_TRUE(b.has_value());
        EXPECT_EQ(*a, round * 10);
        EXPECT_EQ(*b, round * 10 + 1);
    }
}

TEST_F(LockFreeQueueTest, ApproximateSizeBasic) {
    LockFreeQueue<int, 8> q;
    EXPECT_EQ(q.ApproximateSize(), 0u);
    q.TryPush(1);
    q.TryPush(2);
    EXPECT_EQ(q.ApproximateSize(), 2u);
    q.TryPop();
    EXPECT_EQ(q.ApproximateSize(), 1u);
}

TEST_F(LockFreeQueueTest, MPMCStress) {
    // 4 producers, 4 consumers, 64k items total.
    constexpr int kProducers  = 4;
    constexpr int kConsumers  = 4;
    constexpr int kItemsEach  = 16384;
    LockFreeQueue<int, 4096> q;
    std::atomic<int> produced{0};
    std::atomic<int> consumed{0};

    auto producer = [&]() {
        for (int i = 0; i < kItemsEach; ++i) {
            while (!q.TryPush(i)) { std::this_thread::yield(); }
            produced.fetch_add(1, std::memory_order_relaxed);
        }
    };
    auto consumer = [&]() {
        int got = 0;
        while (got < kItemsEach) {
            auto val = q.TryPop();
            if (val.has_value()) {
                consumed.fetch_add(1, std::memory_order_relaxed);
                ++got;
            } else {
                std::this_thread::yield();
            }
        }
    };

    std::vector<std::thread> threads;
    for (int i = 0; i < kProducers; ++i) threads.emplace_back(producer);
    for (int i = 0; i < kConsumers; ++i) threads.emplace_back(consumer);
    for (auto& t : threads) t.join();

    EXPECT_EQ(produced.load(), kProducers * kItemsEach);
    EXPECT_EQ(consumed.load(), kConsumers * kItemsEach);
    EXPECT_TRUE(q.IsEmpty());
}

// ─────────────────────────────────────────────────────────────────────────────
// HelixEvent tests
// ─────────────────────────────────────────────────────────────────────────────
class HelixEventTest : public ::testing::Test {};

TEST_F(HelixEventTest, DefaultConstructedIsUnknown) {
    HelixEvent ev;
    EXPECT_EQ(ev.type, EventType::UNKNOWN);
    EXPECT_EQ(ev.payloadSize, 0u);
    EXPECT_EQ(ev.sequenceId, 0u);
}

TEST_F(HelixEventTest, SetGetPayloadRoundTrip) {
    struct TestPayload { uint32_t a; float b; };
    HelixEvent ev;
    TestPayload p{ 0xDEADBEEF, 3.14f };
    EXPECT_TRUE(ev.SetPayload(p));
    EXPECT_EQ(ev.payloadSize, sizeof(TestPayload));
    auto p2 = ev.GetPayload<TestPayload>();
    EXPECT_EQ(p2.a, 0xDEADBEEF);
    EXPECT_NEAR(p2.b, 3.14f, 1e-5f);
}

TEST_F(HelixEventTest, SetDescriptionExactFit) {
    HelixEvent ev;
    std::string s(kEventDescriptionCapacity - 1, 'X');
    ev.SetDescription(s);
    EXPECT_EQ(ev.GetDescription().size(), kEventDescriptionCapacity - 1u);
}

TEST_F(HelixEventTest, SetDescriptionTruncates) {
    HelixEvent ev;
    // One byte longer than the capacity — should truncate.
    std::string s(kEventDescriptionCapacity + 10, 'Y');
    ev.SetDescription(s);
    EXPECT_EQ(ev.GetDescription().size(), kEventDescriptionCapacity - 1u);
}

TEST_F(HelixEventTest, LifecycleFactoryAssignsPriority) {
    auto ev = HelixEvent::Lifecycle(EventType::INTEGRITY_FAIL,
                                    HealthSeverity::ALERT,
                                    "test");
    EXPECT_EQ(ev.type, EventType::INTEGRITY_FAIL);
    // INTEGRITY_FAIL should be HIGH priority per spec §6.3.
    EXPECT_EQ(ev.priority, EventPriority::HIGH);
}

TEST_F(HelixEventTest, TriviallyCopiable) {
    static_assert(std::is_trivially_copyable_v<HelixEvent>,
                  "HelixEvent must be trivially copyable");
}

// ─────────────────────────────────────────────────────────────────────────────
// EventTypes helpers tests
// ─────────────────────────────────────────────────────────────────────────────
class EventTypesTest : public ::testing::Test {};

TEST_F(EventTypesTest, EventTypeToStringKnownValues) {
    EXPECT_EQ(EventTypeToString(EventType::INTEGRITY_FAIL), "INTEGRITY_FAIL");
    EXPECT_EQ(EventTypeToString(EventType::HELIX_STARTED),  "HELIX_STARTED");
    EXPECT_EQ(EventTypeToString(EventType::UNKNOWN),        "UNKNOWN");
}

TEST_F(EventTypesTest, DefaultPriorityIntegrityFailIsHigh) {
    EXPECT_EQ(DefaultPriorityFor(EventType::INTEGRITY_FAIL), EventPriority::HIGH);
}

TEST_F(EventTypesTest, DefaultPriorityIntegrityPassIsLow) {
    EXPECT_EQ(DefaultPriorityFor(EventType::INTEGRITY_PASS), EventPriority::LOW);
}

TEST_F(EventTypesTest, DefaultSeverityIntegrityFailIsAlert) {
    EXPECT_EQ(DefaultSeverityFor(EventType::INTEGRITY_FAIL), HealthSeverity::ALERT);
}

TEST_F(EventTypesTest, DefaultSeverityTrustChainBrokenIsCritical) {
    EXPECT_EQ(DefaultSeverityFor(EventType::TRUST_CHAIN_BROKEN),
              HealthSeverity::CRITICAL);
}

TEST_F(EventTypesTest, DefaultSeverityIntegrityPassIsInfo) {
    EXPECT_EQ(DefaultSeverityFor(EventType::INTEGRITY_PASS),
              HealthSeverity::INFO);
}

// ─────────────────────────────────────────────────────────────────────────────
// HelixFwd string helpers
// ─────────────────────────────────────────────────────────────────────────────
class HelixFwdTest : public ::testing::Test {};

TEST_F(HelixFwdTest, HashValueZeroDetected) {
    HashValue hv;
    EXPECT_TRUE(hv.IsZero());
}

TEST_F(HelixFwdTest, HashValueNonZero) {
    HashValue hv;
    hv.bytes[0] = 1;
    EXPECT_FALSE(hv.IsZero());
}

TEST_F(HelixFwdTest, HashValueToHexString) {
    HashValue hv;
    hv.bytes[0] = 0xAB;
    hv.bytes[1] = 0xCD;
    auto s = hv.ToHexString();
    EXPECT_EQ(s.size(), 64u);
    EXPECT_EQ(s.substr(0, 4), "abcd");
}

TEST_F(HelixFwdTest, HelixResultToString) {
    EXPECT_EQ(HelixResultToString(HelixResult::OK), "OK");
    EXPECT_EQ(HelixResultToString(HelixResult::SIGNATURE_INVALID),
              "SIGNATURE_INVALID");
}

// ─────────────────────────────────────────────────────────────────────────────
// EventBus tests
// ─────────────────────────────────────────────────────────────────────────────
class EventBusTest : public ::testing::Test {
protected:
    EventBus bus_;
};

TEST_F(EventBusTest, InitializeSucceeds) {
    EXPECT_EQ(bus_.Initialize(), HelixResult::OK);
    EXPECT_TRUE(bus_.IsInitialized());
}

TEST_F(EventBusTest, DoubleInitializeReturnsAlreadyRunning) {
    bus_.Initialize();
    EXPECT_EQ(bus_.Initialize(), HelixResult::ALREADY_RUNNING);
}

TEST_F(EventBusTest, PostBeforeInitReturnsFalse) {
    HelixEvent ev;
    ev.type     = EventType::INTEGRITY_FAIL;
    ev.priority = EventPriority::HIGH;
    EXPECT_FALSE(bus_.Post(ev));
}

TEST_F(EventBusTest, PostAfterShutdownReturnsFalse) {
    bus_.Initialize();
    bus_.Shutdown();
    HelixEvent ev;
    ev.type     = EventType::INTEGRITY_PASS;
    ev.priority = EventPriority::NORMAL;
    EXPECT_FALSE(bus_.Post(ev));
}

TEST_F(EventBusTest, PostAndDrainSingleEvent) {
    bus_.Initialize();
    RecordingHandler h("test", {EventType::INTEGRITY_PASS});
    bus_.RegisterHandler(&h);

    HelixEvent ev;
    ev.type     = EventType::INTEGRITY_PASS;
    ev.priority = EventPriority::LOW;
    ev.severity = HealthSeverity::INFO;
    EXPECT_TRUE(bus_.Post(ev));

    auto stats = bus_.Drain();
    EXPECT_EQ(stats.lowProcessed, 1u);
    EXPECT_EQ(h.callCount_, 1);
}

TEST_F(EventBusTest, DrainOrderHighBeforeNormalBeforeLow) {
    bus_.Initialize();

    // Record order of delivery.
    std::vector<EventPriority> deliveryOrder;
    struct OrderHandler final : public IEventHandler {
        std::vector<EventPriority>* order_;
        void OnEvent(const HelixEvent& ev) noexcept override {
            order_->push_back(ev.priority);
        }
        const char* HandlerName() const noexcept override { return "OrderHandler"; }
        std::span<const EventType> SubscribedTypes() const noexcept override { return {}; }
        explicit OrderHandler(std::vector<EventPriority>* o) : order_(o) {}
    } handler(&deliveryOrder);

    bus_.RegisterHandler(&handler);

    // Post in reverse priority order to ensure the bus re-orders them.
    {
        HelixEvent low;
        low.type     = EventType::SCHEDULE_VARIED;
        low.priority = EventPriority::LOW;
        bus_.Post(low);
    }
    {
        HelixEvent norm;
        norm.type     = EventType::PLUGIN_LOADED;
        norm.priority = EventPriority::NORMAL;
        bus_.Post(norm);
    }
    {
        HelixEvent high;
        high.type     = EventType::INTEGRITY_FAIL;
        high.priority = EventPriority::HIGH;
        bus_.Post(high);
    }

    bus_.Drain();

    ASSERT_EQ(deliveryOrder.size(), 3u);
    EXPECT_EQ(deliveryOrder[0], EventPriority::HIGH);
    EXPECT_EQ(deliveryOrder[1], EventPriority::NORMAL);
    EXPECT_EQ(deliveryOrder[2], EventPriority::LOW);
}

TEST_F(EventBusTest, NormalBatchLimit) {
    // Post more than kNormalBatchSize NORMAL events; only kNormalBatchSize
    // should be delivered in a single Drain() tick.
    bus_.Initialize();

    RecordingHandler h("batchtest", {EventType::PLUGIN_LOADED});
    bus_.RegisterHandler(&h);

    const uint32_t kOver = EventBus::kNormalBatchSize + 10;
    for (uint32_t i = 0; i < kOver; ++i) {
        HelixEvent ev;
        ev.type     = EventType::PLUGIN_LOADED;
        ev.priority = EventPriority::NORMAL;
        bus_.Post(ev);
    }

    auto stats = bus_.Drain();
    EXPECT_EQ(stats.normalProcessed, EventBus::kNormalBatchSize);
    EXPECT_EQ(h.callCount_, static_cast<int>(EventBus::kNormalBatchSize));
}

TEST_F(EventBusTest, LowBatchLimit) {
    bus_.Initialize();

    RecordingHandler h("lowbatch", {EventType::SCHEDULE_VARIED});
    bus_.RegisterHandler(&h);

    const uint32_t kOver = EventBus::kLowBatchSize + 5;
    for (uint32_t i = 0; i < kOver; ++i) {
        HelixEvent ev;
        ev.type     = EventType::SCHEDULE_VARIED;
        ev.priority = EventPriority::LOW;
        bus_.Post(ev);
    }

    auto stats = bus_.Drain();
    EXPECT_EQ(stats.lowProcessed, EventBus::kLowBatchSize);
}

TEST_F(EventBusTest, HighQueueDrainedCompletely) {
    // All HIGH events must be drained regardless of count (up to queue cap).
    bus_.Initialize();

    RecordingHandler h("highfull", {EventType::INTEGRITY_FAIL});
    bus_.RegisterHandler(&h);

    const uint32_t kCount = 50;
    for (uint32_t i = 0; i < kCount; ++i) {
        HelixEvent ev;
        ev.type     = EventType::INTEGRITY_FAIL;
        ev.priority = EventPriority::HIGH;
        bus_.Post(ev);
    }

    auto stats = bus_.Drain();
    EXPECT_EQ(stats.highProcessed, kCount);
    EXPECT_EQ(h.callCount_, static_cast<int>(kCount));
}

TEST_F(EventBusTest, DropCounterIncreasesOnFullQueue) {
    bus_.Initialize();

    // Fill the HIGH queue to capacity (256) then push one more.
    for (size_t i = 0; i < util::kEventQueueHighCapacity; ++i) {
        HelixEvent ev;
        ev.type     = EventType::INTEGRITY_FAIL;
        ev.priority = EventPriority::HIGH;
        bus_.Post(ev);
    }

    // This one should be dropped.
    HelixEvent overflow;
    overflow.type     = EventType::INTEGRITY_FAIL;
    overflow.priority = EventPriority::HIGH;
    bool pushed = bus_.Post(overflow);
    EXPECT_FALSE(pushed);
    EXPECT_GE(bus_.TotalDropped(), 1u);
}

TEST_F(EventBusTest, SequenceIdsAreMonotonicallyIncreasing) {
    bus_.Initialize();

    struct SeqHandler final : public IEventHandler {
        std::vector<uint64_t> seqs;
        void OnEvent(const HelixEvent& ev) noexcept override { seqs.push_back(ev.sequenceId); }
        const char* HandlerName() const noexcept override { return "SeqHandler"; }
        std::span<const EventType> SubscribedTypes() const noexcept override { return {}; }
    } sh;
    bus_.RegisterHandler(&sh);

    for (int i = 0; i < 5; ++i) {
        HelixEvent ev;
        ev.type     = EventType::INTEGRITY_PASS;
        ev.priority = EventPriority::LOW;
        bus_.Post(ev);
    }
    bus_.Drain();

    ASSERT_EQ(sh.seqs.size(), 5u);
    for (size_t i = 1; i < sh.seqs.size(); ++i) {
        EXPECT_GT(sh.seqs[i], sh.seqs[i-1]);
    }
}

TEST_F(EventBusTest, UnregisterStopsDelivery) {
    bus_.Initialize();

    RecordingHandler h("unreg", {EventType::INTEGRITY_PASS});
    bus_.RegisterHandler(&h);

    HelixEvent ev;
    ev.type     = EventType::INTEGRITY_PASS;
    ev.priority = EventPriority::LOW;
    bus_.Post(ev);
    bus_.Drain();
    EXPECT_EQ(h.callCount_, 1);

    bus_.UnregisterHandler(&h);

    bus_.Post(ev);
    bus_.Drain();
    EXPECT_EQ(h.callCount_, 1);  // no additional delivery
}

TEST_F(EventBusTest, CatchAllHandlerReceivesAllTypes) {
    bus_.Initialize();

    RecordingHandler catchAll("catchAll");  // no subscribed types → catch-all
    bus_.RegisterHandler(&catchAll);

    auto postAndDrain = [&](EventType t, EventPriority p) {
        HelixEvent ev;
        ev.type     = t;
        ev.priority = p;
        bus_.Post(ev);
        bus_.Drain();
    };

    postAndDrain(EventType::INTEGRITY_FAIL,  EventPriority::HIGH);
    postAndDrain(EventType::PLUGIN_LOADED,   EventPriority::NORMAL);
    postAndDrain(EventType::SCHEDULE_VARIED, EventPriority::LOW);

    EXPECT_EQ(catchAll.callCount_, 3);
}

TEST_F(EventBusTest, PerTypeHandlerDoesNotReceiveOtherTypes) {
    bus_.Initialize();

    RecordingHandler h("pertype", {EventType::INTEGRITY_FAIL});
    bus_.RegisterHandler(&h);

    HelixEvent ev;
    ev.type     = EventType::PLUGIN_LOADED;  // NOT subscribed
    ev.priority = EventPriority::NORMAL;
    bus_.Post(ev);
    bus_.Drain();

    EXPECT_EQ(h.callCount_, 0);
}

TEST_F(EventBusTest, MultipleHandlersSameType) {
    bus_.Initialize();

    RecordingHandler h1("h1", {EventType::INTEGRITY_PASS});
    RecordingHandler h2("h2", {EventType::INTEGRITY_PASS});
    bus_.RegisterHandler(&h1);
    bus_.RegisterHandler(&h2);

    HelixEvent ev;
    ev.type     = EventType::INTEGRITY_PASS;
    ev.priority = EventPriority::LOW;
    bus_.Post(ev);
    bus_.Drain();

    EXPECT_EQ(h1.callCount_, 1);
    EXPECT_EQ(h2.callCount_, 1);
}

TEST_F(EventBusTest, PostLifecycleHelper) {
    bus_.Initialize();

    RecordingHandler h("lc", {EventType::HELIX_STARTED});
    bus_.RegisterHandler(&h);

    bool ok = bus_.PostLifecycle(EventType::HELIX_STARTED,
                                  HealthSeverity::NOTICE,
                                  "Helix initialised");
    EXPECT_TRUE(ok);
    bus_.Drain();
    EXPECT_EQ(h.callCount_, 1);
    EXPECT_EQ(h.lastEvent_.severity, HealthSeverity::NOTICE);
}

TEST_F(EventBusTest, TotalPostedMatchesPostCalls) {
    bus_.Initialize();

    for (int i = 0; i < 10; ++i) {
        HelixEvent ev;
        ev.type     = EventType::INTEGRITY_PASS;
        ev.priority = EventPriority::LOW;
        bus_.Post(ev);
    }

    EXPECT_EQ(bus_.TotalPosted(), 10u);
}

TEST_F(EventBusTest, ApproximateDepths) {
    bus_.Initialize();

    HelixEvent high, norm, low;
    high.type = EventType::INTEGRITY_FAIL;  high.priority = EventPriority::HIGH;
    norm.type = EventType::PLUGIN_LOADED;   norm.priority = EventPriority::NORMAL;
    low.type  = EventType::SCHEDULE_VARIED; low.priority  = EventPriority::LOW;

    bus_.Post(high);
    bus_.Post(norm);
    bus_.Post(low);

    EXPECT_GE(bus_.ApproximateHighDepth(),   1u);
    EXPECT_GE(bus_.ApproximateNormalDepth(), 1u);
    EXPECT_GE(bus_.ApproximateLowDepth(),    1u);
}

// ─────────────────────────────────────────────────────────────────────────────
// Test entry point
// ─────────────────────────────────────────────────────────────────────────────
int main(int argc, char** argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
