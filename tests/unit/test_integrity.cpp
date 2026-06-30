// tests/unit/test_integrity.cpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// Unit tests for Phase 4:
//   HashUtil, BaselineManager, CodeSectionVerifier,
//   MemoryIntegrityScanner, IntegrityEngine.
// ─────────────────────────────────────────────────────────────────────────────
#include <gtest/gtest.h>

// Phase 1 / 2 public headers
#include "helix/core/HelixFwd.hpp"
#include "helix/core/SubsystemConfig.hpp"
#include "helix/events/EventBus.hpp"
#include "helix/events/EventTypes.hpp"
#include "helix/events/HelixEvent.hpp"
#include "helix/events/IEventHandler.hpp"

// Phase 2 private headers (via PRIVATE src/ include path)
#include "core/TaskScheduler.hpp"
#include "core/HealthMonitor.hpp"

// Phase 4 headers (private: src/integrity/)
#include "integrity/HashUtil.hpp"
#include "integrity/BaselineManager.hpp"
#include "integrity/CodeSectionVerifier.hpp"
#include "integrity/MemoryIntegrityScanner.hpp"
#include "integrity/IntegrityEngine.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

using namespace helix;
using namespace helix::events;
using namespace helix::core;
using namespace helix::integrity;
using namespace std::chrono_literals;

// ─────────────────────────────────────────────────────────────────────────────
// Test fixture: EventBus + recording handler
// ─────────────────────────────────────────────────────────────────────────────
class RecordingHandler final : public IEventHandler {
public:
    explicit RecordingHandler(std::vector<EventType> types = {})
        : subs_(std::move(types)) {}

    void OnEvent(const HelixEvent& ev) noexcept override {
        ++count_;
        last_ = ev;
        // Track specific event types.
        if (ev.type == EventType::INTEGRITY_PASS)   ++passCount_;
        if (ev.type == EventType::INTEGRITY_FAIL)   ++failCount_;
        if (ev.type == EventType::BASELINE_ESTABLISHED) ++baselineCount_;
    }
    const char* HandlerName() const noexcept override { return "RecordingHandler"; }
    std::span<const EventType> SubscribedTypes() const noexcept override {
        return subs_.empty() ? std::span<const EventType>{}
                             : std::span<const EventType>(subs_);
    }

    std::atomic<int> count_{0};
    std::atomic<int> passCount_{0};
    std::atomic<int> failCount_{0};
    std::atomic<int> baselineCount_{0};
    HelixEvent       last_{};
private:
    std::vector<EventType> subs_;
};

// ─────────────────────────────────────────────────────────────────────────────
// ══ HashUtil Tests ══
// ─────────────────────────────────────────────────────────────────────────────
class HashUtilTest : public ::testing::Test {};

TEST_F(HashUtilTest, Sha256NullptrReturnsNullopt) {
    EXPECT_FALSE(HashUtil::Sha256(nullptr, 0).has_value());
    EXPECT_FALSE(HashUtil::Sha256(nullptr, 16).has_value());
}

TEST_F(HashUtilTest, Sha256ZeroLengthReturnsNullopt) {
    const char data[] = "hello";
    EXPECT_FALSE(HashUtil::Sha256(data, 0).has_value());
}

TEST_F(HashUtilTest, Sha256ProducesExpectedDigest) {
    // SHA-256("abc") = ba7816bf8f01cfea414140de5dae2ec73b00361bbef0469348423f656b03f7
    const char input[] = "abc";
    auto h = HashUtil::Sha256(input, 3);
    ASSERT_TRUE(h.has_value());
    EXPECT_FALSE(h->IsZero());
    const std::string hex = h->ToHexString();
    EXPECT_EQ(hex.substr(0, 8), "ba7816bf");
}

TEST_F(HashUtilTest, Sha256SameInputSameOutput) {
    const char data[] = "deterministic test";
    auto h1 = HashUtil::Sha256(data, sizeof(data) - 1);
    auto h2 = HashUtil::Sha256(data, sizeof(data) - 1);
    ASSERT_TRUE(h1.has_value());
    ASSERT_TRUE(h2.has_value());
    EXPECT_EQ(*h1, *h2);
}

TEST_F(HashUtilTest, Sha256DifferentInputDifferentOutput) {
    auto h1 = HashUtil::Sha256("aaa", 3);
    auto h2 = HashUtil::Sha256("bbb", 3);
    ASSERT_TRUE(h1.has_value());
    ASSERT_TRUE(h2.has_value());
    EXPECT_NE(*h1, *h2);
}

TEST_F(HashUtilTest, Sha256SpanOverload) {
    const char buf[] = "span test";
    std::span<const std::byte> sp(
        reinterpret_cast<const std::byte*>(buf), sizeof(buf) - 1);
    auto h = HashUtil::Sha256(sp);
    ASSERT_TRUE(h.has_value());
    EXPECT_FALSE(h->IsZero());
}

TEST_F(HashUtilTest, XxHash3NullptrReturnsNullopt) {
    EXPECT_FALSE(HashUtil::XxHash3(nullptr, 0).has_value());
}

TEST_F(HashUtilTest, XxHash3ProducesResult) {
    const char data[] = "xxhash input";
    auto h = HashUtil::XxHash3(data, sizeof(data) - 1);
    ASSERT_TRUE(h.has_value());
    EXPECT_FALSE(h->IsZero());
}

TEST_F(HashUtilTest, XxHash3StoredInFirst8Bytes) {
    const char data[] = "xxhash";
    auto h = HashUtil::XxHash3(data, sizeof(data) - 1);
    ASSERT_TRUE(h.has_value());
    // Remaining 24 bytes should be zero (distinguishes from SHA-256).
    for (size_t i = 8; i < 32; ++i) {
        EXPECT_EQ(h->bytes[i], uint8_t{0}) << "byte " << i << " nonzero";
    }
}

TEST_F(HashUtilTest, XxHash3DifferentInputDifferentResult) {
    auto h1 = HashUtil::XxHash3("aaa", 3);
    auto h2 = HashUtil::XxHash3("bbb", 3);
    ASSERT_TRUE(h1 && h2);
    EXPECT_NE(*h1, *h2);
}

TEST_F(HashUtilTest, ConstantTimeEqualSameHashTrue) {
    auto h = HashUtil::Sha256("test", 4);
    ASSERT_TRUE(h.has_value());
    EXPECT_TRUE(HashUtil::ConstantTimeEqual(*h, *h));
}

TEST_F(HashUtilTest, ConstantTimeEqualDifferentHashFalse) {
    auto h1 = HashUtil::Sha256("aaa", 3);
    auto h2 = HashUtil::Sha256("bbb", 3);
    ASSERT_TRUE(h1 && h2);
    EXPECT_FALSE(HashUtil::ConstantTimeEqual(*h1, *h2));
}

TEST_F(HashUtilTest, ConstantTimeEqualZeroHashFalse) {
    HashValue zero{};
    auto h = HashUtil::Sha256("data", 4);
    ASSERT_TRUE(h.has_value());
    EXPECT_FALSE(HashUtil::ConstantTimeEqual(*h, zero));
}

TEST_F(HashUtilTest, FromHexStringRoundTrip) {
    const char data[] = "round trip test";
    auto h = HashUtil::Sha256(data, sizeof(data) - 1);
    ASSERT_TRUE(h.has_value());

    const std::string hex = h->ToHexString();
    auto h2 = HashUtil::FromHexString(hex);
    ASSERT_TRUE(h2.has_value());
    EXPECT_EQ(*h, *h2);
}

TEST_F(HashUtilTest, FromHexStringInvalidLengthReturnsNullopt) {
    EXPECT_FALSE(HashUtil::FromHexString("abc").has_value());
    EXPECT_FALSE(HashUtil::FromHexString("").has_value());
}

TEST_F(HashUtilTest, FromHexStringInvalidCharsReturnsNullopt) {
    // 64 chars but with a non-hex character.
    std::string bad(64, 'g');
    EXPECT_FALSE(HashUtil::FromHexString(bad).has_value());
}

TEST_F(HashUtilTest, HashDispatcherSelectsAlgorithm) {
    const char data[] = "dispatch test";
    auto sha = HashUtil::Hash(data, sizeof(data) - 1, HashAlgorithm::SHA256);
    auto xx  = HashUtil::Hash(data, sizeof(data) - 1, HashAlgorithm::XXHASH3);
    ASSERT_TRUE(sha && xx);
    // SHA-256 fills all 32 bytes; xxHash3 only fills first 8.
    uint8_t sha_high = 0, xx_high = 0;
    for (size_t i = 8; i < 32; ++i) {
        sha_high |= sha->bytes[i];
        xx_high  |= xx->bytes[i];
    }
    EXPECT_NE(sha_high, 0u); // SHA-256 has non-zero bytes in positions 8-31
    EXPECT_EQ(xx_high,  0u); // xxHash3 has zero bytes in positions 8-31
}

// ─────────────────────────────────────────────────────────────────────────────
// ══ BaselineManager Tests ══
// ─────────────────────────────────────────────────────────────────────────────
class BaselineManagerTest : public ::testing::Test {
protected:
    EventBus bus_;
    void SetUp() override { bus_.Initialize(); }
    void TearDown() override { bus_.Shutdown(); }
};

TEST_F(BaselineManagerTest, InitiallyNotEstablished) {
    BaselineManager bm(bus_);
    EXPECT_FALSE(bm.IsEstablished());
    EXPECT_EQ(bm.RegionCount(), 0u);
}

TEST_F(BaselineManagerTest, RegisterSingleRegion) {
    BaselineManager bm(bus_);
    static const char data[] = "test region data";
    bm.RegisterRegion(MemoryRegion("test:region", data, sizeof(data)));
    EXPECT_EQ(bm.RegionCount(), 1u);
}

TEST_F(BaselineManagerTest, EstablishSingleRegion) {
    BaselineManager bm(bus_);
    static const char data[] = "establish test";
    bm.RegisterRegion(MemoryRegion("test:region", data, sizeof(data)));
    const size_t count = bm.Establish();
    EXPECT_EQ(count, 1u);
    EXPECT_TRUE(bm.IsEstablished());
}

TEST_F(BaselineManagerTest, EstablishPostsBaselineEstablishedEvent) {
    BaselineManager bm(bus_);

    RecordingHandler h({EventType::BASELINE_ESTABLISHED});
    bus_.RegisterHandler(&h);

    static const char data[] = "event test";
    bm.RegisterRegion(MemoryRegion("test:region", data, sizeof(data)));
    bm.Establish();
    bus_.Drain();

    EXPECT_EQ(h.baselineCount_.load(), 1);
    bus_.UnregisterHandler(&h);
}

TEST_F(BaselineManagerTest, VerifyPassOnUnmodifiedData) {
    BaselineManager bm(bus_);
    static char data[] = "verifiable data that stays constant";
    bm.RegisterRegion(MemoryRegion("test:static", data, sizeof(data)));
    bm.Establish();

    const auto results = bm.Verify();
    ASSERT_EQ(results.size(), 1u);
    EXPECT_EQ(results[0].status, IntegrityStatus::PASS);
    EXPECT_EQ(bm.LastFailCount(), 0u);
}

TEST_F(BaselineManagerTest, VerifyFailOnModifiedData) {
    BaselineManager bm(bus_);

    // Use a mutable buffer so we can tamper with it.
    static char data[64] = "original content for tampering test";
    bm.RegisterRegion(MemoryRegion("test:tamper", data, sizeof(data)));
    bm.Establish();

    // Tamper with the data AFTER establishing the baseline.
    data[0] = 'X';

    const auto results = bm.Verify();
    ASSERT_EQ(results.size(), 1u);
    EXPECT_EQ(results[0].status, IntegrityStatus::FAIL);
    EXPECT_GT(bm.LastFailCount(), 0u);

    // Restore.
    data[0] = 'o';
}

TEST_F(BaselineManagerTest, VerifyCounterIncrementsPerCall) {
    BaselineManager bm(bus_);
    static const char data[] = "counter test";
    bm.RegisterRegion(MemoryRegion("test:counter", data, sizeof(data)));
    bm.Establish();

    EXPECT_EQ(bm.VerifyCount(), 0u);
    bm.Verify();
    EXPECT_EQ(bm.VerifyCount(), 1u);
    bm.Verify();
    EXPECT_EQ(bm.VerifyCount(), 2u);
}

TEST_F(BaselineManagerTest, UnregisterRegionRemovesIt) {
    BaselineManager bm(bus_);
    static const char data[] = "to remove";
    bm.RegisterRegion(MemoryRegion("test:remove", data, sizeof(data)));
    EXPECT_EQ(bm.RegionCount(), 1u);
    EXPECT_TRUE(bm.UnregisterRegion("test:remove"));
    EXPECT_EQ(bm.RegionCount(), 0u);
}

TEST_F(BaselineManagerTest, UnregisterNonexistentReturnsFalse) {
    BaselineManager bm(bus_);
    EXPECT_FALSE(bm.UnregisterRegion("does:not:exist"));
}

TEST_F(BaselineManagerTest, GetRecordAfterEstablish) {
    BaselineManager bm(bus_);
    static const char data[] = "get record";
    bm.RegisterRegion(MemoryRegion("test:rec", data, sizeof(data)));
    bm.Establish();

    auto rec = bm.GetRecord("test:rec");
    ASSERT_TRUE(rec.has_value());
    EXPECT_TRUE(rec->established);
    EXPECT_FALSE(rec->baseline.IsZero());
}

TEST_F(BaselineManagerTest, UpdateRegionRefreshesBaseline) {
    BaselineManager bm(bus_);
    static char data[64] = "original";
    bm.RegisterRegion(MemoryRegion("test:update", data, sizeof(data)));
    bm.Establish();

    auto rec1 = bm.GetRecord("test:update");
    ASSERT_TRUE(rec1.has_value());
    const HashValue original = rec1->baseline;

    // Modify data and update the baseline.
    data[0] = 'Z';
    EXPECT_TRUE(bm.UpdateRegion("test:update"));

    auto rec2 = bm.GetRecord("test:update");
    ASSERT_TRUE(rec2.has_value());
    EXPECT_NE(rec2->baseline, original);

    // Verify should now PASS with the updated baseline.
    const auto results = bm.Verify();
    ASSERT_EQ(results.size(), 1u);
    EXPECT_EQ(results[0].status, IntegrityStatus::PASS);

    // Restore.
    data[0] = 'o';
}

TEST_F(BaselineManagerTest, GetAllRegionsReturnsSnapshot) {
    BaselineManager bm(bus_);
    static const char d1[] = "r1", d2[] = "r2";
    bm.RegisterRegion(MemoryRegion("test:r1", d1, sizeof(d1)));
    bm.RegisterRegion(MemoryRegion("test:r2", d2, sizeof(d2)));

    const auto regions = bm.GetAllRegions();
    EXPECT_EQ(regions.size(), 2u);
}

TEST_F(BaselineManagerTest, MultipleRegionsAllVerified) {
    BaselineManager bm(bus_);
    static const char a[] = "region a";
    static const char b[] = "region b";
    static const char c[] = "region c";
    bm.RegisterRegion(MemoryRegion("test:a", a, sizeof(a)));
    bm.RegisterRegion(MemoryRegion("test:b", b, sizeof(b)));
    bm.RegisterRegion(MemoryRegion("test:c", c, sizeof(c)));
    bm.Establish();

    const auto results = bm.Verify();
    EXPECT_EQ(results.size(), 3u);
    for (const auto& r : results) {
        EXPECT_EQ(r.status, IntegrityStatus::PASS) << "region: " << r.key;
    }
}

TEST_F(BaselineManagerTest, XxHash3AlgorithmWorks) {
    BaselineManager bm(bus_);
    static const char data[] = "xxhash region";
    bm.RegisterRegion(MemoryRegion("test:xx", data, sizeof(data),
                                    HashAlgorithm::XXHASH3));
    const size_t established = bm.Establish();
    EXPECT_EQ(established, 1u);

    const auto results = bm.Verify();
    ASSERT_EQ(results.size(), 1u);
    EXPECT_EQ(results[0].status, IntegrityStatus::PASS);
}

// ─────────────────────────────────────────────────────────────────────────────
// ══ CodeSectionVerifier Tests ══
// ─────────────────────────────────────────────────────────────────────────────
class CodeSectionVerifierTest : public ::testing::Test {
protected:
    EventBus bus_;
    void SetUp()    override { bus_.Initialize(); }
    void TearDown() override { bus_.Shutdown(); }
};

TEST_F(CodeSectionVerifierTest, EnumerateSelfFindsExecutableSections) {
    CodeSectionVerifier csv;
    // selfOnly = true means only helix_core.dll (or host if not found).
    auto sections = csv.Enumerate({}, true);
    // We must find at least one executable section in any PE image.
    EXPECT_GE(sections.size(), 1u);
    // All returned sections must have non-null addresses and non-zero sizes.
    for (const auto& s : sections) {
        EXPECT_NE(s.baseAddress, nullptr);
        EXPECT_GT(s.sizeInMemory, 0u);
        EXPECT_FALSE(s.sectionName.empty());
        EXPECT_FALSE(s.moduleName.empty());
    }
}

TEST_F(CodeSectionVerifierTest, EnumerateAndRegisterReturnsPositiveCount) {
    CodeSectionVerifier csv;
    BaselineManager bm(bus_);
    const size_t count = csv.EnumerateAndRegister(bm, HashAlgorithm::SHA256,
                                                    {}, true);
    EXPECT_GE(count, 1u);
    EXPECT_EQ(bm.RegionCount(), count);
}

TEST_F(CodeSectionVerifierTest, RegisteredRegionKeysHaveExpectedFormat) {
    CodeSectionVerifier csv;
    BaselineManager bm(bus_);
    csv.EnumerateAndRegister(bm, HashAlgorithm::SHA256, {}, true);

    const auto regions = bm.GetAllRegions();
    ASSERT_GE(regions.size(), 1u);
    for (const auto& [key, reg] : regions) {
        // Key format: "module:<basename>:<section>"
        EXPECT_NE(key.find("module:"), std::string::npos) << "key: " << key;
    }
}

TEST_F(CodeSectionVerifierTest, ModuleFilterReducesResults) {
    CodeSectionVerifier csv;
    // Filter for a module name that doesn't exist — should return 0.
    auto all = csv.Enumerate("xyzzy_nonexistent_dll_xyzzy");
    EXPECT_EQ(all.size(), 0u);
}

TEST_F(CodeSectionVerifierTest, SelfOnlyLimitsToOneModule) {
    CodeSectionVerifier csv;
    auto self    = csv.Enumerate({}, true);
    auto all     = csv.Enumerate({}, false);
    // Self-only should return fewer or equal sections than all-modules.
    // (Equality is possible if only one module is loaded.)
    EXPECT_LE(self.size(), all.size());
}

TEST_F(CodeSectionVerifierTest, EstablishAfterRegisterSucceeds) {
    CodeSectionVerifier csv;
    BaselineManager bm(bus_);
    csv.EnumerateAndRegister(bm, HashAlgorithm::SHA256, {}, true);
    const size_t est = bm.Establish();
    EXPECT_GE(est, 1u);
    EXPECT_TRUE(bm.IsEstablished());
}

TEST_F(CodeSectionVerifierTest, VerifyCodeSectionPassesImmediately) {
    // A .text section we just baselined should still be intact.
    CodeSectionVerifier csv;
    BaselineManager bm(bus_);
    csv.EnumerateAndRegister(bm, HashAlgorithm::SHA256, {}, true);
    bm.Establish();

    const auto results = bm.Verify();
    EXPECT_GE(results.size(), 1u);
    for (const auto& r : results) {
        EXPECT_EQ(r.status, IntegrityStatus::PASS)
            << "region: " << r.key
            << " expected: " << r.expected.ToHexString().substr(0, 16)
            << " got: "      << r.observed.ToHexString().substr(0, 16);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// ══ MemoryIntegrityScanner Tests ══
// ─────────────────────────────────────────────────────────────────────────────
class MemoryIntegrityScannerTest : public ::testing::Test {
protected:
    EventBus bus_;
    void SetUp()    override { bus_.Initialize(); }
    void TearDown() override { bus_.Shutdown(); }
};

TEST_F(MemoryIntegrityScannerTest, ScanTickBeforeEstablishReturnsEmpty) {
    BaselineManager bm(bus_);
    MemoryIntegrityScanner scanner(bm);

    const auto r = scanner.ScanTick();
    EXPECT_EQ(r.scannedRegions, 0u);
    EXPECT_FALSE(r.deltaDetected);
}

TEST_F(MemoryIntegrityScannerTest, FirstTickSeedsSnapshotNoDelta) {
    BaselineManager bm(bus_);
    static const char data[] = "scan tick seed test";
    bm.RegisterRegion(MemoryRegion("test:seed", data, sizeof(data)));
    bm.Establish();

    MemoryIntegrityScanner scanner(bm);
    scanner.ResetSnapshots();

    // First tick: seeds snapshots, reports no delta.
    const auto r = scanner.ScanTick();
    EXPECT_FALSE(r.deltaDetected);
    EXPECT_EQ(scanner.TotalDeltasDetected(), 0u);
}

TEST_F(MemoryIntegrityScannerTest, SecondTickUnmodifiedNoDelta) {
    BaselineManager bm(bus_);
    static const char data[] = "no delta test data";
    bm.RegisterRegion(MemoryRegion("test:nodelta", data, sizeof(data)));
    bm.Establish();

    MemoryIntegrityScanner scanner(bm);
    scanner.ResetSnapshots();
    scanner.ScanTick();  // seed
    const auto r = scanner.ScanTick();  // second tick, no modification

    EXPECT_FALSE(r.deltaDetected);
    EXPECT_EQ(scanner.TotalDeltasDetected(), 0u);
}

TEST_F(MemoryIntegrityScannerTest, DeltaDetectedAfterModification) {
    BaselineManager bm(bus_);
    static char data[64] = "mutable region for delta test";
    bm.RegisterRegion(MemoryRegion("test:delta", data, sizeof(data)));
    bm.Establish();

    MemoryIntegrityScanner scanner(bm);
    scanner.ResetSnapshots();
    scanner.ScanTick();  // seed

    // Modify data between ticks.
    data[0] = 'Z';
    const auto r = scanner.ScanTick();
    EXPECT_TRUE(r.deltaDetected);
    EXPECT_EQ(r.changedRegions, 1u);
    EXPECT_GE(scanner.TotalDeltasDetected(), 1u);

    // Restore.
    data[0] = 'm';
}

TEST_F(MemoryIntegrityScannerTest, TickCounterIncrementsPerScan) {
    BaselineManager bm(bus_);
    static const char data[] = "tick counter";
    bm.RegisterRegion(MemoryRegion("test:ticks", data, sizeof(data)));
    bm.Establish();

    MemoryIntegrityScanner scanner(bm);
    scanner.ResetSnapshots();

    EXPECT_EQ(scanner.TotalTicksScanned(), 0u);
    scanner.ScanTick();
    EXPECT_EQ(scanner.TotalTicksScanned(), 1u);
    scanner.ScanTick();
    EXPECT_EQ(scanner.TotalTicksScanned(), 2u);
}

TEST_F(MemoryIntegrityScannerTest, ResetSnapshotsClearsState) {
    BaselineManager bm(bus_);
    static const char data[] = "reset test";
    bm.RegisterRegion(MemoryRegion("test:reset", data, sizeof(data)));
    bm.Establish();

    MemoryIntegrityScanner scanner(bm);
    scanner.ResetSnapshots();
    scanner.ScanTick();  // seed

    // Reset clears snapshots — next tick should re-seed without delta.
    scanner.ResetSnapshots();
    const auto r = scanner.ScanTick();  // seeds again
    EXPECT_FALSE(r.deltaDetected);
}

// ─────────────────────────────────────────────────────────────────────────────
// ══ IntegrityEngine Tests ══
// ─────────────────────────────────────────────────────────────────────────────
class IntegrityEngineTest : public ::testing::Test {
protected:
    EventBus      bus_;
    TaskScheduler scheduler_{bus_};
    HealthMonitor healthMonitor_{bus_};

    void SetUp() override {
        bus_.Initialize();
        SubsystemConfig hcfg;
        hcfg.Set(SubsystemConfig::kHealthPollIntervalMs, uint64_t{100});
        healthMonitor_.Initialize(hcfg);
        healthMonitor_.Start();
    }

    void TearDown() override {
        if (scheduler_.GetState() == SubsystemState::RUNNING) {
            scheduler_.Stop();
            scheduler_.Shutdown();
        }
        healthMonitor_.Stop();
        healthMonitor_.Shutdown();
        bus_.Shutdown();
    }

    SubsystemConfig MakeEngineConfig(bool selfOnly = true,
                                      bool fastScan = false,
                                      uint64_t valIntervalMs = 0) {
        SubsystemConfig cfg;
        cfg.Set("worker_threads",      uint64_t{2});
        cfg.Set("self_only",           selfOnly);
        cfg.Set("fast_scan_enabled",   fastScan);
        cfg.Set("hash_algorithm",      "sha256");
        if (valIntervalMs > 0) {
            cfg.Set("validation_interval_ms", valIntervalMs);
        }
        return cfg;
    }

    SubsystemConfig MakeSchedulerConfig(uint64_t tickMs = 10,
                                         uint64_t valMs  = 5000) {
        SubsystemConfig cfg;
        cfg.Set(SubsystemConfig::kTickIntervalMs, tickMs);
        cfg.Set("base_interval_ms", valMs);
        return cfg;
    }
};

TEST_F(IntegrityEngineTest, GetNameReturnsCorrectString) {
    IntegrityEngine engine(bus_, scheduler_, healthMonitor_);
    EXPECT_EQ(engine.GetName(), "IntegrityEngine");
}

TEST_F(IntegrityEngineTest, InitialStateIsUninitialized) {
    IntegrityEngine engine(bus_, scheduler_, healthMonitor_);
    EXPECT_EQ(engine.GetState(), SubsystemState::UNINITIALIZED);
}

TEST_F(IntegrityEngineTest, InitializeSucceeds) {
    IntegrityEngine engine(bus_, scheduler_, healthMonitor_);
    SubsystemConfig scfg = MakeSchedulerConfig();
    scheduler_.Initialize(scfg);

    EXPECT_EQ(engine.Initialize(MakeEngineConfig()), HelixResult::OK);
    EXPECT_EQ(engine.GetState(), SubsystemState::INITIALIZED);

    engine.Shutdown();
    scheduler_.Shutdown();
}

TEST_F(IntegrityEngineTest, DoubleInitializeReturnsAlreadyRunning) {
    IntegrityEngine engine(bus_, scheduler_, healthMonitor_);
    scheduler_.Initialize(MakeSchedulerConfig());
    engine.Initialize(MakeEngineConfig());
    EXPECT_EQ(engine.Initialize(MakeEngineConfig()), HelixResult::ALREADY_RUNNING);
    engine.Shutdown();
    scheduler_.Shutdown();
}

TEST_F(IntegrityEngineTest, StartAndStopLifecycle) {
    IntegrityEngine engine(bus_, scheduler_, healthMonitor_);
    scheduler_.Initialize(MakeSchedulerConfig(10, 60000));
    engine.Initialize(MakeEngineConfig());

    EXPECT_EQ(engine.Start(), HelixResult::OK);
    EXPECT_EQ(engine.GetState(), SubsystemState::RUNNING);
    EXPECT_EQ(engine.GetHealth(), HealthState::HEALTHY);

    engine.Stop();
    EXPECT_EQ(engine.GetState(), SubsystemState::STOPPED);

    engine.Shutdown();
    scheduler_.Shutdown();
}

TEST_F(IntegrityEngineTest, BaselineEstablishedOnInitialize) {
    RecordingHandler h({EventType::BASELINE_ESTABLISHED});
    bus_.RegisterHandler(&h);

    IntegrityEngine engine(bus_, scheduler_, healthMonitor_);
    scheduler_.Initialize(MakeSchedulerConfig());
    engine.Initialize(MakeEngineConfig());
    bus_.Drain();

    EXPECT_GE(h.baselineCount_.load(), 1);

    engine.Shutdown();
    scheduler_.Shutdown();
    bus_.UnregisterHandler(&h);
}

TEST_F(IntegrityEngineTest, ValidateCallbackRegisteredWithScheduler) {
    // After Initialize(), TaskScheduler must have a non-null validate callback.
    // We verify this indirectly: start the scheduler briefly and check that
    // a cycle is triggered when the validation interval passes.
    IntegrityEngine engine(bus_, scheduler_, healthMonitor_);

    // Very short validation interval so the test doesn't take long.
    scheduler_.Initialize(MakeSchedulerConfig(5, 30));
    engine.Initialize(MakeEngineConfig(true, false, 30));

    RecordingHandler h({EventType::INTEGRITY_PASS, EventType::INTEGRITY_FAIL});
    bus_.RegisterHandler(&h);

    engine.Start();
    scheduler_.Start();

    // Wait enough for at least one validation cycle.
    std::this_thread::sleep_for(200ms);

    engine.Stop();
    engine.Shutdown();
    scheduler_.Stop();
    scheduler_.Shutdown();
    bus_.Drain();

    // At least one integrity event should have been posted.
    const int total = h.passCount_.load() + h.failCount_.load();
    EXPECT_GE(total, 1) << "No integrity events posted after 200ms";

    bus_.UnregisterHandler(&h);
}

TEST_F(IntegrityEngineTest, IntegrityPassPostedForHealthyCodeSection) {
    RecordingHandler h({EventType::INTEGRITY_PASS, EventType::INTEGRITY_FAIL});
    bus_.RegisterHandler(&h);

    IntegrityEngine engine(bus_, scheduler_, healthMonitor_);
    scheduler_.Initialize(MakeSchedulerConfig(5, 30));
    engine.Initialize(MakeEngineConfig(true, false, 30));
    engine.Start();
    scheduler_.Start();

    std::this_thread::sleep_for(300ms);

    engine.Stop();
    engine.Shutdown();
    scheduler_.Stop();
    scheduler_.Shutdown();
    bus_.Drain();

    // Code sections are unmodified — should only see PASS events.
    EXPECT_GE(h.passCount_.load(), 1);
    EXPECT_EQ(h.failCount_.load(), 0)
        << "Unexpected integrity failure — code section may be instrumented";

    bus_.UnregisterHandler(&h);
}

TEST_F(IntegrityEngineTest, FastScanEnabledDoesNotCrash) {
    IntegrityEngine engine(bus_, scheduler_, healthMonitor_);
    scheduler_.Initialize(MakeSchedulerConfig(5, 30));
    engine.Initialize(MakeEngineConfig(true, true, 30));  // fast_scan_enabled=true
    engine.Start();
    scheduler_.Start();

    std::this_thread::sleep_for(150ms);

    engine.Stop();
    engine.Shutdown();
    scheduler_.Stop();
    scheduler_.Shutdown();
}

TEST_F(IntegrityEngineTest, DirectAccessorsReturnComponents) {
    IntegrityEngine engine(bus_, scheduler_, healthMonitor_);
    scheduler_.Initialize(MakeSchedulerConfig());
    engine.Initialize(MakeEngineConfig());

    // After Initialize(), accessors must return valid references.
    EXPECT_TRUE(engine.GetBaselineManager().IsEstablished());
    EXPECT_GE(engine.GetBaselineManager().RegionCount(), 1u);

    engine.Shutdown();
    scheduler_.Shutdown();
}

TEST_F(IntegrityEngineTest, MetricsIncrementAfterCycles) {
    IntegrityEngine engine(bus_, scheduler_, healthMonitor_);
    scheduler_.Initialize(MakeSchedulerConfig(5, 30));
    engine.Initialize(MakeEngineConfig(true, false, 30));
    engine.Start();
    scheduler_.Start();

    std::this_thread::sleep_for(250ms);

    engine.Stop();
    engine.Shutdown();
    scheduler_.Stop();
    scheduler_.Shutdown();

    EXPECT_GE(engine.TotalCyclesRun(), 1u);
    EXPECT_GE(engine.TotalPassCount() + engine.TotalFailCount(), 1u);
}

TEST_F(IntegrityEngineTest, HealthMonitorUpdatedByIntegrityResult) {
    IntegrityEngine engine(bus_, scheduler_, healthMonitor_);
    scheduler_.Initialize(MakeSchedulerConfig(5, 30));
    engine.Initialize(MakeEngineConfig(true, false, 30));
    engine.Start();
    scheduler_.Start();

    std::this_thread::sleep_for(300ms);

    engine.Stop();
    engine.Shutdown();
    scheduler_.Stop();
    scheduler_.Shutdown();

    // After at least one PASS, HealthMonitor should be HEALTHY.
    EXPECT_EQ(healthMonitor_.GetHealth(), HealthState::HEALTHY);
}

// ─────────────────────────────────────────────────────────────────────────────
// Test entry point
// ─────────────────────────────────────────────────────────────────────────────
int main(int argc, char** argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
