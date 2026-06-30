// tests/unit/test_telemetry.cpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// Unit tests for Phase 3: TelemetryMonitor, EtwProvider, JsonLogger,
// SiemForwarder.
//
// Test strategy:
//   • ETW: register/unregister lifecycle; Write() does not crash when
//     no ETW session is active (EventWrite returns non-zero but is handled).
//   • JsonLogger: open/write/close round-trip; JSON line format validation;
//     rotation triggers; special-character escaping.
//   • SiemForwarder: NONE protocol (no-op); severity filter; buffer overflow
//     increments droppedEvents.
//   • TelemetryMonitor: ISubsystem lifecycle; OnEvent enqueues and the I/O
//     thread delivers to sinks; Flush() drains synchronously; catch-all
//     subscription; double-initialize guard.
// ─────────────────────────────────────────────────────────────────────────────
#include <gtest/gtest.h>

// Phase 1 / Phase 2 public headers
#include "helix/core/HelixFwd.hpp"
#include "helix/core/SubsystemConfig.hpp"
#include "helix/events/EventBus.hpp"
#include "helix/events/EventTypes.hpp"
#include "helix/events/HelixEvent.hpp"
#include "helix/events/IEventHandler.hpp"

// Phase 3 private headers (accessed via PRIVATE src/ include path)
#include "telemetry/EtwProvider.hpp"
#include "telemetry/JsonLogger.hpp"
#include "telemetry/SiemForwarder.hpp"
#include "telemetry/TelemetryMonitor.hpp"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

using namespace helix;
using namespace helix::events;
using namespace helix::core;
using namespace helix::telemetry;
namespace fs = std::filesystem;
using namespace std::chrono_literals;

// ─────────────────────────────────────────────────────────────────────────────
// Test helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Build a test HelixEvent with a stamped timestamp.
static HelixEvent MakeEvent(EventType type,
                             HealthSeverity sev = HealthSeverity::INFO,
                             std::string_view desc = "test event") {
    HelixEvent ev;
    ev.type      = type;
    ev.priority  = DefaultPriorityFor(type);
    ev.severity  = sev;
    ev.sequenceId = 42;
    ev.timestamp  = std::chrono::system_clock::now();
    ev.SetDescription(desc);
    return ev;
}

/// Temporary directory RAII wrapper.
struct TempDir {
    fs::path path;
    explicit TempDir(const char* suffix) {
        char buf[MAX_PATH];
        ::GetTempPathA(MAX_PATH, buf);
        path = fs::path(buf) / (std::string("helix_test_") + suffix);
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    std::string str() const { return path.string(); }
};

// ─────────────────────────────────────────────────────────────────────────────
// EtwProvider tests
// ─────────────────────────────────────────────────────────────────────────────
class EtwProviderTest : public ::testing::Test {};

TEST_F(EtwProviderTest, RegisterAndUnregisterDoNotCrash) {
    EtwProvider etw;
    // Registration may fail if no ETW session is active — that is acceptable.
    const bool ok = etw.Register();
    // Either registered or not — both states must be safe.
    if (ok) {
        EXPECT_TRUE(etw.IsRegistered());
    }
    etw.Unregister();
    EXPECT_FALSE(etw.IsRegistered());
}

TEST_F(EtwProviderTest, WriteWhenNotRegisteredIsNoop) {
    EtwProvider etw;
    // No registration — Write must be a silent no-op.
    auto ev = MakeEvent(EventType::INTEGRITY_FAIL, HealthSeverity::ALERT);
    EXPECT_NO_THROW(etw.Write(ev));
    EXPECT_EQ(etw.EventsWritten(), 0u);
}

TEST_F(EtwProviderTest, WriteDiagnosticWhenNotRegisteredIsNoop) {
    EtwProvider etw;
    EXPECT_NO_THROW(etw.WriteDiagnostic(HealthSeverity::NOTICE, "test"));
    EXPECT_EQ(etw.EventsWritten(), 0u);
}

TEST_F(EtwProviderTest, DoubleRegisterIsIdempotent) {
    EtwProvider etw;
    etw.Register();
    etw.Register();  // second call must not assert or crash
    etw.Unregister();
}

TEST_F(EtwProviderTest, WriteAllEventTypesDoNotCrash) {
    EtwProvider etw;
    etw.Register();  // may or may not succeed

    const std::vector<EventType> types = {
        EventType::HELIX_STARTED,
        EventType::INTEGRITY_FAIL,
        EventType::PLUGIN_LOADED,
        EventType::POLICY_VIOLATION,
        EventType::HEALTH_STATE_CHANGED,
        EventType::TELEMETRY_SINK_FAULT,
        EventType::TRUST_CHAIN_BROKEN,
    };
    for (auto t : types) {
        auto ev = MakeEvent(t, DefaultSeverityFor(t));
        EXPECT_NO_THROW(etw.Write(ev));
    }
    etw.Unregister();
}

TEST_F(EtwProviderTest, HealthStateChangedUsesPayload) {
    EtwProvider etw;
    etw.Register();

    struct StatePayload { uint32_t prev; uint32_t next; };
    HelixEvent ev;
    ev.type      = EventType::HEALTH_STATE_CHANGED;
    ev.priority  = EventPriority::LOW;
    ev.severity  = HealthSeverity::WARNING;
    ev.sequenceId = 1;
    ev.timestamp  = std::chrono::system_clock::now();
    ev.SetPayload(StatePayload{
        static_cast<uint32_t>(HealthState::HEALTHY),
        static_cast<uint32_t>(HealthState::DEGRADED)});
    ev.SetDescription("state changed");

    EXPECT_NO_THROW(etw.Write(ev));
    etw.Unregister();
}

// ─────────────────────────────────────────────────────────────────────────────
// JsonLogger tests
// ─────────────────────────────────────────────────────────────────────────────
class JsonLoggerTest : public ::testing::Test {
protected:
    TempDir tmp_{"json"};
};

TEST_F(JsonLoggerTest, OpenAndCloseSucceeds) {
    JsonLogger logger(tmp_.str());
    EXPECT_TRUE(logger.Open());
    EXPECT_TRUE(logger.IsOpen());
    logger.Close();
    EXPECT_FALSE(logger.IsOpen());
}

TEST_F(JsonLoggerTest, OpenCreatesLogFile) {
    JsonLogger logger(tmp_.str());
    logger.Open();
    logger.Close();

    const fs::path logPath = fs::path(tmp_.str()) / "helix.log";
    EXPECT_TRUE(fs::exists(logPath));
}

TEST_F(JsonLoggerTest, WriteSingleEvent) {
    JsonLogger logger(tmp_.str());
    logger.Open();

    auto ev = MakeEvent(EventType::INTEGRITY_PASS, HealthSeverity::INFO,
                        "all clear");
    logger.Write(ev);
    logger.Flush();
    logger.Close();

    // Read the log file and check content.
    const fs::path logPath = fs::path(tmp_.str()) / "helix.log";
    std::ifstream f(logPath);
    ASSERT_TRUE(f.is_open());
    std::string line;
    ASSERT_TRUE(std::getline(f, line));

    EXPECT_NE(line.find("INTEGRITY_PASS"), std::string::npos);
    EXPECT_NE(line.find("\"seq\":42"),      std::string::npos);
    EXPECT_NE(line.find("all clear"),       std::string::npos);
    EXPECT_NE(line.find("INFO"),            std::string::npos);
    EXPECT_EQ(line.front(), '{');
    EXPECT_EQ(line.back(),  '}');  // trailing newline stripped by getline
}

TEST_F(JsonLoggerTest, RecordsWrittenCounterIncrements) {
    JsonLogger logger(tmp_.str());
    logger.Open();
    for (int i = 0; i < 10; ++i) {
        logger.Write(MakeEvent(EventType::INTEGRITY_PASS));
    }
    logger.Close();
    EXPECT_EQ(logger.RecordsWritten(), 10u);
}

TEST_F(JsonLoggerTest, WriteEscapesQuotesInDescription) {
    JsonLogger logger(tmp_.str());
    logger.Open();

    auto ev = MakeEvent(EventType::SUBSYSTEM_FAULT, HealthSeverity::CRITICAL,
                        R"(region "text" has \backslash)");
    logger.Write(ev);
    logger.Flush();
    logger.Close();

    const fs::path logPath = fs::path(tmp_.str()) / "helix.log";
    std::ifstream f(logPath);
    std::string line;
    ASSERT_TRUE(std::getline(f, line));

    // Quotes and backslash in the description must be escaped.
    EXPECT_NE(line.find("\\\"text\\\""),   std::string::npos);
    EXPECT_NE(line.find("\\\\backslash"),  std::string::npos);
}

TEST_F(JsonLoggerTest, WriteRawAppendsLine) {
    JsonLogger logger(tmp_.str());
    logger.Open();
    logger.WriteRaw("{\"raw\":true}\n");
    logger.Flush();
    logger.Close();

    const fs::path logPath = fs::path(tmp_.str()) / "helix.log";
    std::ifstream f(logPath);
    std::string line;
    ASSERT_TRUE(std::getline(f, line));
    EXPECT_EQ(line, "{\"raw\":true}");
}

TEST_F(JsonLoggerTest, RotationOnSizeThreshold) {
    JsonLogger logger(tmp_.str());
    // Set rotation threshold to 512 bytes — very small, triggers quickly.
    logger.SetMaxFileSizeBytes(512);
    logger.SetMaxRotatedFiles(4);
    logger.Open();

    // Write enough events to exceed 512 bytes.
    for (int i = 0; i < 20; ++i) {
        logger.Write(MakeEvent(EventType::INTEGRITY_PASS, HealthSeverity::INFO,
                               "rotation test event with padding padding pad"));
    }
    logger.Close();

    EXPECT_GE(logger.RotationCount(), 1u);

    // At least one rotated file should exist.
    int rotatedCount = 0;
    for (const auto& entry : fs::directory_iterator(tmp_.str())) {
        if (entry.path().filename().string().starts_with("helix_")) {
            ++rotatedCount;
        }
    }
    EXPECT_GE(rotatedCount, 1);
}

TEST_F(JsonLoggerTest, DoubleOpenIsIdempotent) {
    JsonLogger logger(tmp_.str());
    EXPECT_TRUE(logger.Open());
    EXPECT_TRUE(logger.Open());  // second Open must return true without error
    logger.Close();
}

TEST_F(JsonLoggerTest, WriteWhenClosedIsNoop) {
    JsonLogger logger(tmp_.str());
    // Not opened — Write must not crash.
    EXPECT_NO_THROW(
        logger.Write(MakeEvent(EventType::INTEGRITY_PASS)));
    EXPECT_EQ(logger.RecordsWritten(), 0u);
}

TEST_F(JsonLoggerTest, TimestampPresentInOutput) {
    JsonLogger logger(tmp_.str());
    logger.Open();
    logger.Write(MakeEvent(EventType::HELIX_STARTED, HealthSeverity::NOTICE));
    logger.Flush();
    logger.Close();

    std::ifstream f(fs::path(tmp_.str()) / "helix.log");
    std::string line;
    ASSERT_TRUE(std::getline(f, line));
    // ISO-8601 format: "ts":"20XX-
    EXPECT_NE(line.find("\"ts\":\"20"), std::string::npos);
}

TEST_F(JsonLoggerTest, PruneExcessRotatedFiles) {
    JsonLogger logger(tmp_.str());
    logger.SetMaxFileSizeBytes(256);  // very small
    logger.SetMaxRotatedFiles(2);     // keep only 2
    logger.Open();

    // Write enough to rotate several times.
    for (int i = 0; i < 80; ++i) {
        logger.Write(MakeEvent(EventType::INTEGRITY_PASS, HealthSeverity::INFO,
                               "pruning test event aaaaaaaaaaaaaaaaaaaaaa"));
    }
    logger.Close();

    // Count helix_*.log files — must be <= maxRotatedFiles.
    int count = 0;
    for (const auto& entry : fs::directory_iterator(tmp_.str())) {
        const auto name = entry.path().filename().string();
        if (name.starts_with("helix_") && name.ends_with(".log")) {
            ++count;
        }
    }
    EXPECT_LE(count, 2);
}

// ─────────────────────────────────────────────────────────────────────────────
// SiemForwarder tests
// ─────────────────────────────────────────────────────────────────────────────
class SiemForwarderTest : public ::testing::Test {};

TEST_F(SiemForwarderTest, NoneProtocolOpenSucceeds) {
    SiemForwarder fwd;
    SubsystemConfig cfg;
    cfg.Set("siem_protocol", "none");
    EXPECT_TRUE(fwd.Open(cfg));
    EXPECT_TRUE(fwd.IsOpen());
    fwd.Close();
}

TEST_F(SiemForwarderTest, NoneProtocolForwardIsNoop) {
    SiemForwarder fwd;
    SubsystemConfig cfg;
    cfg.Set("siem_protocol", "none");
    fwd.Open(cfg);

    auto ev = MakeEvent(EventType::INTEGRITY_FAIL, HealthSeverity::ALERT);
    EXPECT_NO_THROW(fwd.Forward(ev));
    EXPECT_EQ(fwd.EventsForwarded(), 0u);
    EXPECT_EQ(fwd.DroppedEvents(),   0u);
    fwd.Close();
}

TEST_F(SiemForwarderTest, SeverityFilterDropsBelowMinimum) {
    // UDP to a non-listening port — sends will fail, but the severity
    // filter is checked before attempting to send.
    SiemForwarder fwd;
    SubsystemConfig cfg;
    cfg.Set("siem_protocol",  "udp_syslog");
    cfg.Set("siem_host",      "127.0.0.1");
    cfg.Set("siem_port",      uint64_t{59999});
    cfg.Set("min_severity",   uint64_t{3});  // ALERT and above only
    fwd.Open(cfg);

    // INFO (severity 0) — below minimum — should be filtered silently.
    auto infoEv = MakeEvent(EventType::INTEGRITY_PASS, HealthSeverity::INFO);
    fwd.Forward(infoEv);
    EXPECT_EQ(fwd.DroppedEvents(), 0u);  // filtered, not dropped
    EXPECT_EQ(fwd.EventsForwarded(), 0u);

    fwd.Close();
}

TEST_F(SiemForwarderTest, BufferOverflowIncrementsDroppedCounter) {
    // Use TCP to a host that refuses connections.  Events go to the buffer.
    // Overflow the buffer and verify droppedEvents increments.
    SiemForwarder fwd;
    SubsystemConfig cfg;
    cfg.Set("siem_protocol", "tcp_syslog");
    cfg.Set("siem_host",     "192.0.2.1");   // TEST-NET — won't connect
    cfg.Set("siem_port",     uint64_t{514});
    cfg.Set("min_severity",  uint64_t{0});   // all severities
    fwd.Open(cfg);

    // Push kBufferCapacity + 10 events — first kBufferCapacity land in buffer,
    // next 10 overflow and increment droppedEvents.
    const size_t total = SiemForwarder::kBufferCapacity + 10;
    auto ev = MakeEvent(EventType::INTEGRITY_FAIL, HealthSeverity::ALERT);
    for (size_t i = 0; i < total; ++i) {
        fwd.Forward(ev);
    }

    EXPECT_GE(fwd.DroppedEvents(), 1u);
    fwd.Close();
}

TEST_F(SiemForwarderTest, CloseBeforeOpenIsNoop) {
    SiemForwarder fwd;
    EXPECT_NO_THROW(fwd.Close());
}

TEST_F(SiemForwarderTest, ForwardBeforeOpenIsNoop) {
    SiemForwarder fwd;
    auto ev = MakeEvent(EventType::INTEGRITY_FAIL);
    EXPECT_NO_THROW(fwd.Forward(ev));
    EXPECT_EQ(fwd.EventsForwarded(), 0u);
}

// ─────────────────────────────────────────────────────────────────────────────
// TelemetryMonitor tests
// ─────────────────────────────────────────────────────────────────────────────
class TelemetryMonitorTest : public ::testing::Test {
protected:
    EventBus         bus_;
    TempDir          tmp_{"tm"};

    void SetUp() override {
        bus_.Initialize();
    }
    void TearDown() override {
        bus_.Shutdown();
    }

    SubsystemConfig MakeConfig() {
        SubsystemConfig cfg;
        cfg.Set("etw_enabled",   false);          // ETW off in unit tests
        cfg.Set("json_enabled",  true);
        cfg.Set("siem_enabled",  false);          // SIEM off in unit tests
        cfg.Set("log_directory", tmp_.str());
        cfg.Set("max_log_size_mb", uint64_t{64});
        cfg.Set("max_log_files",   uint64_t{4});
        return cfg;
    }
};

TEST_F(TelemetryMonitorTest, GetNameReturnsCorrectString) {
    TelemetryMonitor tm(bus_);
    EXPECT_EQ(tm.GetName(), "TelemetryMonitor");
}

TEST_F(TelemetryMonitorTest, HandlerNameReturnsCorrectString) {
    TelemetryMonitor tm(bus_);
    EXPECT_STREQ(tm.HandlerName(), "TelemetryMonitor");
}

TEST_F(TelemetryMonitorTest, SubscribedTypesIsEmpty_CatchAll) {
    TelemetryMonitor tm(bus_);
    EXPECT_TRUE(tm.SubscribedTypes().empty());
}

TEST_F(TelemetryMonitorTest, InitialStateIsUninitialized) {
    TelemetryMonitor tm(bus_);
    EXPECT_EQ(tm.GetState(), SubsystemState::UNINITIALIZED);
}

TEST_F(TelemetryMonitorTest, InitializeSucceeds) {
    TelemetryMonitor tm(bus_);
    EXPECT_EQ(tm.Initialize(MakeConfig()), HelixResult::OK);
    EXPECT_EQ(tm.GetState(), SubsystemState::INITIALIZED);
    tm.Stop();
    tm.Shutdown();
}

TEST_F(TelemetryMonitorTest, DoubleInitializeReturnsAlreadyRunning) {
    TelemetryMonitor tm(bus_);
    tm.Initialize(MakeConfig());
    EXPECT_EQ(tm.Initialize(MakeConfig()), HelixResult::ALREADY_RUNNING);
    tm.Stop();
    tm.Shutdown();
}

TEST_F(TelemetryMonitorTest, StartBeforeInitReturnsNotInitialized) {
    TelemetryMonitor tm(bus_);
    EXPECT_EQ(tm.Start(), HelixResult::NOT_INITIALIZED);
}

TEST_F(TelemetryMonitorTest, StartTransitionsToRunning) {
    TelemetryMonitor tm(bus_);
    tm.Initialize(MakeConfig());
    EXPECT_EQ(tm.Start(), HelixResult::OK);
    EXPECT_EQ(tm.GetState(), SubsystemState::RUNNING);
    tm.Stop();
    tm.Shutdown();
}

TEST_F(TelemetryMonitorTest, StopTransitionsToStopped) {
    TelemetryMonitor tm(bus_);
    tm.Initialize(MakeConfig());
    tm.Start();
    tm.Stop();
    EXPECT_EQ(tm.GetState(), SubsystemState::STOPPED);
    tm.Shutdown();
}

TEST_F(TelemetryMonitorTest, GetHealthIsHealthyWhenRunning) {
    TelemetryMonitor tm(bus_);
    tm.Initialize(MakeConfig());
    tm.Start();
    EXPECT_EQ(tm.GetHealth(), HealthState::HEALTHY);
    tm.Stop();
    tm.Shutdown();
}

TEST_F(TelemetryMonitorTest, OnEventEnqueuesAndIoThreadWritesToLog) {
    TelemetryMonitor tm(bus_);
    tm.Initialize(MakeConfig());
    tm.Start();

    // Post 5 events directly through OnEvent (as the EventBus would).
    for (int i = 0; i < 5; ++i) {
        auto ev = MakeEvent(EventType::INTEGRITY_PASS,
                            HealthSeverity::INFO,
                            "io thread delivery test");
        tm.OnEvent(ev);
    }

    // Give the I/O thread time to process.
    std::this_thread::sleep_for(50ms);

    tm.Stop();
    tm.Shutdown();

    // Verify JSON log has records.
    const fs::path logPath = fs::path(tmp_.str()) / "helix.log";
    ASSERT_TRUE(fs::exists(logPath));
    EXPECT_GT(fs::file_size(logPath), 0u);

    // Count lines = records.
    std::ifstream f(logPath);
    int lines = 0;
    std::string line;
    while (std::getline(f, line)) { if (!line.empty()) ++lines; }
    EXPECT_EQ(lines, 5);
}

TEST_F(TelemetryMonitorTest, EventBusIntegration_CatchAllReceivesEvents) {
    TelemetryMonitor tm(bus_);
    tm.Initialize(MakeConfig());
    tm.Start();

    // Post events via EventBus — TelemetryMonitor is registered as catch-all.
    bus_.Post(MakeEvent(EventType::INTEGRITY_FAIL,  HealthSeverity::ALERT));
    bus_.Post(MakeEvent(EventType::HELIX_STARTED,   HealthSeverity::NOTICE));
    bus_.Post(MakeEvent(EventType::POLICY_VIOLATION, HealthSeverity::ALERT));
    bus_.Drain();

    std::this_thread::sleep_for(50ms);

    tm.Stop();
    tm.Shutdown();

    const fs::path logPath = fs::path(tmp_.str()) / "helix.log";
    ASSERT_TRUE(fs::exists(logPath));
    std::ifstream f(logPath);
    int lines = 0;
    std::string line;
    while (std::getline(f, line)) { if (!line.empty()) ++lines; }
    EXPECT_EQ(lines, 3);
}

TEST_F(TelemetryMonitorTest, FlushWritesPendingEventsToLog) {
    TelemetryMonitor tm(bus_);
    tm.Initialize(MakeConfig());
    tm.Start();

    // Enqueue 10 events then Flush immediately.
    for (int i = 0; i < 10; ++i) {
        tm.OnEvent(MakeEvent(EventType::INTEGRITY_PASS));
    }
    tm.Flush();   // must drain synchronously

    // After Flush, log should have all 10 records.
    const fs::path logPath = fs::path(tmp_.str()) / "helix.log";
    std::ifstream f(logPath);
    int lines = 0;
    std::string line;
    while (std::getline(f, line)) { if (!line.empty()) ++lines; }
    EXPECT_EQ(lines, 10);

    tm.Stop();
    tm.Shutdown();
}

TEST_F(TelemetryMonitorTest, QueueOverflowIncrementsDroppedCounter) {
    // Disable the I/O thread from draining by stopping immediately after
    // start, before events are enqueued.
    TelemetryMonitor tm(bus_);
    tm.Initialize(MakeConfig());
    tm.Start();
    tm.Stop();  // I/O thread is gone — queue won't drain

    // Fill the I/O queue to capacity + overflow.
    const size_t overflow = TelemetryMonitor::kIoQueueCapacity + 100;
    auto ev = MakeEvent(EventType::INTEGRITY_PASS);
    for (size_t i = 0; i < overflow; ++i) {
        tm.OnEvent(ev);
    }

    EXPECT_GE(tm.EventsDropped(), 1u);
    EXPECT_GE(tm.EventsQueued(),  TelemetryMonitor::kIoQueueCapacity);

    tm.Shutdown();
}

TEST_F(TelemetryMonitorTest, AllSinksDisabledStillCompletesLifecycle) {
    TelemetryMonitor tm(bus_);
    SubsystemConfig cfg;
    cfg.Set("etw_enabled",  false);
    cfg.Set("json_enabled", false);
    cfg.Set("siem_enabled", false);
    EXPECT_EQ(tm.Initialize(cfg), HelixResult::OK);
    EXPECT_EQ(tm.Start(),         HelixResult::OK);
    tm.OnEvent(MakeEvent(EventType::INTEGRITY_PASS));
    std::this_thread::sleep_for(20ms);
    tm.Flush();
    tm.Stop();
    tm.Shutdown();
    EXPECT_EQ(tm.GetState(), SubsystemState::UNINITIALIZED);
}

TEST_F(TelemetryMonitorTest, ShutdownUnregistersFromEventBus) {
    TelemetryMonitor tm(bus_);
    tm.Initialize(MakeConfig());
    const size_t beforeStart = bus_.HandlerCount();
    tm.Start();
    const size_t duringRun   = bus_.HandlerCount();
    tm.Stop();
    tm.Shutdown();
    const size_t afterShutdown = bus_.HandlerCount();

    // During run, TelemetryMonitor is registered (duringRun > beforeStart).
    EXPECT_GT(duringRun, beforeStart);
    // After shutdown, it is unregistered.
    EXPECT_EQ(afterShutdown, beforeStart);
}

TEST_F(TelemetryMonitorTest, JsonLogContainsAllRequiredFields) {
    TelemetryMonitor tm(bus_);
    tm.Initialize(MakeConfig());
    tm.Start();

    auto ev = MakeEvent(EventType::INTEGRITY_FAIL, HealthSeverity::ALERT,
                        "section .text tampered");
    tm.OnEvent(ev);
    std::this_thread::sleep_for(50ms);
    tm.Flush();
    tm.Stop();
    tm.Shutdown();

    const fs::path logPath = fs::path(tmp_.str()) / "helix.log";
    std::ifstream f(logPath);
    std::string line;
    ASSERT_TRUE(std::getline(f, line));

    // All six required fields must be present.
    EXPECT_NE(line.find("\"ts\""),       std::string::npos) << line;
    EXPECT_NE(line.find("\"seq\""),      std::string::npos) << line;
    EXPECT_NE(line.find("\"type\""),     std::string::npos) << line;
    EXPECT_NE(line.find("\"priority\""), std::string::npos) << line;
    EXPECT_NE(line.find("\"severity\""), std::string::npos) << line;
    EXPECT_NE(line.find("\"desc\""),     std::string::npos) << line;

    // Correct values.
    EXPECT_NE(line.find("INTEGRITY_FAIL"), std::string::npos) << line;
    EXPECT_NE(line.find("ALERT"),          std::string::npos) << line;
    EXPECT_NE(line.find("section .text tampered"), std::string::npos) << line;
}

// ─────────────────────────────────────────────────────────────────────────────
// Test entry point
// ─────────────────────────────────────────────────────────────────────────────
int main(int argc, char** argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
