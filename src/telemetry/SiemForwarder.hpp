// src/telemetry/SiemForwarder.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// SiemForwarder — asynchronous SIEM event forwarding.
//
// Design:
//   SiemForwarder forwards HelixEvents to one or more external SIEM sinks.
//   It is called from the TelemetryMonitor I/O thread — all sends are
//   non-blocking with respect to the orchestration thread.
//
//   Supported transport protocols (configured via SubsystemConfig):
//     "tcp_syslog"  — RFC 5424 syslog over TCP, configurable host:port.
//     "udp_syslog"  — RFC 5424 syslog over UDP, configurable host:port.
//     "http_json"   — JSON POST to an HTTP/HTTPS endpoint.
//                     Uses WinINet for HTTPS (system certificate store).
//     "none"        — disabled; no forwarding (default).
//
//   Severity mapping (RFC 5424 Priority = Facility*8 + Severity):
//     Facility = 13 (log audit).
//     Helix INFO     → syslog severity 7 (Debug)
//     Helix NOTICE   → syslog severity 5 (Notice)
//     Helix WARNING  → syslog severity 4 (Warning)
//     Helix ALERT    → syslog severity 1 (Alert)
//     Helix CRITICAL → syslog severity 0 (Emergency)
//
//   Filtering:
//     By default only events with severity >= NOTICE are forwarded.
//     Configurable via "min_severity" key (0-4).
//
//   Resilience:
//     On TCP connect failure the forwarder retries with exponential back-off
//     (max 30 s).  While retrying, events are buffered in a bounded ring
//     (capacity 512 events).  When the buffer overflows, oldest events are
//     dropped and TELEMETRY_SINK_FAULT is recorded internally.
//     HTTP failures retry once per batch without backoff (fire-and-forget).
//
// Thread safety:
//   Open() / Close() — orchestration thread.
//   Forward() — I/O thread only (single writer).
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include "helix/core/HelixFwd.hpp"
#include "helix/core/SubsystemConfig.hpp"
#include "helix/events/HelixEvent.hpp"
#include "helix/util/LockFreeQueue.hpp"

#include <atomic>
#include <cstdint>
#include <string>
#include <string_view>
#include <thread>
#include <mutex>

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <WinSock2.h>
#include <WS2tcpip.h>

namespace helix::telemetry {

// ─────────────────────────────────────────────────────────────────────────────
// SiemProtocol — the selected forwarding transport.
// ─────────────────────────────────────────────────────────────────────────────
enum class SiemProtocol {
    NONE,
    TCP_SYSLOG,
    UDP_SYSLOG,
    HTTP_JSON,
};

// ─────────────────────────────────────────────────────────────────────────────
// SiemForwarder
// ─────────────────────────────────────────────────────────────────────────────
class SiemForwarder {
public:
    // Ring buffer capacity for events queued while the SIEM is unreachable.
    static constexpr size_t kBufferCapacity = 512;

    SiemForwarder();
    ~SiemForwarder();

    // Non-copyable, non-movable.
    SiemForwarder(const SiemForwarder&)            = delete;
    SiemForwarder& operator=(const SiemForwarder&) = delete;

    // ── Lifecycle ─────────────────────────────────────────────────────────────

    /// Parse configuration and connect to the SIEM endpoint.
    /// Keys consumed from SubsystemConfig:
    ///   "siem_protocol"    — "tcp_syslog" | "udp_syslog" | "http_json" | "none"
    ///   "siem_host"        — hostname or IP address
    ///   "siem_port"        — port number (string)
    ///   "siem_url"         — full URL for http_json
    ///   "min_severity"     — 0-4 (maps to HealthSeverity; default 1 = NOTICE)
    ///   "hostname"         — local hostname reported in syslog header
    [[nodiscard]] bool Open(const helix::core::SubsystemConfig& cfg) noexcept;

    /// Flush the send queue and disconnect.
    void Close() noexcept;

    [[nodiscard]] bool IsOpen() const noexcept { return isOpen_.load(); }

    // ── Forwarding (I/O thread) ───────────────────────────────────────────────

    /// Forward event to the SIEM sink.
    /// If the connection is not currently available, buffers the event.
    /// Drops the event (and increments droppedEvents_) if the buffer is full.
    void Forward(const events::HelixEvent& event) noexcept;

    // ── Statistics ────────────────────────────────────────────────────────────

    [[nodiscard]] uint64_t EventsForwarded() const noexcept {
        return eventsForwarded_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t DroppedEvents() const noexcept {
        return droppedEvents_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t SendErrors() const noexcept {
        return sendErrors_.load(std::memory_order_relaxed);
    }

private:
    // Format a HelixEvent into an RFC 5424 syslog message.
    int FormatSyslog(char* buf, int bufLen,
                     const events::HelixEvent& ev) noexcept;

    // Format a HelixEvent as a compact JSON string for HTTP forwarding.
    int FormatHttpJson(char* buf, int bufLen,
                       const events::HelixEvent& ev) noexcept;

    // Map HealthSeverity → RFC 5424 severity value.
    static int SeverityToSyslogLevel(HealthSeverity sev) noexcept;

    // Connect/reconnect socket (TCP) or initialise addr for UDP.
    [[nodiscard]] bool Connect() noexcept;
    void Disconnect() noexcept;

    // Send a pre-formatted message via the selected transport.
    bool SendBytes(const char* data, int len) noexcept;

    // HTTP POST via WinINet (http_json mode).
    bool HttpPost(const char* body, int bodyLen) noexcept;

    // ── Configuration ─────────────────────────────────────────────────────────
    SiemProtocol protocol_     {SiemProtocol::NONE};
    std::string  host_;
    uint16_t     port_         {514};
    std::string  httpUrl_;
    std::string  localHostname_;
    HealthSeverity minSeverity_{HealthSeverity::NOTICE};

    // ── Socket state ──────────────────────────────────────────────────────────
    SOCKET       sock_         {INVALID_SOCKET};
    sockaddr_in  udpAddr_      {};
    bool         wsaStarted_   {false};

    // ── State flags ───────────────────────────────────────────────────────────
    std::atomic<bool> isOpen_  {false};

    // ── Retry / back-off for TCP ──────────────────────────────────────────────
    std::chrono::steady_clock::time_point nextRetry_{};
    std::chrono::milliseconds             retryInterval_{1000};
    static constexpr std::chrono::milliseconds kMaxRetryInterval{30000};

    // ── Overflow buffer (for when SIEM is temporarily unreachable) ─────────────
    using EventBuffer = util::LockFreeQueue<events::HelixEvent, kBufferCapacity>;
    EventBuffer buffer_;

    // ── Metrics ───────────────────────────────────────────────────────────────
    std::atomic<uint64_t> eventsForwarded_{0};
    std::atomic<uint64_t> droppedEvents_  {0};
    std::atomic<uint64_t> sendErrors_     {0};
};

} // namespace helix::telemetry
