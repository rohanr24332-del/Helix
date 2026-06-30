// src/telemetry/JsonLogger.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// JsonLogger — asynchronous structured JSON log file writer.
//
// Design:
//   JsonLogger receives HelixEvents on the I/O thread (called from
//   TelemetryMonitor's async queue consumer) and appends one JSON object
//   per line to a rotating log file.  No JSON library dependency — the
//   record structure is fixed and hand-formatted with snprintf.
//
//   Output format (one record per line, UTF-8, LF terminated):
//   {
//     "ts":"2025-01-01T00:00:00.123Z",
//     "seq":42,
//     "type":"INTEGRITY_FAIL",
//     "priority":"HIGH",
//     "severity":"ALERT",
//     "desc":"Memory region 0x7FF000 tampered"
//   }
//
//   File rotation:
//     When the current log file exceeds maxFileSizeBytes, it is closed and
//     renamed to helix_<timestamp>.log.  A new helix.log is opened.
//     Up to maxRotatedFiles rotated logs are retained; older ones are deleted.
//
//   Thread safety:
//     All public methods except the constructor may be called from the
//     I/O thread.  Open() / Close() are called from the orchestration thread
//     during ISubsystem::Initialize / Shutdown — they acquire a mutex.
//     Write() is called only from the I/O thread; no lock is taken there
//     (single writer by design).
//
//   Flush:
//     Flush() forces an OS-level file flush.  Called by TelemetryMonitor
//     on graceful shutdown to ensure in-flight log records are durable.
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include "helix/core/HelixFwd.hpp"
#include "helix/events/HelixEvent.hpp"

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

namespace helix::telemetry {

// ─────────────────────────────────────────────────────────────────────────────
// JsonLogger
// ─────────────────────────────────────────────────────────────────────────────
class JsonLogger {
public:
    // Default rotation thresholds.
    static constexpr uint64_t kDefaultMaxFileSizeBytes = 64ULL * 1024 * 1024;  // 64 MiB
    static constexpr uint32_t kDefaultMaxRotatedFiles  = 8;

    explicit JsonLogger(std::string logDirectory);
    ~JsonLogger();

    // Non-copyable, non-movable.
    JsonLogger(const JsonLogger&)            = delete;
    JsonLogger& operator=(const JsonLogger&) = delete;

    // ── Lifecycle ─────────────────────────────────────────────────────────────

    /// Open the log file.  Creates logDirectory_ if it does not exist.
    /// Called from the orchestration thread during TelemetryMonitor::Initialize.
    [[nodiscard]] bool Open() noexcept;

    /// Flush and close the log file.
    /// Called from TelemetryMonitor::Shutdown.
    void Close() noexcept;

    [[nodiscard]] bool IsOpen() const noexcept {
        return fileHandle_ != INVALID_HANDLE_VALUE;
    }

    // ── Writing (called from I/O thread only) ─────────────────────────────────

    /// Format event as a single-line JSON object and append to the log file.
    /// Performs rotation check after each write.
    void Write(const events::HelixEvent& event) noexcept;

    /// Write a raw UTF-8 line to the log (for diagnostic annotations).
    void WriteRaw(std::string_view line) noexcept;

    /// Force OS-level flush of buffered writes to disk.
    void Flush() noexcept;

    // ── Configuration ─────────────────────────────────────────────────────────

    void SetMaxFileSizeBytes(uint64_t bytes) noexcept {
        maxFileSizeBytes_ = bytes;
    }
    void SetMaxRotatedFiles(uint32_t count) noexcept {
        maxRotatedFiles_ = count;
    }

    // ── Statistics ────────────────────────────────────────────────────────────

    [[nodiscard]] uint64_t RecordsWritten() const noexcept {
        return recordsWritten_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t RotationCount() const noexcept {
        return rotationCount_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t WriteErrors() const noexcept {
        return writeErrors_.load(std::memory_order_relaxed);
    }

private:
    // Format a HelixEvent into a JSON line (result fits in a stack buffer).
    static int FormatEventJson(char* buf, int bufLen,
                               const events::HelixEvent& ev) noexcept;

    // Format timestamp from system_clock::time_point → ISO-8601 string.
    static void FormatTimestamp(char* out, size_t outLen,
                                std::chrono::system_clock::time_point tp) noexcept;

    // Append raw bytes to the current log file.
    void AppendBytes(const char* data, DWORD len) noexcept;

    // Check size and rotate if needed.
    void MaybeRotate() noexcept;

    // Rotate: close current file, rename to timestamped archive, open new.
    void Rotate() noexcept;

    // Delete oldest rotated files beyond maxRotatedFiles_.
    void PruneOldLogs() noexcept;

    // Build the path to the active log file.
    [[nodiscard]] std::string ActiveLogPath() const;

    // ── Configuration ─────────────────────────────────────────────────────────
    std::string  logDirectory_;
    uint64_t     maxFileSizeBytes_{kDefaultMaxFileSizeBytes};
    uint32_t     maxRotatedFiles_ {kDefaultMaxRotatedFiles};

    // ── File handle (owned by I/O thread after Open()) ────────────────────────
    HANDLE  fileHandle_{INVALID_HANDLE_VALUE};
    uint64_t currentFileBytes_{0};

    // ── Mutex guards Open() / Close() called from orchestration thread ─────────
    std::mutex openCloseMutex_;

    // ── Metrics ───────────────────────────────────────────────────────────────
    std::atomic<uint64_t> recordsWritten_{0};
    std::atomic<uint64_t> rotationCount_ {0};
    std::atomic<uint64_t> writeErrors_   {0};
};

} // namespace helix::telemetry
