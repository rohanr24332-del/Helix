// src/telemetry/JsonLogger.cpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// JsonLogger implementation.
// ─────────────────────────────────────────────────────────────────────────────
#include "JsonLogger.hpp"

#include "helix/events/EventTypes.hpp"
#include "helix/core/HelixFwd.hpp"

#include <cstdio>
#include <cstring>
#include <ctime>
#include <algorithm>
#include <vector>
#include <string>

#include <Shlwapi.h>    // PathCombineA
#pragma comment(lib, "Shlwapi.lib")

namespace helix::telemetry {

using namespace helix::events;

// ─────────────────────────────────────────────────────────────────────────────
// Construction / destruction
// ─────────────────────────────────────────────────────────────────────────────
JsonLogger::JsonLogger(std::string logDirectory)
    : logDirectory_(std::move(logDirectory))
{}

JsonLogger::~JsonLogger() {
    Close();
}

// ─────────────────────────────────────────────────────────────────────────────
// Open
// ─────────────────────────────────────────────────────────────────────────────
bool JsonLogger::Open() noexcept {
    std::lock_guard lock(openCloseMutex_);
    if (fileHandle_ != INVALID_HANDLE_VALUE) return true;

    // Create the log directory if it doesn't exist.
    if (!logDirectory_.empty()) {
        ::CreateDirectoryA(logDirectory_.c_str(), nullptr);
        // Ignore ERROR_ALREADY_EXISTS — that's fine.
    }

    const std::string path = ActiveLogPath();

    // Open for append, shared read, create-if-missing.
    fileHandle_ = ::CreateFileA(
        path.c_str(),
        FILE_APPEND_DATA,
        FILE_SHARE_READ,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
        nullptr);

    if (fileHandle_ == INVALID_HANDLE_VALUE) {
        return false;
    }

    // Get existing file size for rotation tracking.
    LARGE_INTEGER sz{};
    if (::GetFileSizeEx(fileHandle_, &sz)) {
        currentFileBytes_ = static_cast<uint64_t>(sz.QuadPart);
    }

    return true;
}

// ─────────────────────────────────────────────────────────────────────────────
// Close
// ─────────────────────────────────────────────────────────────────────────────
void JsonLogger::Close() noexcept {
    std::lock_guard lock(openCloseMutex_);
    if (fileHandle_ != INVALID_HANDLE_VALUE) {
        ::FlushFileBuffers(fileHandle_);
        ::CloseHandle(fileHandle_);
        fileHandle_ = INVALID_HANDLE_VALUE;
        currentFileBytes_ = 0;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Flush
// ─────────────────────────────────────────────────────────────────────────────
void JsonLogger::Flush() noexcept {
    if (fileHandle_ != INVALID_HANDLE_VALUE) {
        ::FlushFileBuffers(fileHandle_);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Write (I/O thread)
// ─────────────────────────────────────────────────────────────────────────────
void JsonLogger::Write(const events::HelixEvent& event) noexcept {
    if (fileHandle_ == INVALID_HANDLE_VALUE) return;

    // Format into a stack buffer: max record size = ~700 bytes.
    char buf[1024];
    const int len = FormatEventJson(buf, static_cast<int>(sizeof(buf)), event);
    if (len <= 0) return;

    AppendBytes(buf, static_cast<DWORD>(len));
    if (len > 0) {
        recordsWritten_.fetch_add(1u, std::memory_order_relaxed);
        MaybeRotate();
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// WriteRaw (I/O thread)
// ─────────────────────────────────────────────────────────────────────────────
void JsonLogger::WriteRaw(std::string_view line) noexcept {
    if (fileHandle_ == INVALID_HANDLE_VALUE || line.empty()) return;
    AppendBytes(line.data(), static_cast<DWORD>(line.size()));
    // Ensure the line ends with a newline.
    if (line.back() != '\n') {
        const char nl = '\n';
        AppendBytes(&nl, 1);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// FormatTimestamp
// ─────────────────────────────────────────────────────────────────────────────
void JsonLogger::FormatTimestamp(
    char* out, size_t outLen,
    std::chrono::system_clock::time_point tp) noexcept
{
    using namespace std::chrono;
    const auto tt = system_clock::to_time_t(tp);
    const auto ms = duration_cast<milliseconds>(tp.time_since_epoch()) % 1000;

    struct tm utc{};
#if defined(_WIN32)
    ::gmtime_s(&utc, &tt);
#else
    ::gmtime_r(&tt, &utc);
#endif
    std::snprintf(out, outLen,
        "%04d-%02d-%02dT%02d:%02d:%02d.%03lldZ",
        utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday,
        utc.tm_hour, utc.tm_min, utc.tm_sec,
        static_cast<long long>(ms.count()));
}

// ─────────────────────────────────────────────────────────────────────────────
// FormatEventJson — hand-rolled JSON, no external library.
//
// Output format (single line, LF-terminated):
// {"ts":"...","seq":N,"type":"NAME","priority":"P","severity":"S","desc":"..."}
// ─────────────────────────────────────────────────────────────────────────────
int JsonLogger::FormatEventJson(char* buf, int bufLen,
                                 const events::HelixEvent& ev) noexcept {
    // Timestamp string.
    char ts[32];
    FormatTimestamp(ts, sizeof(ts), ev.timestamp);

    // String fields from the enum helpers.
    const std::string_view typeName = EventTypeToString(ev.type);
    const std::string_view priName  = EventPriorityToString(ev.priority);
    const std::string_view sevName  = HealthSeverityToString(ev.severity);

    // Description — escape the minimum necessary for valid JSON.
    // Characters that require escaping: \ " control chars (0x00–0x1F).
    const std::string_view rawDesc = ev.GetDescription();
    char escapedDesc[events::kEventDescriptionCapacity * 2 + 2];
    {
        int out = 0;
        for (char c : rawDesc) {
            if (out >= static_cast<int>(sizeof(escapedDesc)) - 4) break;
            if (c == '"' || c == '\\') {
                escapedDesc[out++] = '\\';
                escapedDesc[out++] = c;
            } else if (static_cast<unsigned char>(c) < 0x20u) {
                // Escape control chars as \uXXXX.
                out += std::snprintf(escapedDesc + out,
                                     sizeof(escapedDesc) - static_cast<size_t>(out),
                                     "\\u%04X",
                                     static_cast<unsigned char>(c));
            } else {
                escapedDesc[out++] = c;
            }
        }
        escapedDesc[out] = '\0';
    }

    const int written = std::snprintf(buf, static_cast<size_t>(bufLen),
        "{\"ts\":\"%s\",\"seq\":%llu,"
        "\"type\":\"%.*s\","
        "\"priority\":\"%.*s\","
        "\"severity\":\"%.*s\","
        "\"desc\":\"%s\"}\n",
        ts,
        static_cast<unsigned long long>(ev.sequenceId),
        static_cast<int>(typeName.size()), typeName.data(),
        static_cast<int>(priName.size()),  priName.data(),
        static_cast<int>(sevName.size()),  sevName.data(),
        escapedDesc);

    return (written > 0 && written < bufLen) ? written : -1;
}

// ─────────────────────────────────────────────────────────────────────────────
// AppendBytes
// ─────────────────────────────────────────────────────────────────────────────
void JsonLogger::AppendBytes(const char* data, DWORD len) noexcept {
    if (len == 0) return;
    DWORD written = 0;
    if (!::WriteFile(fileHandle_, data, len, &written, nullptr) ||
        written != len)
    {
        writeErrors_.fetch_add(1u, std::memory_order_relaxed);
        return;
    }
    currentFileBytes_ += written;
}

// ─────────────────────────────────────────────────────────────────────────────
// MaybeRotate
// ─────────────────────────────────────────────────────────────────────────────
void JsonLogger::MaybeRotate() noexcept {
    if (currentFileBytes_ >= maxFileSizeBytes_) {
        Rotate();
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Rotate
// ─────────────────────────────────────────────────────────────────────────────
void JsonLogger::Rotate() noexcept {
    if (fileHandle_ == INVALID_HANDLE_VALUE) return;

    ::FlushFileBuffers(fileHandle_);
    ::CloseHandle(fileHandle_);
    fileHandle_ = INVALID_HANDLE_VALUE;
    currentFileBytes_ = 0;

    // Rename helix.log → helix_YYYYMMDD_HHMMSS.log.
    const std::string activePath = ActiveLogPath();
    SYSTEMTIME st{};
    ::GetSystemTime(&st);

    char archiveName[64];
    std::snprintf(archiveName, sizeof(archiveName),
        "helix_%04u%02u%02u_%02u%02u%02u.log",
        st.wYear, st.wMonth, st.wDay,
        st.wHour, st.wMinute, st.wSecond);

    std::string archivePath = logDirectory_;
    if (!archivePath.empty() && archivePath.back() != '\\') {
        archivePath += '\\';
    }
    archivePath += archiveName;

    ::MoveFileA(activePath.c_str(), archivePath.c_str());
    rotationCount_.fetch_add(1u, std::memory_order_relaxed);

    // Prune old logs.
    PruneOldLogs();

    // Re-open active log.
    fileHandle_ = ::CreateFileA(
        activePath.c_str(),
        FILE_APPEND_DATA,
        FILE_SHARE_READ,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
        nullptr);
}

// ─────────────────────────────────────────────────────────────────────────────
// PruneOldLogs
// ─────────────────────────────────────────────────────────────────────────────
void JsonLogger::PruneOldLogs() noexcept {
    // Enumerate helix_*.log files in the log directory.
    std::string pattern = logDirectory_;
    if (!pattern.empty() && pattern.back() != '\\') pattern += '\\';
    pattern += "helix_*.log";

    std::vector<std::pair<FILETIME, std::string>> files;

    WIN32_FIND_DATAA fd{};
    HANDLE hFind = ::FindFirstFileA(pattern.c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE) return;

    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        std::string fullPath = logDirectory_;
        if (!fullPath.empty() && fullPath.back() != '\\') fullPath += '\\';
        fullPath += fd.cFileName;
        files.emplace_back(fd.ftLastWriteTime, std::move(fullPath));
    } while (::FindNextFileA(hFind, &fd));
    ::FindClose(hFind);

    if (files.size() <= static_cast<size_t>(maxRotatedFiles_)) return;

    // Sort by write time ascending (oldest first).
    std::sort(files.begin(), files.end(),
        [](const auto& a, const auto& b) {
            return ::CompareFileTime(&a.first, &b.first) < 0;
        });

    const size_t toDelete = files.size() - maxRotatedFiles_;
    for (size_t i = 0; i < toDelete; ++i) {
        ::DeleteFileA(files[i].second.c_str());
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// ActiveLogPath
// ─────────────────────────────────────────────────────────────────────────────
std::string JsonLogger::ActiveLogPath() const {
    std::string path = logDirectory_;
    if (!path.empty() && path.back() != '\\') path += '\\';
    path += "helix.log";
    return path;
}

} // namespace helix::telemetry
