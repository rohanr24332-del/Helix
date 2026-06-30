// src/telemetry/SiemForwarder.cpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// SiemForwarder implementation.
// ─────────────────────────────────────────────────────────────────────────────
#include "SiemForwarder.hpp"

#include "helix/events/EventTypes.hpp"
#include "helix/core/HelixFwd.hpp"

#include <cstdio>
#include <cstring>
#include <ctime>
#include <chrono>
#include <algorithm>

#pragma comment(lib, "Ws2_32.lib")

// WinINet for HTTP POST.
#include <wininet.h>
#pragma comment(lib, "Wininet.lib")

namespace helix::telemetry {

using namespace helix::events;
using Clock = std::chrono::steady_clock;

// ─────────────────────────────────────────────────────────────────────────────
// Construction / destruction
// ─────────────────────────────────────────────────────────────────────────────
SiemForwarder::SiemForwarder() = default;

SiemForwarder::~SiemForwarder() {
    Close();
}

// ─────────────────────────────────────────────────────────────────────────────
// Open
// ─────────────────────────────────────────────────────────────────────────────
bool SiemForwarder::Open(const helix::core::SubsystemConfig& cfg) noexcept {
    const auto protoStr = cfg.GetStringOr("siem_protocol", "none");
    if (protoStr == "tcp_syslog")  protocol_ = SiemProtocol::TCP_SYSLOG;
    else if (protoStr == "udp_syslog") protocol_ = SiemProtocol::UDP_SYSLOG;
    else if (protoStr == "http_json")  protocol_ = SiemProtocol::HTTP_JSON;
    else                               protocol_ = SiemProtocol::NONE;

    if (protocol_ == SiemProtocol::NONE) {
        isOpen_.store(true);
        return true;   // configured as disabled — not an error
    }

    host_    = cfg.GetStringOr("siem_host", "127.0.0.1");
    port_    = static_cast<uint16_t>(cfg.GetUInt64Or("siem_port", 514u));
    httpUrl_ = cfg.GetStringOr("siem_url", "");

    // Local hostname for syslog header.
    {
        char hn[256] = {};
        DWORD hnSize = static_cast<DWORD>(sizeof(hn));
        ::GetComputerNameExA(ComputerNameDnsHostname, hn, &hnSize);
        localHostname_ = hn[0] ? hn : "helix-host";
    }

    // Min severity filter.
    const uint64_t minSevVal = cfg.GetUInt64Or("min_severity", 1u);
    minSeverity_ = static_cast<HealthSeverity>(
        std::min<uint64_t>(minSevVal, static_cast<uint64_t>(HealthSeverity::CRITICAL)));

    // Initialise Winsock.
    if (protocol_ == SiemProtocol::TCP_SYSLOG ||
        protocol_ == SiemProtocol::UDP_SYSLOG)
    {
        WSADATA wd{};
        if (::WSAStartup(MAKEWORD(2, 2), &wd) == 0) {
            wsaStarted_ = true;
        } else {
            return false;
        }
        Connect();  // attempt initial connection (non-fatal if it fails)
    }

    isOpen_.store(true);
    return true;
}

// ─────────────────────────────────────────────────────────────────────────────
// Close
// ─────────────────────────────────────────────────────────────────────────────
void SiemForwarder::Close() noexcept {
    isOpen_.store(false);
    Disconnect();
    if (wsaStarted_) {
        ::WSACleanup();
        wsaStarted_ = false;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Forward (I/O thread)
// ─────────────────────────────────────────────────────────────────────────────
void SiemForwarder::Forward(const events::HelixEvent& event) noexcept {
    if (!isOpen_.load(std::memory_order_acquire)) return;
    if (protocol_ == SiemProtocol::NONE) return;

    // Severity filter.
    if (event.severity < minSeverity_) return;

    // Format the message.
    char msgBuf[2048];
    int  msgLen = 0;

    if (protocol_ == SiemProtocol::HTTP_JSON) {
        msgLen = FormatHttpJson(msgBuf, static_cast<int>(sizeof(msgBuf)), event);
    } else {
        msgLen = FormatSyslog(msgBuf, static_cast<int>(sizeof(msgBuf)), event);
    }

    if (msgLen <= 0) return;

    // Try to send.  For TCP: reconnect if needed with back-off.
    bool sent = false;

    if (protocol_ == SiemProtocol::HTTP_JSON) {
        sent = HttpPost(msgBuf, msgLen);
    } else {
        // Check if we need to reconnect.
        if (sock_ == INVALID_SOCKET) {
            const auto now = Clock::now();
            if (now >= nextRetry_) {
                if (Connect()) {
                    retryInterval_ = std::chrono::milliseconds{1000};
                } else {
                    // Back-off.
                    retryInterval_ = std::min(retryInterval_ * 2,
                                              kMaxRetryInterval);
                    nextRetry_ = now + retryInterval_;
                }
            }
        }

        if (sock_ != INVALID_SOCKET) {
            sent = SendBytes(msgBuf, msgLen);
            if (!sent && protocol_ == SiemProtocol::TCP_SYSLOG) {
                // TCP send failed — close socket and schedule reconnect.
                Disconnect();
                nextRetry_ = Clock::now() + retryInterval_;
            }
        }
    }

    if (sent) {
        eventsForwarded_.fetch_add(1u, std::memory_order_relaxed);
    } else {
        // Buffer the event for retry (TCP only; UDP and HTTP are fire-and-forget).
        if (protocol_ == SiemProtocol::TCP_SYSLOG) {
            if (!buffer_.TryPush(event)) {
                droppedEvents_.fetch_add(1u, std::memory_order_relaxed);
            }
        } else {
            droppedEvents_.fetch_add(1u, std::memory_order_relaxed);
        }
    }

    // Drain the retry buffer if we have a live connection.
    if (sock_ != INVALID_SOCKET && protocol_ == SiemProtocol::TCP_SYSLOG) {
        while (auto bufferedEv = buffer_.TryPop()) {
            char rb[2048];
            const int rl = FormatSyslog(rb, sizeof(rb), *bufferedEv);
            if (rl > 0 && SendBytes(rb, rl)) {
                eventsForwarded_.fetch_add(1u, std::memory_order_relaxed);
            } else {
                // Re-buffer (best-effort).
                buffer_.TryPush(*bufferedEv);
                break;
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// SeverityToSyslogLevel — RFC 5424 severity.
// Facility 13 (log audit): priority = 13*8 + syslog_severity.
// ─────────────────────────────────────────────────────────────────────────────
int SiemForwarder::SeverityToSyslogLevel(HealthSeverity sev) noexcept {
    switch (sev) {
        case HealthSeverity::CRITICAL: return 0;  // Emergency
        case HealthSeverity::ALERT:    return 1;  // Alert
        case HealthSeverity::WARNING:  return 4;  // Warning
        case HealthSeverity::NOTICE:   return 5;  // Notice
        case HealthSeverity::INFO:
        default:                       return 7;  // Debug
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// FormatSyslog — RFC 5424 syslog message.
// <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG
// ─────────────────────────────────────────────────────────────────────────────
int SiemForwarder::FormatSyslog(char* buf, int bufLen,
                                  const events::HelixEvent& ev) noexcept {
    // Priority = Facility(13) * 8 + syslog_severity.
    const int priority = 13 * 8 + SeverityToSyslogLevel(ev.severity);

    // Timestamp in ISO-8601.
    using namespace std::chrono;
    const auto tt  = system_clock::to_time_t(ev.timestamp);
    const auto ms  = duration_cast<milliseconds>(ev.timestamp.time_since_epoch()) % 1000;
    struct tm  utc {};
    ::gmtime_s(&utc, &tt);
    char ts[32];
    std::snprintf(ts, sizeof(ts),
        "%04d-%02d-%02dT%02d:%02d:%02d.%03lldZ",
        utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday,
        utc.tm_hour, utc.tm_min, utc.tm_sec,
        static_cast<long long>(ms.count()));

    const std::string_view typeName = EventTypeToString(ev.type);
    const std::string_view desc     = ev.GetDescription();

    // RFC 5424 format with no structured data ("-").
    const int written = std::snprintf(buf, static_cast<size_t>(bufLen),
        "<%d>1 %s %s helix - %.*s - [seq=%llu sev=%.*s] %.*s\n",
        priority,
        ts,
        localHostname_.c_str(),
        static_cast<int>(typeName.size()), typeName.data(),
        static_cast<unsigned long long>(ev.sequenceId),
        static_cast<int>(HealthSeverityToString(ev.severity).size()),
        HealthSeverityToString(ev.severity).data(),
        static_cast<int>(std::min(desc.size(), size_t{256})), desc.data());

    return (written > 0 && written < bufLen) ? written : -1;
}

// ─────────────────────────────────────────────────────────────────────────────
// FormatHttpJson
// ─────────────────────────────────────────────────────────────────────────────
int SiemForwarder::FormatHttpJson(char* buf, int bufLen,
                                   const events::HelixEvent& ev) noexcept {
    using namespace std::chrono;
    const auto tt  = system_clock::to_time_t(ev.timestamp);
    const auto ms  = duration_cast<milliseconds>(ev.timestamp.time_since_epoch()) % 1000;
    struct tm  utc {};
    ::gmtime_s(&utc, &tt);
    char ts[32];
    std::snprintf(ts, sizeof(ts),
        "%04d-%02d-%02dT%02d:%02d:%02d.%03lldZ",
        utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday,
        utc.tm_hour, utc.tm_min, utc.tm_sec,
        static_cast<long long>(ms.count()));

    const std::string_view typeName = EventTypeToString(ev.type);
    const std::string_view sevName  = HealthSeverityToString(ev.severity);
    const std::string_view desc     = ev.GetDescription();

    // Escape description for JSON.
    char escapedDesc[events::kEventDescriptionCapacity * 2 + 2];
    {
        int out = 0;
        for (char c : desc) {
            if (out >= static_cast<int>(sizeof(escapedDesc)) - 4) break;
            if (c == '"' || c == '\\') {
                escapedDesc[out++] = '\\';
                escapedDesc[out++] = c;
            } else if (static_cast<unsigned char>(c) < 0x20u) {
                out += std::snprintf(escapedDesc + out,
                                     sizeof(escapedDesc) - static_cast<size_t>(out),
                                     "\\u%04X", static_cast<unsigned char>(c));
            } else {
                escapedDesc[out++] = c;
            }
        }
        escapedDesc[out] = '\0';
    }

    const int written = std::snprintf(buf, static_cast<size_t>(bufLen),
        "{\"source\":\"helix\",\"ts\":\"%s\",\"seq\":%llu,"
        "\"type\":\"%.*s\",\"severity\":\"%.*s\","
        "\"host\":\"%s\",\"desc\":\"%s\"}",
        ts,
        static_cast<unsigned long long>(ev.sequenceId),
        static_cast<int>(typeName.size()), typeName.data(),
        static_cast<int>(sevName.size()),  sevName.data(),
        localHostname_.c_str(),
        escapedDesc);

    return (written > 0 && written < bufLen) ? written : -1;
}

// ─────────────────────────────────────────────────────────────────────────────
// Connect
// ─────────────────────────────────────────────────────────────────────────────
bool SiemForwarder::Connect() noexcept {
    Disconnect();
    if (host_.empty()) return false;

    const int sockType = (protocol_ == SiemProtocol::UDP_SYSLOG)
                           ? SOCK_DGRAM : SOCK_STREAM;
    const int proto    = (protocol_ == SiemProtocol::UDP_SYSLOG)
                           ? IPPROTO_UDP : IPPROTO_TCP;

    sock_ = ::socket(AF_INET, sockType, proto);
    if (sock_ == INVALID_SOCKET) return false;

    // Resolve host.
    struct addrinfo hints{}, *result = nullptr;
    hints.ai_family   = AF_INET;
    hints.ai_socktype = sockType;
    hints.ai_protocol = proto;

    char portStr[8];
    std::snprintf(portStr, sizeof(portStr), "%u", port_);

    if (::getaddrinfo(host_.c_str(), portStr, &hints, &result) != 0) {
        ::closesocket(sock_);
        sock_ = INVALID_SOCKET;
        return false;
    }

    if (protocol_ == SiemProtocol::UDP_SYSLOG) {
        // For UDP, store address for sendto.
        std::memcpy(&udpAddr_, result->ai_addr,
                    std::min(result->ai_addrlen, sizeof(udpAddr_)));
        ::freeaddrinfo(result);
        return true;
    }

    // TCP connect with a short timeout.
    DWORD timeout = 5000;  // 5 s
    ::setsockopt(sock_, SOL_SOCKET, SO_SNDTIMEO,
                 reinterpret_cast<char*>(&timeout), sizeof(timeout));

    const int rc = ::connect(sock_, result->ai_addr,
                              static_cast<int>(result->ai_addrlen));
    ::freeaddrinfo(result);

    if (rc != 0) {
        ::closesocket(sock_);
        sock_ = INVALID_SOCKET;
        return false;
    }

    return true;
}

// ─────────────────────────────────────────────────────────────────────────────
// Disconnect
// ─────────────────────────────────────────────────────────────────────────────
void SiemForwarder::Disconnect() noexcept {
    if (sock_ != INVALID_SOCKET) {
        ::shutdown(sock_, SD_BOTH);
        ::closesocket(sock_);
        sock_ = INVALID_SOCKET;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// SendBytes
// ─────────────────────────────────────────────────────────────────────────────
bool SiemForwarder::SendBytes(const char* data, int len) noexcept {
    if (sock_ == INVALID_SOCKET || len <= 0) return false;

    if (protocol_ == SiemProtocol::UDP_SYSLOG) {
        const int sent = ::sendto(sock_, data, len, 0,
                                   reinterpret_cast<const sockaddr*>(&udpAddr_),
                                   sizeof(udpAddr_));
        if (sent == len) return true;
        sendErrors_.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }

    // TCP: loop until all bytes sent.
    int remaining = len;
    const char* ptr = data;
    while (remaining > 0) {
        const int sent = ::send(sock_, ptr, remaining, 0);
        if (sent <= 0) {
            sendErrors_.fetch_add(1u, std::memory_order_relaxed);
            return false;
        }
        ptr       += sent;
        remaining -= sent;
    }
    return true;
}

// ─────────────────────────────────────────────────────────────────────────────
// HttpPost — WinINet HTTP/HTTPS POST.
// ─────────────────────────────────────────────────────────────────────────────
bool SiemForwarder::HttpPost(const char* body, int bodyLen) noexcept {
    if (httpUrl_.empty() || bodyLen <= 0) return false;

    // Parse URL.
    URL_COMPONENTSA uc{};
    uc.dwStructSize = sizeof(uc);
    char scheme[16]{}, host[256]{}, path[1024]{};
    uc.lpszScheme   = scheme;  uc.dwSchemeLength   = sizeof(scheme);
    uc.lpszHostName = host;    uc.dwHostNameLength  = sizeof(host);
    uc.lpszUrlPath  = path;    uc.dwUrlPathLength   = sizeof(path);

    if (!::InternetCrackUrlA(httpUrl_.c_str(),
                              static_cast<DWORD>(httpUrl_.size()),
                              0, &uc))
    {
        sendErrors_.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }

    const bool isHttps = (uc.nScheme == INTERNET_SCHEME_HTTPS);
    DWORD flags = (isHttps ? INTERNET_FLAG_SECURE : 0)
                | INTERNET_FLAG_NO_CACHE_WRITE
                | INTERNET_FLAG_RELOAD;

    HINTERNET hInet = ::InternetOpenA(
        "HelixSiemForwarder/3.0",
        INTERNET_OPEN_TYPE_PRECONFIG,
        nullptr, nullptr, 0);
    if (!hInet) {
        sendErrors_.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }

    // Timeout: 5 s connect, 10 s send.
    DWORD connectTimeout = 5000;
    DWORD sendTimeout    = 10000;
    ::InternetSetOptionA(hInet, INTERNET_OPTION_CONNECT_TIMEOUT,
                          &connectTimeout, sizeof(connectTimeout));
    ::InternetSetOptionA(hInet, INTERNET_OPTION_SEND_TIMEOUT,
                          &sendTimeout, sizeof(sendTimeout));

    HINTERNET hConn = ::InternetConnectA(hInet, host,
                                          uc.nPort ? uc.nPort
                                                   : (isHttps ? INTERNET_DEFAULT_HTTPS_PORT
                                                               : INTERNET_DEFAULT_HTTP_PORT),
                                          nullptr, nullptr,
                                          INTERNET_SERVICE_HTTP, 0, 0);
    if (!hConn) {
        ::InternetCloseHandle(hInet);
        sendErrors_.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }

    HINTERNET hReq = ::HttpOpenRequestA(hConn, "POST", path,
                                         nullptr, nullptr, nullptr,
                                         flags, 0);
    bool success = false;
    if (hReq) {
        static const char kContentType[] =
            "Content-Type: application/json\r\n";
        if (::HttpSendRequestA(hReq,
                                kContentType,
                                static_cast<DWORD>(strlen(kContentType)),
                                const_cast<char*>(body),
                                static_cast<DWORD>(bodyLen)))
        {
            // Check HTTP status.
            DWORD statusCode = 0;
            DWORD statusSize = sizeof(statusCode);
            if (::HttpQueryInfoA(hReq,
                                  HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER,
                                  &statusCode, &statusSize, nullptr))
            {
                success = (statusCode >= 200 && statusCode < 300);
            }
        }
        ::InternetCloseHandle(hReq);
    }

    ::InternetCloseHandle(hConn);
    ::InternetCloseHandle(hInet);

    if (!success) {
        sendErrors_.fetch_add(1u, std::memory_order_relaxed);
    }
    return success;
}

} // namespace helix::telemetry
