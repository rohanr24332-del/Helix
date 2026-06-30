// include/helix/core/SubsystemConfig.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// SubsystemConfig — opaque configuration bundle passed to every subsystem at
// initialization time.
//
// Design rationale:
//   ISubsystem::Initialize() takes a SubsystemConfig rather than typed
//   parameters so that:
//     (a) The interface remains stable as new config keys are added.
//     (b) Subsystems only extract the keys they care about.
//     (c) Phase 2 does not pull in nlohmann_json (Phase 6 concern).
//
//   For Phase 2 the config is a simple flat key-value store backed by
//   std::string pairs.  Phase 6 (PolicyEngine / ProfileLoader) will
//   populate it from the parsed JSON profile; Phase 2 subsystems use
//   typed accessor helpers that return defaults when a key is absent.
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include "helix/core/HelixFwd.hpp"

#include <string>
#include <string_view>
#include <unordered_map>
#include <optional>
#include <charconv>
#include <cstdint>

namespace helix::core {

// ─────────────────────────────────────────────────────────────────────────────
// SubsystemConfig
// ─────────────────────────────────────────────────────────────────────────────
class SubsystemConfig {
public:
    SubsystemConfig() = default;

    // ── Setters (used by HelixOrchestrator / ProfileLoader) ──────────────────

    SubsystemConfig& Set(std::string_view key, std::string_view value) {
        map_.insert_or_assign(std::string(key), std::string(value));
        return *this;
    }

    SubsystemConfig& Set(std::string_view key, uint64_t value) {
        map_.insert_or_assign(std::string(key), std::to_string(value));
        return *this;
    }

    SubsystemConfig& Set(std::string_view key, bool value) {
        map_.insert_or_assign(std::string(key), value ? "true" : "false");
        return *this;
    }

    // ── Typed accessors ───────────────────────────────────────────────────────

    [[nodiscard]] std::optional<std::string_view>
    GetString(std::string_view key) const noexcept {
        auto it = map_.find(std::string(key));
        if (it == map_.end()) return std::nullopt;
        return std::string_view(it->second);
    }

    [[nodiscard]] std::string
    GetStringOr(std::string_view key, std::string_view def) const {
        auto v = GetString(key);
        return v ? std::string(*v) : std::string(def);
    }

    [[nodiscard]] std::optional<uint64_t>
    GetUInt64(std::string_view key) const noexcept {
        auto v = GetString(key);
        if (!v) return std::nullopt;
        uint64_t result{};
        auto [ptr, ec] = std::from_chars(v->data(), v->data() + v->size(), result);
        if (ec != std::errc{}) return std::nullopt;
        return result;
    }

    [[nodiscard]] uint64_t GetUInt64Or(std::string_view key, uint64_t def) const noexcept {
        auto v = GetUInt64(key);
        return v ? *v : def;
    }

    [[nodiscard]] std::optional<bool>
    GetBool(std::string_view key) const noexcept {
        auto v = GetString(key);
        if (!v) return std::nullopt;
        if (*v == "true"  || *v == "1") return true;
        if (*v == "false" || *v == "0") return false;
        return std::nullopt;
    }

    [[nodiscard]] bool GetBoolOr(std::string_view key, bool def) const noexcept {
        auto v = GetBool(key);
        return v ? *v : def;
    }

    [[nodiscard]] bool Contains(std::string_view key) const noexcept {
        return map_.count(std::string(key)) > 0;
    }

    [[nodiscard]] size_t Size() const noexcept { return map_.size(); }

    // ── Well-known key constants ──────────────────────────────────────────────
    // Used by HelixOrchestrator when populating configs before Initialize().

    // TaskScheduler
    static constexpr std::string_view kTickIntervalMs    = "tick_interval_ms";
    static constexpr std::string_view kWorkerThreadCount = "worker_thread_count";

    // HealthMonitor
    static constexpr std::string_view kHealthPollIntervalMs = "health_poll_interval_ms";

    // General
    static constexpr std::string_view kSubsystemName = "subsystem_name";
    static constexpr std::string_view kEnabled        = "enabled";

private:
    std::unordered_map<std::string, std::string> map_;
};

} // namespace helix::core

namespace helix {
    using core::SubsystemConfig;
}
