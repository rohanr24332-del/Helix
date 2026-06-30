// src/integrity/BaselineManager.cpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// BaselineManager implementation.
// ─────────────────────────────────────────────────────────────────────────────
#include "BaselineManager.hpp"
#include "HashUtil.hpp"

#include "helix/events/EventTypes.hpp"
#include "helix/events/HelixEvent.hpp"

#include <cstdio>
#include <algorithm>

namespace helix::integrity {

using namespace helix::events;

// ─────────────────────────────────────────────────────────────────────────────
// Construction
// ─────────────────────────────────────────────────────────────────────────────
BaselineManager::BaselineManager(EventBus& bus) noexcept
    : bus_(bus)
{}

// ─────────────────────────────────────────────────────────────────────────────
// RegisterRegion
// ─────────────────────────────────────────────────────────────────────────────
void BaselineManager::RegisterRegion(MemoryRegion region) {
    std::unique_lock lock(mutex_);
    const std::string key = region.key;  // copy before move
    records_.insert_or_assign(key, BaselineRecord{ std::move(region), {}, false });
}

// ─────────────────────────────────────────────────────────────────────────────
// UnregisterRegion
// ─────────────────────────────────────────────────────────────────────────────
bool BaselineManager::UnregisterRegion(std::string_view key) {
    std::unique_lock lock(mutex_);
    return records_.erase(std::string(key)) > 0;
}

// ─────────────────────────────────────────────────────────────────────────────
// RegionCount
// ─────────────────────────────────────────────────────────────────────────────
size_t BaselineManager::RegionCount() const noexcept {
    std::shared_lock lock(mutex_);
    return records_.size();
}

// ─────────────────────────────────────────────────────────────────────────────
// Establish — hash all registered regions, store as baseline.
// ─────────────────────────────────────────────────────────────────────────────
size_t BaselineManager::Establish() {
    std::unique_lock lock(mutex_);

    size_t succeeded = 0;

    for (auto& [key, record] : records_) {
        if (!record.region.address || record.region.length == 0) continue;

        auto h = HashUtil::Hash(record.region.address,
                                record.region.length,
                                record.region.algorithm);
        if (!h.has_value()) continue;

        record.baseline    = *h;
        record.established = true;
        ++succeeded;
    }

    established_.store(succeeded > 0, std::memory_order_release);

    // Post BASELINE_ESTABLISHED to EventBus.
    if (succeeded > 0) {
        struct BaselinePayload {
            uint32_t regionCount;
            uint32_t succeededCount;
        };
        char desc[128];
        std::snprintf(desc, sizeof(desc),
            "Baseline established: %zu/%zu regions hashed",
            succeeded, records_.size());

        HelixEvent ev;
        ev.type     = EventType::BASELINE_ESTABLISHED;
        ev.priority = EventPriority::NORMAL;
        ev.severity = HealthSeverity::NOTICE;
        ev.SetPayload(BaselinePayload{
            static_cast<uint32_t>(records_.size()),
            static_cast<uint32_t>(succeeded)
        });
        ev.SetDescription(desc);
        bus_.Post(ev);
    }

    return succeeded;
}

// ─────────────────────────────────────────────────────────────────────────────
// Verify — re-hash all regions, compare to baseline.
// ─────────────────────────────────────────────────────────────────────────────
std::vector<VerifyResult> BaselineManager::Verify() {
    std::shared_lock lock(mutex_);

    std::vector<VerifyResult> results;
    results.reserve(records_.size());
    uint32_t failCount = 0;

    for (const auto& [key, record] : records_) {
        VerifyResult r;
        r.key      = key;
        r.expected = record.baseline;

        if (!record.established) {
            r.status = IntegrityStatus::SKIPPED;
            results.push_back(std::move(r));
            continue;
        }
        if (!record.region.address || record.region.length == 0) {
            r.status = IntegrityStatus::ERROR;
            results.push_back(std::move(r));
            continue;
        }

        auto h = HashUtil::Hash(record.region.address,
                                record.region.length,
                                record.region.algorithm);
        if (!h.has_value()) {
            r.status = IntegrityStatus::ERROR;
            results.push_back(std::move(r));
            continue;
        }

        r.observed = *h;
        r.status   = HashUtil::ConstantTimeEqual(r.observed, record.baseline)
                       ? IntegrityStatus::PASS
                       : IntegrityStatus::FAIL;
        if (r.status == IntegrityStatus::FAIL) ++failCount;
        results.push_back(std::move(r));
    }

    // Release shared lock before atomic stores and EventBus post.
    lock.unlock();

    lastFailCount_.store(failCount, std::memory_order_release);
    verifyCount_.fetch_add(1u, std::memory_order_relaxed);

    return results;
}

// ─────────────────────────────────────────────────────────────────────────────
// UpdateRegion — refresh baseline for a single region.
// ─────────────────────────────────────────────────────────────────────────────
bool BaselineManager::UpdateRegion(std::string_view key) {
    std::unique_lock lock(mutex_);

    auto it = records_.find(std::string(key));
    if (it == records_.end()) return false;

    auto& record = it->second;
    if (!record.region.address || record.region.length == 0) return false;

    auto h = HashUtil::Hash(record.region.address,
                            record.region.length,
                            record.region.algorithm);
    if (!h.has_value()) return false;

    record.baseline    = *h;
    record.established = true;
    return true;
}

// ─────────────────────────────────────────────────────────────────────────────
// GetAllRegions — lightweight snapshot for scanner enumeration.
// ─────────────────────────────────────────────────────────────────────────────
std::vector<std::pair<std::string, MemoryRegion>>
BaselineManager::GetAllRegions() const {
    std::shared_lock lock(mutex_);
    std::vector<std::pair<std::string, MemoryRegion>> out;
    out.reserve(records_.size());
    for (const auto& [key, record] : records_) {
        out.emplace_back(key, record.region);
    }
    return out;
}

// ─────────────────────────────────────────────────────────────────────────────
// GetRecord
// ─────────────────────────────────────────────────────────────────────────────
std::optional<BaselineRecord>
BaselineManager::GetRecord(std::string_view key) const {
    std::shared_lock lock(mutex_);
    auto it = records_.find(std::string(key));
    if (it == records_.end()) return std::nullopt;
    return it->second;
}

} // namespace helix::integrity
