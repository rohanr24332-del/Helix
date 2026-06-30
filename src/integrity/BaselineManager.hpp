// src/integrity/BaselineManager.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// BaselineManager — stores and queries per-region baseline hash records.
//
// Design:
//   A "region" is any contiguous memory span that the IntegrityEngine wants
//   to protect.  Regions are identified by a stable string key (e.g.
//   "module:helix_core.dll:.text" or "custom:0x7FF000000-0x7FF001000").
//
//   Baseline workflow:
//     1. IntegrityEngine calls RegisterRegion() for each region before
//        calling Establish().
//     2. Establish() hashes all registered regions and stores the results
//        as the baseline.  Posts BASELINE_ESTABLISHED to EventBus.
//     3. Verify() re-hashes all registered regions, compares to baseline,
//        and returns per-region IntegrityStatus.
//     4. On modification (phase 5 adaptive scheduling), UpdateRegion()
//        refreshes the baseline for one region without a full re-establish.
//
//   Storage:
//     In-memory only (Phase 4).  Phase 8 (TrustedExecutionFramework) will
//     add TPM-sealed persistence.
//
//   Thread safety:
//     All public methods acquire a shared_mutex (readers use shared, writers
//     exclusive).  Establish() and Verify() are called from Integrity Worker
//     Threads.  RegisterRegion() is called from Initialize() on the
//     orchestration thread (before workers start) — still mutex-protected
//     for correctness.
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include "helix/core/HelixFwd.hpp"
#include "helix/events/EventBus.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace helix::integrity {

// ─────────────────────────────────────────────────────────────────────────────
// MemoryRegion — descriptor for a single protected region.
// ─────────────────────────────────────────────────────────────────────────────
struct MemoryRegion {
    std::string   key;          ///< Stable identifier (e.g. "module:.text")
    const void*   address;      ///< Start address of the protected region
    size_t        length;       ///< Byte length
    HashAlgorithm algorithm;    ///< Hash algorithm to use for this region

    MemoryRegion(std::string key_,
                 const void* addr,
                 size_t      len,
                 HashAlgorithm algo = HashAlgorithm::SHA256)
        : key(std::move(key_))
        , address(addr)
        , length(len)
        , algorithm(algo)
    {}
};

// ─────────────────────────────────────────────────────────────────────────────
// BaselineRecord — a stored hash for one region.
// ─────────────────────────────────────────────────────────────────────────────
struct BaselineRecord {
    MemoryRegion region;
    HashValue    baseline;
    bool         established{false};
};

// ─────────────────────────────────────────────────────────────────────────────
// VerifyResult — per-region result of one Verify() pass.
// ─────────────────────────────────────────────────────────────────────────────
struct VerifyResult {
    std::string     key;
    IntegrityStatus status;
    HashValue       observed;   ///< The hash computed during this pass
    HashValue       expected;   ///< The stored baseline hash
};

// ─────────────────────────────────────────────────────────────────────────────
// BaselineManager
// ─────────────────────────────────────────────────────────────────────────────
class BaselineManager {
public:
    explicit BaselineManager(events::EventBus& bus) noexcept;
    ~BaselineManager() = default;

    // Non-copyable, non-movable.
    BaselineManager(const BaselineManager&)            = delete;
    BaselineManager& operator=(const BaselineManager&) = delete;

    // ── Region registration (call before Establish()) ──────────────────────────

    /// Add a region to be protected.
    /// Safe to call before Establish() — no thread contention expected.
    void RegisterRegion(MemoryRegion region);

    /// Remove a region by key.
    bool UnregisterRegion(std::string_view key);

    [[nodiscard]] size_t RegionCount() const noexcept;

    // ── Baseline operations ────────────────────────────────────────────────────

    /// Hash all registered regions and store results as the baseline.
    /// Posts BASELINE_ESTABLISHED to EventBus on success.
    /// Returns number of regions successfully baselined.
    size_t Establish();

    /// Re-hash all registered regions and compare to stored baselines.
    /// Returns a result vector (one entry per registered region).
    [[nodiscard]] std::vector<VerifyResult> Verify();

    /// Refresh the baseline for a single region (used by Phase 5 adaptive
    /// scheduling after a policy-approved modification).
    bool UpdateRegion(std::string_view key);

    [[nodiscard]] bool IsEstablished() const noexcept {
        return established_.load(std::memory_order_acquire);
    }

    // ── Query ─────────────────────────────────────────────────────────────────

    /// Retrieve the baseline record for a region key.
    [[nodiscard]] std::optional<BaselineRecord>
    GetRecord(std::string_view key) const;

    /// Return a lightweight snapshot of all registered region descriptors.
    /// Used by MemoryIntegrityScanner to enumerate addresses without triggering
    /// a full SHA-256 verification pass.  Acquires a shared lock.
    [[nodiscard]] std::vector<std::pair<std::string, MemoryRegion>>
    GetAllRegions() const;

    /// Last Verify() pass — count of FAIL results.
    [[nodiscard]] uint32_t LastFailCount() const noexcept {
        return lastFailCount_.load(std::memory_order_relaxed);
    }

    /// Total Verify() calls since Establish().
    [[nodiscard]] uint64_t VerifyCount() const noexcept {
        return verifyCount_.load(std::memory_order_relaxed);
    }

private:
    events::EventBus& bus_;

    mutable std::shared_mutex                        mutex_;
    std::unordered_map<std::string, BaselineRecord>  records_;
    std::atomic<bool>                                established_{false};
    std::atomic<uint32_t>                            lastFailCount_{0};
    std::atomic<uint64_t>                            verifyCount_{0};
};

} // namespace helix::integrity
