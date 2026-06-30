// src/integrity/MemoryIntegrityScanner.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// MemoryIntegrityScanner — fast per-tick memory spot-check scanner.
//
// Design:
//   MemoryIntegrityScanner complements BaselineManager with a lightweight,
//   every-tick scan that uses xxHash3 (fast, non-cryptographic) to detect
//   any change since the last tick.  On change detection, it triggers a full
//   SHA-256 verification via BaselineManager::Verify().
//
//   Two-phase strategy:
//     Phase A — Fast tick scan (xxHash3):
//       Each orchestration tick, MemoryIntegrityScanner::ScanTick() is called.
//       It computes xxHash3 over each registered region and compares to the
//       last-tick snapshot.  If any region's fast hash differs, it sets
//       deltaDetected = true.
//
//     Phase B — Full verification (SHA-256, triggered on delta):
//       When deltaDetected, the IntegrityEngine schedules an immediate full
//       verification pass via BaselineManager::Verify().  The result is then
//       posted to the EventBus as INTEGRITY_PASS or INTEGRITY_FAIL.
//
//   This eliminates the need to run expensive SHA-256 every tick while still
//   providing near-real-time detection of in-memory modifications.
//
// Thread safety:
//   ScanTick() is called from an Integrity Worker Thread.
//   Snapshots are per-instance (no shared state across threads).
//   The scanner can be safely owned per-worker if multiple workers exist.
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include "helix/core/HelixFwd.hpp"
#include "BaselineManager.hpp"

#include <atomic>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace helix::integrity {

// ─────────────────────────────────────────────────────────────────────────────
// ScanTickResult — result of one ScanTick() call.
// ─────────────────────────────────────────────────────────────────────────────
struct ScanTickResult {
    bool     deltaDetected{false};   ///< true if any region changed since last tick
    uint32_t changedRegions{0};      ///< count of changed regions this tick
    uint32_t scannedRegions{0};      ///< count of regions examined
};

// ─────────────────────────────────────────────────────────────────────────────
// MemoryIntegrityScanner
// ─────────────────────────────────────────────────────────────────────────────
class MemoryIntegrityScanner {
public:
    explicit MemoryIntegrityScanner(BaselineManager& baseline) noexcept;
    ~MemoryIntegrityScanner() = default;

    // Non-copyable, non-movable.
    MemoryIntegrityScanner(const MemoryIntegrityScanner&)            = delete;
    MemoryIntegrityScanner& operator=(const MemoryIntegrityScanner&) = delete;

    // ── Primary scan interface ────────────────────────────────────────────────

    /// Perform one fast-hash tick scan across all registered regions.
    /// Called from the Integrity Worker Thread each orchestration tick.
    ///
    /// Algorithm:
    ///   1. For each region in BaselineManager, compute xxHash3.
    ///   2. Compare to the stored snapshot from the previous tick.
    ///   3. If any hash changed, set deltaDetected = true.
    ///   4. Update snapshot for the next tick.
    ///
    /// Returns ScanTickResult with delta detection summary.
    [[nodiscard]] ScanTickResult ScanTick();

    /// Reset all snapshots — called after BaselineManager::Establish() to
    /// sync the snapshot state with the new baseline.
    void ResetSnapshots();

    // ── Diagnostics ───────────────────────────────────────────────────────────

    [[nodiscard]] uint64_t TotalTicksScanned() const noexcept {
        return totalTicks_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t TotalDeltasDetected() const noexcept {
        return totalDeltas_.load(std::memory_order_relaxed);
    }

private:
    BaselineManager& baseline_;

    // Per-region fast-hash snapshot (xxHash3 stored in first 8 bytes of HashValue).
    // Key = region key string.  Updated after each ScanTick().
    std::unordered_map<std::string, HashValue> snapshots_;

    std::atomic<uint64_t> totalTicks_  {0};
    std::atomic<uint64_t> totalDeltas_ {0};
};

} // namespace helix::integrity
