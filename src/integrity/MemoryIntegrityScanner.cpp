// src/integrity/MemoryIntegrityScanner.cpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// MemoryIntegrityScanner implementation.
// ─────────────────────────────────────────────────────────────────────────────
#include "MemoryIntegrityScanner.hpp"
#include "HashUtil.hpp"

namespace helix::integrity {

// ─────────────────────────────────────────────────────────────────────────────
// Construction
// ─────────────────────────────────────────────────────────────────────────────
MemoryIntegrityScanner::MemoryIntegrityScanner(BaselineManager& baseline) noexcept
    : baseline_(baseline)
{}

// ─────────────────────────────────────────────────────────────────────────────
// ResetSnapshots
// ─────────────────────────────────────────────────────────────────────────────
void MemoryIntegrityScanner::ResetSnapshots() {
    snapshots_.clear();
}

// ─────────────────────────────────────────────────────────────────────────────
// ScanTick — fast xxHash3 delta detection across all registered regions.
//
// Uses BaselineManager::GetAllRegions() for lightweight enumeration —
// no SHA-256 involved, no verifyCount_ increment.
// ─────────────────────────────────────────────────────────────────────────────
ScanTickResult MemoryIntegrityScanner::ScanTick() {
    ScanTickResult result{};

    if (!baseline_.IsEstablished()) {
        return result;
    }

    // Enumerate regions without triggering SHA-256 verification.
    const auto regions = baseline_.GetAllRegions();

    result.scannedRegions = static_cast<uint32_t>(regions.size());

    for (const auto& [key, region] : regions) {
        if (!region.address || region.length == 0) continue;

        // Compute xxHash3 fast check over the live memory.
        auto fastHash = HashUtil::XxHash3(region.address, region.length);
        if (!fastHash.has_value()) continue;

        // Compare to snapshot from the previous tick.
        auto snapIt = snapshots_.find(key);
        if (snapIt == snapshots_.end()) {
            // First tick after Establish() / ResetSnapshots() — seed snapshot.
            // No delta reported on the seed tick.
            snapshots_.emplace(key, *fastHash);
            continue;
        }

        if (!HashUtil::ConstantTimeEqual(snapIt->second, *fastHash)) {
            result.deltaDetected = true;
            ++result.changedRegions;
        }

        // Always update snapshot to current value so subsequent ticks
        // detect future changes correctly.
        snapIt->second = *fastHash;
    }

    totalTicks_.fetch_add(1u, std::memory_order_relaxed);
    if (result.deltaDetected) {
        totalDeltas_.fetch_add(1u, std::memory_order_relaxed);
    }

    return result;
}

} // namespace helix::integrity
