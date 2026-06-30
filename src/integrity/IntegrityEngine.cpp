// src/integrity/IntegrityEngine.cpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// IntegrityEngine implementation.
// ─────────────────────────────────────────────────────────────────────────────
#include "IntegrityEngine.hpp"

// Phase 2 private headers — accessible via PRIVATE src/ include path.
#include "core/TaskScheduler.hpp"
#include "core/HealthMonitor.hpp"

#include "helix/events/EventTypes.hpp"
#include "helix/events/HelixEvent.hpp"

#include <algorithm>
#include <cstdio>

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

namespace helix::integrity {

using namespace helix::events;
using namespace helix::core;

// ─────────────────────────────────────────────────────────────────────────────
// Construction
// ─────────────────────────────────────────────────────────────────────────────
IntegrityEngine::IntegrityEngine(EventBus&      bus,
                                  TaskScheduler& scheduler,
                                  HealthMonitor& healthMonitor) noexcept
    : bus_(bus)
    , scheduler_(scheduler)
    , healthMonitor_(healthMonitor)
{}

IntegrityEngine::~IntegrityEngine() {
    Stop();
    Shutdown();
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — GetName
// ─────────────────────────────────────────────────────────────────────────────
std::string_view IntegrityEngine::GetName() const noexcept {
    return kSubsystemName;
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — Initialize
// ─────────────────────────────────────────────────────────────────────────────
HelixResult IntegrityEngine::Initialize(const SubsystemConfig& cfg) {
    const auto current = static_cast<SubsystemState>(
        state_.load(std::memory_order_acquire));
    if (current != SubsystemState::UNINITIALIZED) {
        return HelixResult::ALREADY_RUNNING;
    }

    // ── Parse configuration ───────────────────────────────────────────────────
    workerThreadCount_ = static_cast<uint32_t>(
        cfg.GetUInt64Or("worker_threads", 2u));
    workerThreadCount_ = std::clamp(workerThreadCount_, 1u, 8u);

    moduleFilter_     = cfg.GetStringOr("module_filter", "");
    selfOnly_         = cfg.GetBoolOr("self_only", true);
    fastScanEnabled_  = cfg.GetBoolOr("fast_scan_enabled", true);

    const auto algoStr = cfg.GetStringOr("hash_algorithm", "sha256");
    hashAlgo_ = (algoStr == "xxhash3")
                    ? HashAlgorithm::XXHASH3
                    : HashAlgorithm::SHA256;

    // ── Construct owned components ────────────────────────────────────────────
    baseline_     = std::make_unique<BaselineManager>(bus_);
    codeVerifier_ = std::make_unique<CodeSectionVerifier>();
    scanner_      = std::make_unique<MemoryIntegrityScanner>(*baseline_);

    // ── Discover and register regions ─────────────────────────────────────────
    const size_t registered = codeVerifier_->EnumerateAndRegister(
        *baseline_,
        hashAlgo_,
        moduleFilter_,
        selfOnly_);

    if (registered == 0) {
        // Log warning but do not fail — host may add custom regions later.
        char desc[128];
        std::snprintf(desc, sizeof(desc),
            "IntegrityEngine: no regions registered "
            "(selfOnly=%s, filter='%s')",
            selfOnly_ ? "true" : "false",
            moduleFilter_.c_str());
        bus_.PostLifecycle(EventType::SUBSYSTEM_FAULT,
                           HealthSeverity::WARNING,
                           desc);
    }

    // ── Establish baseline ────────────────────────────────────────────────────
    if (registered > 0) {
        const size_t established = baseline_->Establish();
        if (established == 0) {
            return HelixResult::FAULT;
        }
        scanner_->ResetSnapshots();
    }

    // ── Register ValidateCallback with TaskScheduler ───────────────────────────
    // The callback is invoked on the orchestration thread; it must return fast.
    scheduler_.SetValidateCallback([this]() { TriggerValidationCycle(); });

    // Override validation interval if configured.
    const uint64_t valIntervalMs =
        cfg.GetUInt64Or("validation_interval_ms", 0u);
    if (valIntervalMs > 0) {
        scheduler_.SetNextValidationInterval(
            std::chrono::milliseconds(valIntervalMs));
    }

    state_.store(static_cast<uint32_t>(SubsystemState::INITIALIZED),
                 std::memory_order_release);

    return HelixResult::OK;
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — Start (launch worker threads)
// ─────────────────────────────────────────────────────────────────────────────
HelixResult IntegrityEngine::Start() {
    const auto current = static_cast<SubsystemState>(
        state_.load(std::memory_order_acquire));
    if (current != SubsystemState::INITIALIZED &&
        current != SubsystemState::STOPPED) {
        return HelixResult::NOT_INITIALIZED;
    }

    workerStop_.store(false, std::memory_order_release);

    workers_.reserve(workerThreadCount_);
    for (uint32_t i = 0; i < workerThreadCount_; ++i) {
        workers_.emplace_back([this] { WorkerThreadBody(); });
    }

    state_.store(static_cast<uint32_t>(SubsystemState::RUNNING),
                 std::memory_order_release);

    return HelixResult::OK;
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — Stop
// ─────────────────────────────────────────────────────────────────────────────
void IntegrityEngine::Stop() {
    // Remove the ValidateCallback first to stop new cycles being triggered.
    scheduler_.SetValidateCallback(nullptr);

    // Signal workers to stop.
    {
        std::lock_guard lock(workMutex_);
        workerStop_.store(true, std::memory_order_release);
    }
    workCv_.notify_all();

    for (auto& t : workers_) {
        if (t.joinable()) t.join();
    }
    workers_.clear();

    const auto current = static_cast<SubsystemState>(
        state_.load(std::memory_order_acquire));
    if (current == SubsystemState::RUNNING) {
        state_.store(static_cast<uint32_t>(SubsystemState::STOPPED),
                     std::memory_order_release);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — Shutdown
// ─────────────────────────────────────────────────────────────────────────────
void IntegrityEngine::Shutdown() {
    // Clear owned components.
    scanner_.reset();
    codeVerifier_.reset();
    baseline_.reset();

    state_.store(static_cast<uint32_t>(SubsystemState::UNINITIALIZED),
                 std::memory_order_release);
}

// ─────────────────────────────────────────────────────────────────────────────
// ISubsystem — GetHealth / GetState
// ─────────────────────────────────────────────────────────────────────────────
HealthState IntegrityEngine::GetHealth() const noexcept {
    const auto s = static_cast<SubsystemState>(
        state_.load(std::memory_order_acquire));
    switch (s) {
        case SubsystemState::RUNNING:      return HealthState::HEALTHY;
        case SubsystemState::INITIALIZED:
        case SubsystemState::STOPPED:      return HealthState::DEGRADED;
        case SubsystemState::FAULTED:      return HealthState::FAULTED;
        default:                           return HealthState::DEGRADED;
    }
}

SubsystemState IntegrityEngine::GetState() const noexcept {
    return static_cast<SubsystemState>(
        state_.load(std::memory_order_acquire));
}

// ─────────────────────────────────────────────────────────────────────────────
// TriggerValidationCycle — called on orchestration thread (non-blocking).
// Submits RunValidationCycle() to the worker pool.
// ─────────────────────────────────────────────────────────────────────────────
void IntegrityEngine::TriggerValidationCycle() {
    // Guard against concurrent cycles — only one allowed at a time.
    bool expected = false;
    if (!cycleInFlight_.compare_exchange_strong(expected, true,
                                                std::memory_order_acq_rel)) {
        return;  // previous cycle still running — skip this tick
    }

    {
        std::lock_guard lock(workMutex_);
        workQueue_.push([this]() {
            RunValidationCycle();
            cycleInFlight_.store(false, std::memory_order_release);
        });
    }
    workCv_.notify_one();
}

// ─────────────────────────────────────────────────────────────────────────────
// WorkerThreadBody — Integrity Worker Thread body.
// ─────────────────────────────────────────────────────────────────────────────
void IntegrityEngine::WorkerThreadBody() {
    // Integrity workers run at slightly below-normal priority to yield to
    // the orchestration thread without starving it.
    ::SetThreadPriority(::GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);

    while (true) {
        std::function<void()> task;
        {
            std::unique_lock lock(workMutex_);
            workCv_.wait(lock, [this] {
                return !workQueue_.empty() ||
                       workerStop_.load(std::memory_order_acquire);
            });

            if (workerStop_.load(std::memory_order_acquire) &&
                workQueue_.empty()) {
                break;
            }

            if (!workQueue_.empty()) {
                task = std::move(workQueue_.front());
                workQueue_.pop();
            }
        }

        if (task) task();
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// RunValidationCycle — runs on Integrity Worker Thread.
//
// Two-phase:
//   Phase A: ScanTick() — fast xxHash3 delta detection.
//   Phase B: Verify()   — full SHA-256 baseline comparison (if delta or
//                          fastScan disabled).
// ─────────────────────────────────────────────────────────────────────────────
void IntegrityEngine::RunValidationCycle() {
    totalCycles_.fetch_add(1u, std::memory_order_relaxed);

    if (!baseline_ || !baseline_->IsEstablished()) return;

    bool needFullVerify = !fastScanEnabled_;

    // ── Phase A: Fast xxHash3 tick scan ───────────────────────────────────────
    if (fastScanEnabled_ && scanner_) {
        const auto tickResult = scanner_->ScanTick();
        needFullVerify = tickResult.deltaDetected;

        if (!tickResult.deltaDetected && tickResult.scannedRegions > 0) {
            // Fast scan clean — post INTEGRITY_PASS at INFO severity to
            // avoid log spam.  The EventBus LOW queue handles this.
            char desc[128];
            std::snprintf(desc, sizeof(desc),
                "Fast scan PASS (%u regions, cycle #%llu)",
                tickResult.scannedRegions,
                static_cast<unsigned long long>(
                    totalCycles_.load(std::memory_order_relaxed)));

            struct IntegrityPayload { uint32_t status; uint32_t regionCount; };
            HelixEvent ev;
            ev.type     = EventType::INTEGRITY_PASS;
            ev.priority = EventPriority::LOW;
            ev.severity = HealthSeverity::INFO;
            ev.SetPayload(IntegrityPayload{
                static_cast<uint32_t>(IntegrityStatus::PASS),
                tickResult.scannedRegions});
            ev.SetDescription(desc);
            bus_.Post(ev);

            totalPass_.fetch_add(1u, std::memory_order_relaxed);
            healthMonitor_.UpdateFromIntegrityResult(IntegrityStatus::PASS);
            return;
        }
    }

    // ── Phase B: Full SHA-256 verification ────────────────────────────────────
    if (needFullVerify) {
        auto results = baseline_->Verify();
        PublishResults(results);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// PublishResults — post INTEGRITY_PASS or INTEGRITY_FAIL to EventBus
//                  and update HealthMonitor.
// ─────────────────────────────────────────────────────────────────────────────
void IntegrityEngine::PublishResults(const std::vector<VerifyResult>& results,
                                      bool /*fastScanOnly*/) {
    uint32_t failCount = 0;
    uint32_t passCount = 0;

    for (const auto& r : results) {
        if (r.status == IntegrityStatus::FAIL)  ++failCount;
        if (r.status == IntegrityStatus::PASS)  ++passCount;
    }

    const bool allPassed = (failCount == 0);

    if (allPassed) {
        // Post INTEGRITY_PASS.
        char desc[128];
        std::snprintf(desc, sizeof(desc),
            "SHA-256 PASS (%u regions, cycle #%llu)",
            passCount,
            static_cast<unsigned long long>(
                totalCycles_.load(std::memory_order_relaxed)));

        struct IntegrityPayload { uint32_t status; uint32_t regionCount; };
        HelixEvent ev;
        ev.type     = EventType::INTEGRITY_PASS;
        ev.priority = EventPriority::LOW;
        ev.severity = HealthSeverity::INFO;
        ev.SetPayload(IntegrityPayload{
            static_cast<uint32_t>(IntegrityStatus::PASS), passCount});
        ev.SetDescription(desc);
        bus_.Post(ev);

        totalPass_.fetch_add(1u, std::memory_order_relaxed);
        healthMonitor_.UpdateFromIntegrityResult(IntegrityStatus::PASS);

    } else {
        // Post one INTEGRITY_FAIL per failed region.
        for (const auto& r : results) {
            if (r.status != IntegrityStatus::FAIL) continue;

            char desc[256];
            std::snprintf(desc, sizeof(desc),
                "INTEGRITY VIOLATION: region '%s' — "
                "expected %s got %s",
                r.key.c_str(),
                r.expected.ToHexString().substr(0, 16).c_str(),
                r.observed.ToHexString().substr(0, 16).c_str());

            struct FailPayload {
                uint32_t status;
                uint32_t failCount;
                uint8_t  expectedPrefix[8];
                uint8_t  observedPrefix[8];
            };
            FailPayload fp{};
            fp.status    = static_cast<uint32_t>(IntegrityStatus::FAIL);
            fp.failCount = failCount;
            // Store first 8 bytes of each digest for quick comparison in logs.
            for (int i = 0; i < 8; ++i) {
                fp.expectedPrefix[i] = r.expected.bytes[static_cast<size_t>(i)];
                fp.observedPrefix[i] = r.observed.bytes[static_cast<size_t>(i)];
            }

            HelixEvent ev;
            ev.type     = EventType::INTEGRITY_FAIL;
            ev.priority = EventPriority::HIGH;
            ev.severity = HealthSeverity::ALERT;
            ev.SetPayload(fp);
            ev.SetDescription(desc);
            bus_.Post(ev);
        }

        totalFail_.fetch_add(1u, std::memory_order_relaxed);
        healthMonitor_.UpdateFromIntegrityResult(IntegrityStatus::FAIL);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Direct accessors
// ─────────────────────────────────────────────────────────────────────────────
BaselineManager& IntegrityEngine::GetBaselineManager() noexcept {
    return *baseline_;
}

CodeSectionVerifier& IntegrityEngine::GetCodeSectionVerifier() noexcept {
    return *codeVerifier_;
}

MemoryIntegrityScanner& IntegrityEngine::GetMemoryScanner() noexcept {
    return *scanner_;
}

} // namespace helix::integrity
