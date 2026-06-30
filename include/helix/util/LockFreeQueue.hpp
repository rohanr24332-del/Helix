// include/helix/util/LockFreeQueue.hpp
// ─────────────────────────────────────────────────────────────────────────────
// Helix Adaptive Runtime Integrity Framework v3.0
// LockFreeQueue<T, Capacity> — bounded MPMC lock-free ring buffer.
//
// Algorithm: Dmitry Vyukov's classic MPMC queue.
// Reference: https://www.1024cores.net/home/lock-free-algorithms/queues/
//            bounded-mpmc-queue
//
// Constraints (from architecture §6.3, §7.2):
//   • Capacity must be a power of 2.
//   • Three queue instances are used: HIGH(256), NORMAL(1024), LOW(4096).
//   • TryPush / TryPop never block — callers handle overflow / empty
//     via the returned bool / std::optional.
//   • T must be trivially copyable (HelixEvent satisfies this).
//
// Memory model:
//   • Each Cell is aligned to a cache line (64 bytes) to prevent false sharing
//     between producer and consumer when Capacity is small.
//   • The enqueue and dequeue position counters are on separate cache lines.
// ─────────────────────────────────────────────────────────────────────────────
#pragma once

#include <atomic>
#include <array>
#include <cstddef>
#include <optional>
#include <type_traits>
#include <new>          // std::hardware_destructive_interference_size

namespace helix::util {

// ─────────────────────────────────────────────────────────────────────────────
// LockFreeQueue<T, Capacity>
// ─────────────────────────────────────────────────────────────────────────────
template<typename T, size_t Capacity>
class LockFreeQueue {
    static_assert((Capacity & (Capacity - 1)) == 0,
                  "LockFreeQueue: Capacity must be a power of 2");
    static_assert(Capacity >= 2,
                  "LockFreeQueue: Capacity must be at least 2");
    static_assert(std::is_trivially_copyable_v<T>,
                  "LockFreeQueue requires a trivially copyable element type");

    // ── Cell ────────────────────────────────────────────────────────────────
    // Each cell is cache-line padded to avoid false sharing between adjacent
    // cells when multiple threads access nearby slots simultaneously.
    struct alignas(64) Cell {
        std::atomic<size_t> sequence;
        T                   data;

        Cell() noexcept : sequence(0), data{} {}
    };

    static_assert(sizeof(Cell) >= 64,
                  "Cell is smaller than a cache line; review padding");

public:
    // ── Construction ────────────────────────────────────────────────────────

    LockFreeQueue() noexcept {
        for (size_t i = 0; i < Capacity; ++i) {
            buffer_[i].sequence.store(i, std::memory_order_relaxed);
        }
        enqueuePos_.store(0, std::memory_order_relaxed);
        dequeuePos_.store(0, std::memory_order_relaxed);
    }

    // Non-copyable, non-movable — shared via pointer.
    LockFreeQueue(const LockFreeQueue&)            = delete;
    LockFreeQueue& operator=(const LockFreeQueue&) = delete;
    LockFreeQueue(LockFreeQueue&&)                 = delete;
    LockFreeQueue& operator=(LockFreeQueue&&)      = delete;

    // ── Producer API ────────────────────────────────────────────────────────

    /// Attempt to enqueue a value.
    /// Returns true on success; false if the queue is full.
    /// May be called concurrently from multiple threads.
    [[nodiscard]] bool TryPush(const T& value) noexcept {
        size_t pos = enqueuePos_.load(std::memory_order_relaxed);

        for (;;) {
            Cell& cell = buffer_[pos & kMask];
            size_t seq  = cell.sequence.load(std::memory_order_acquire);
            intptr_t diff = static_cast<intptr_t>(seq)
                          - static_cast<intptr_t>(pos);

            if (diff == 0) {
                // Slot is available — try to claim it.
                if (enqueuePos_.compare_exchange_weak(
                        pos, pos + 1,
                        std::memory_order_relaxed,
                        std::memory_order_relaxed))
                {
                    cell.data = value;
                    cell.sequence.store(pos + 1, std::memory_order_release);
                    return true;
                }
                // CAS failed — another producer raced us; retry with fresh pos.
            } else if (diff < 0) {
                // The slot's sequence is behind where we expect it, which means
                // the queue is full.
                return false;
            } else {
                // Another producer already moved past this slot; reload pos.
                pos = enqueuePos_.load(std::memory_order_relaxed);
            }
        }
    }

    // ── Consumer API ────────────────────────────────────────────────────────

    /// Attempt to dequeue a value.
    /// Returns the value if successful; std::nullopt if the queue is empty.
    /// May be called concurrently from multiple threads.
    [[nodiscard]] std::optional<T> TryPop() noexcept {
        size_t pos = dequeuePos_.load(std::memory_order_relaxed);

        for (;;) {
            Cell& cell = buffer_[pos & kMask];
            size_t seq  = cell.sequence.load(std::memory_order_acquire);
            intptr_t diff = static_cast<intptr_t>(seq)
                          - static_cast<intptr_t>(pos + 1);

            if (diff == 0) {
                // Slot is ready — try to claim it.
                if (dequeuePos_.compare_exchange_weak(
                        pos, pos + 1,
                        std::memory_order_relaxed,
                        std::memory_order_relaxed))
                {
                    T value = cell.data;
                    // Advance sequence by Capacity to allow the slot to be
                    // reused by a producer after a full wrap-around.
                    cell.sequence.store(pos + Capacity,
                                        std::memory_order_release);
                    return value;
                }
                // CAS failed — another consumer raced us; retry.
            } else if (diff < 0) {
                // Sequence is behind; queue is empty from this consumer's view.
                return std::nullopt;
            } else {
                pos = dequeuePos_.load(std::memory_order_relaxed);
            }
        }
    }

    // ── Introspection (approximate, non-linearizable) ────────────────────────

    /// Approximate number of items in the queue.
    /// Not linearizable — suitable only for diagnostics and capacity checks.
    [[nodiscard]] size_t ApproximateSize() const noexcept {
        size_t enq = enqueuePos_.load(std::memory_order_relaxed);
        size_t deq = dequeuePos_.load(std::memory_order_relaxed);
        // Wrap-around safe because both are monotonically increasing.
        return (enq >= deq) ? (enq - deq) : 0u;
    }

    /// Returns true if ApproximateSize() == 0.  Not linearizable.
    [[nodiscard]] bool IsEmpty() const noexcept {
        return ApproximateSize() == 0u;
    }

    static constexpr size_t kCapacity = Capacity;

private:
    static constexpr size_t kMask = Capacity - 1;

    // Separate cache lines to prevent false sharing between enqueue / dequeue
    // counter updates and between the counters and the buffer itself.
    alignas(64) std::array<Cell, Capacity> buffer_;
    alignas(64) std::atomic<size_t>        enqueuePos_{0};
    alignas(64) std::atomic<size_t>        dequeuePos_{0};
};

// ─────────────────────────────────────────────────────────────────────────────
// Capacity aliases used by EventBus (from architecture §6.3)
// ─────────────────────────────────────────────────────────────────────────────
inline constexpr size_t kEventQueueHighCapacity   = 256;
inline constexpr size_t kEventQueueNormalCapacity = 1024;
inline constexpr size_t kEventQueueLowCapacity    = 4096;

} // namespace helix::util
