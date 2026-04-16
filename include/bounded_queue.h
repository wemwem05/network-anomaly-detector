/*
 * bounded_queue.h -- Thread-safe, bounded, blocking producer-consumer queue.
 * Push blocks when full (backpressure), pop blocks when empty.
 * Shutdown unblocks all waiters for clean thread termination.
 */

#pragma once

#include <mutex>
#include <condition_variable>
#include <queue>
#include <cstddef>

template<typename T>
class BoundedQueue {
public:
    explicit BoundedQueue(std::size_t capacity)
        : capacity_(capacity) {}

    bool push(T item) {
        std::unique_lock<std::mutex> lock(mutex_);

        not_full_.wait(lock, [this] {
            return queue_.size() < capacity_ || shutdown_;
        });

        if (shutdown_) {
            return false;
        }

        queue_.push(std::move(item));

        lock.unlock();
        not_empty_.notify_one();

        return true;
    }

    bool pop(T& item) {
        std::unique_lock<std::mutex> lock(mutex_);

        not_empty_.wait(lock, [this] {
            return !queue_.empty() || shutdown_;
        });

        if (queue_.empty()) {
            return false;
        }

        item = std::move(queue_.front());
        queue_.pop();

        lock.unlock();
        not_full_.notify_one();

        return true;
    }

    void shutdown() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            shutdown_ = true;
        }
        not_empty_.notify_all();
        not_full_.notify_all();
    }

    std::size_t size() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return queue_.size();
    }

private:
    std::queue<T> queue_;
    std::size_t capacity_;
    bool shutdown_ = false;
    mutable std::mutex mutex_;
    std::condition_variable not_empty_;
    std::condition_variable not_full_;
};
