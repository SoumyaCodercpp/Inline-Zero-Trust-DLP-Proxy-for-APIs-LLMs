#pragma once

#include <condition_variable>
#include <cstddef>
#include <functional>
#include <mutex>
#include <queue>
#include <thread>
#include <utility>
#include <vector>

using namespace std;

namespace dlp {

class ThreadPool {
public:
    static constexpr size_t kDefaultMaxQueueSize = 1024;

    explicit ThreadPool(size_t num_threads, size_t max_queue_size = kDefaultMaxQueueSize)
        : max_queue_size_(max_queue_size == 0 ? 1 : max_queue_size) {
        if (num_threads == 0) {
            num_threads = 1;
        }
        workers_.reserve(num_threads);
        for (size_t i = 0; i < num_threads; ++i) {
            workers_.emplace_back([this]() { worker_loop(); });
        }
    }

    ~ThreadPool() {
        shutdown();
    }

    ThreadPool(const ThreadPool&) = delete;
    ThreadPool& operator=(const ThreadPool&) = delete;

    bool submit(function<void()> task) {
        {
            lock_guard<mutex> lock(mutex_);
            if (stop_ || tasks_.size() >= max_queue_size_) {
                return false;
            }
            tasks_.push(move(task));
        }
        cv_.notify_one();
        return true;
    }

    void shutdown() {
        {
            lock_guard<mutex> lock(mutex_);
            if (stop_) {
                return;
            }
            stop_ = true;
        }
        cv_.notify_all();
        for (auto& t : workers_) {
            if (t.joinable()) {
                t.join();
            }
        }
    }

    size_t max_queue_size() const { return max_queue_size_; }

private:
    void worker_loop() {
        while (true) {
            function<void()> task;
            {
                unique_lock<mutex> lock(mutex_);
                cv_.wait(lock, [this]() { return stop_ || !tasks_.empty(); });
                if (stop_ && tasks_.empty()) {
                    return;
                }
                task = move(tasks_.front());
                tasks_.pop();
            }
            task();
        }
    }

    size_t max_queue_size_;
    vector<thread> workers_;
    queue<function<void()>> tasks_;
    mutex mutex_;
    condition_variable cv_;
    bool stop_ = false;
};

}  // namespace dlp
