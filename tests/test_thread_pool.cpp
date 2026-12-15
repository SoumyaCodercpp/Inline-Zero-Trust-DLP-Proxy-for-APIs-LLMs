#include "thread_pool.hpp"

#include <atomic>
#include <cassert>
#include <condition_variable>
#include <iostream>
#include <mutex>
#include <thread>
#include <vector>

using namespace std;
using dlp::ThreadPool;

namespace {

void test_normal_execution() {
    ThreadPool pool(2, 16);
    atomic<int> counter{0};

    for (int i = 0; i < 10; ++i) {
        bool ok = pool.submit([&counter]() { counter.fetch_add(1); });
        assert(ok);
    }

    pool.shutdown();
    assert(counter.load() == 10);
}

void test_queue_full_rejection() {
    ThreadPool pool(1, 2);
    mutex gate_mtx;
    condition_variable gate_cv;
    bool worker_entered = false;
    bool release_worker = false;

    // Task 1: occupies the single worker thread.
    assert(pool.submit([&]() {
        {
            lock_guard<mutex> lk(gate_mtx);
            worker_entered = true;
        }
        gate_cv.notify_all();
        unique_lock<mutex> lk(gate_mtx);
        gate_cv.wait(lk, [&]() { return release_worker; });
    }));

    // Wait until worker is actively running Task 1 so the queue is empty.
    {
        unique_lock<mutex> lk(gate_mtx);
        gate_cv.wait(lk, [&]() { return worker_entered; });
    }

    atomic<int> queued_done{0};
    // Task 2 & Task 3: fill the bounded queue (capacity = 2).
    assert(pool.submit([&]() { queued_done.fetch_add(1); }));
    assert(pool.submit([&]() { queued_done.fetch_add(1); }));

    // Task 4: queue is full -> must be rejected immediately.
    assert(!pool.submit([&]() { queued_done.fetch_add(1); }));

    {
        lock_guard<mutex> lk(gate_mtx);
        release_worker = true;
    }
    gate_cv.notify_all();
    pool.shutdown();

    assert(queued_done.load() == 2);
}

void test_concurrent_submissions() {
    ThreadPool pool(4, 256);
    atomic<int> accepted{0};
    atomic<int> executed{0};

    vector<thread> producers;
    for (int p = 0; p < 8; ++p) {
        producers.emplace_back([&]() {
            for (int i = 0; i < 25; ++i) {
                if (pool.submit([&]() { executed.fetch_add(1); })) {
                    accepted.fetch_add(1);
                }
            }
        });
    }
    for (auto& t : producers) {
        t.join();
    }

    pool.shutdown();
    assert(accepted.load() == 200);
    assert(executed.load() == 200);
}

void test_shutdown_rejects_new_tasks() {
    ThreadPool pool(2, 8);
    pool.shutdown();
    assert(!pool.submit([]() {}));
}

}  // namespace

int main() {
    test_normal_execution();
    test_queue_full_rejection();
    test_concurrent_submissions();
    test_shutdown_rejects_new_tasks();

    cout << "All ThreadPool bounded-queue tests passed!\n";
    return 0;
}
