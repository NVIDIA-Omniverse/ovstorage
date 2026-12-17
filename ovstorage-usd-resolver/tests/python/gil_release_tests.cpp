// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
#include "python/gil_release.hpp"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <future>
#include <mutex>
#include <thread>

using namespace ovstorage::usd_resolver::python;
using namespace std::chrono_literals;
namespace {
void check(bool value) { if (!value) std::abort(); }
struct Latch {
    std::mutex mutex;
    std::condition_variable cv;
    bool arrived = false, released = false;
    void block() {
        std::unique_lock lock(mutex);
        arrived = true;
        cv.notify_all();
        cv.wait(lock, [this] { return released; });
    }
    void wait() {
        std::unique_lock lock(mutex);
        cv.wait(lock, [this] { return arrived; });
    }
    void release() {
        std::lock_guard lock(mutex);
        released = true;
        cv.notify_all();
    }
};
Latch saving, restoring;
int state;
std::atomic<int> saves{0}, restores{0};
void* current() { return &state; }
void* absent() { return nullptr; }
void* other() { return &saves; }
void* save() { ++saves; saving.block(); return &state; }
void restore(void* token) { check(token == &state); ++restores; restoring.block(); }
void* fastSave() { ++saves; return &state; }
void fastRestore(void* token) { check(token == &state); ++restores; }
}
int main() {
    GilReleaseGate gate;
    GilRelease release(gate, save, restore, current, current);
    GilRelease retainedInstallation(gate, fastSave, fastRestore, current, current);
    GilRelease noGil(gate, save, restore, absent, nullptr);
    GilRelease wrongOwner(gate, save, restore, current, other);
    check(!GilRelease::enter(&noGil));
    check(!GilRelease::enter(&wrongOwner));
    gate.drain(); // Failed admissions have balanced their count.

    std::thread waiter([&] {
        auto* token = GilRelease::enter(&release);
        check(token == &state);
        GilRelease::leave(&release, token);
    });
    saving.wait();
    gate.close();

    // While an active wait is still draining, a continuation/overlapping wait
    // (including through a retained installation) remains admitted so it cannot
    // block holding the GIL and deadlock the in-flight waiter or drain().
    void* continuation = GilRelease::enter(&retainedInstallation);
    check(continuation == &state);
    GilRelease::leave(&retainedInstallation, continuation);

    auto drain = std::async(std::launch::async, [&] { gate.drain(); });
    check(drain.wait_for(50ms) == std::future_status::timeout);
    saving.release();
    restoring.wait();
    // The sole remaining waiter must keep drain() blocked until restore returns.
    check(drain.wait_for(50ms) == std::future_status::timeout);
    restoring.release();
    waiter.join();
    check(drain.wait_for(2s) == std::future_status::ready);
    check(saves == 2 && restores == 2);

    // Once closed and drained, admission stays closed permanently for every installation.
    check(!GilRelease::enter(&release));
    check(!GilRelease::enter(&retainedInstallation));
    GilRelease::leave(&release, nullptr);

    // Closing an idle gate rejects admission immediately.
    GilReleaseGate idleGate;
    GilRelease idleRelease(idleGate, fastSave, fastRestore, current, current);
    idleGate.close();
    idleGate.drain();
    check(!GilRelease::enter(&idleRelease));
    check(saves == 2 && restores == 2);
}
