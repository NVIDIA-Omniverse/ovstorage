// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#define main stack_latency_driver_main
#include "stack_latency.cpp"
#undef main

namespace {
void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

ov::Result<ov::Info> stat_error() {
    return ov::Status::error(OvStorage_Status_NotFound, "timing test");
}

struct InlineStat {
    mutable bool submitted = false;
    template <class Callback>
    void stat_async(const std::string&, const ov::StatOptions&, Callback callback) const {
        callback(stat_error());
        submitted = true;
    }
};

struct DeferredStat {
    mutable std::function<void(ov::Result<ov::Info>)> callback;
    template <class Callback>
    void stat_async(const std::string&, const ov::StatOptions&, Callback done) const {
        callback = std::move(done);
    }
};

void stat_timing_checks() {
    InlineStat inline_stack;
    Clock::time_point barrier_entered, barrier_left;
    auto inline_probe = time_stat(inline_stack, "object", [&] {
        require(inline_stack.submitted, "the barrier must follow stat_async submission");
        barrier_entered = Clock::now();
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        barrier_left = Clock::now();
    });
    require(inline_probe.before <= inline_probe.after && inline_probe.after <= barrier_entered,
            "an inline callback timestamp must precede the barrier");
    require(inline_probe.after < barrier_left, "stat latency must exclude barrier time");
    require(inline_probe.result.status().is(OvStorage_Status_NotFound),
            "stat errors must reach the caller");

    DeferredStat deferred_stack;
    Clock::time_point notified;
    auto deferred_probe = time_stat(deferred_stack, "object", [&] {
        require(static_cast<bool>(deferred_stack.callback), "stat must be submitted before notification");
        std::thread worker([&] { deferred_stack.callback(stat_error()); });
        worker.join();
        notified = Clock::now();
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    });
    require(deferred_probe.before <= deferred_probe.after && deferred_probe.after <= notified,
            "a worker callback timestamp must exclude the caller's delayed wait");
    require(deferred_probe.result.status().is(OvStorage_Status_NotFound),
            "worker callback errors must reach the caller");

    bool failed = false;
    try {
        time_stat(deferred_stack, "object", [] { throw std::runtime_error("notification failed"); });
    } catch (const std::runtime_error&) {
        failed = true;
    }
    require(failed, "notification errors must propagate");
    deferred_stack.callback(stat_error());
    deferred_stack.callback = {};

    const ov::Stack empty_stack;
    auto rejected = time_stat(empty_stack, "object", [] {});
    require(!rejected.result.ok(), "inline wrapper rejection must complete without hanging");
}

void proxy_environment_checks() {
    for (const char* name : {"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy",
                             "ALL_PROXY", "all_proxy"}) {
        require(std::getenv(name) != nullptr, "test requires poisoned proxy settings");
    }
    clear_proxy_environment();
    for (const char* name : {"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy",
                             "ALL_PROXY", "all_proxy"}) {
        require(std::getenv(name) == nullptr, "native driver must clear every proxy setting");
    }
}
} // namespace

int main() {
    try {
        stat_timing_checks();
        proxy_environment_checks();
        std::cout << "native stat timing and proxy environment checks passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
