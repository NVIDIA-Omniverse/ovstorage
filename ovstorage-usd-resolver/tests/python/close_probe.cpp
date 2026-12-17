// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "../openusd/support/fake_storage_bridge.hpp"
#include "../openusd/support/host_stack_builder.hpp"
#include "../openusd/support/pending_sign_in_layer.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdlib>
#include <future>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

extern "C" {
typedef void (*ovs_python_trace_fn)(void*, const char*, const char*, const char*, const char*, const char*);
void* ovs_python_storage_adopt(void*, int, ovs_python_trace_fn, void*, int*, char*, std::size_t) noexcept;
void ovs_python_storage_destroy(void*) noexcept;
int ovs_python_set_default_storage_unscoped(void*, char*, std::size_t) noexcept;
}

#if defined(_WIN32)
#define PROBE_API extern "C" __declspec(dllexport)
#else
#define PROBE_API extern "C" __attribute__((visibility("default")))
#endif

// closeOwner takes ownership of the adopted bootstrap handle.
PROBE_API int ovs_test_close_cancels_held_operations(int (*closeOwner)(void*)) try
{
    namespace ovsr = ovstorage::usd_resolver;
    namespace support = ovsr::test_support;
    using namespace std::chrono_literals;

    bool passed = true;
    const auto require = [&](bool condition, const std::string& message) {
        if (!condition)
        {
            passed = false;
            std::cerr << "FAIL: " << message << '\n';
        }
    };
    const std::string layerText = "#usda 1.0\n";
    const std::vector<std::uint8_t> bytes(layerText.begin(), layerText.end());
    std::error_code fileError;
    auto statFile = support::createFakeLeaseFile("stat.usda", bytes, fileError);
    auto assetFile = support::createFakeLeaseFile("asset.usda", bytes, fileError);
    require(statFile && assetFile, "the pending-sign-in fixture creates both USD layers");
    if (!statFile || !assetFile) return 0;
    const auto statUrl = support::fileUrl(statFile->path());
    const auto assetUrl = support::fileUrl(assetFile->path());
    std::string message;
    auto registry = support::createHostRegistry(message);
    auto files = support::buildHostFileStack(registry, statFile->path().parent_path(), message);
    require(files && files.stat(statUrl).ok() && files.stat(assetUrl).ok(),
        "the file stack serves both pending-sign-in fixtures: " + message);
    if (!files) return 0;
    support::PendingSignInProbe probe;
    auto wrapped = support::wrapBehindPendingSignIn(files, probe, message);
    require(wrapped.valid(), "the pending-sign-in wrapper builds: " + message);
    if (!wrapped) return 0;
    auto shared = wrapped.share();
    require(shared.ok(), "the pending-sign-in wrapper can be exported: " + shared.status().to_string());
    if (!shared) return 0;
    auto box = shared.value().release();
    wrapped.reset();

    using TraceFields = std::array<std::string, 3>;
    struct TraceLog
    {
        std::mutex mutex;
        std::vector<TraceFields> events;
    } traces;
    auto record = [](void* data, const char* operation, const char* identifier, const char* code,
                      const char*, const char*) {
        auto& log = *static_cast<TraceLog*>(data);
        std::lock_guard lock(log.mutex);
        log.events.push_back({operation, identifier, code});
    };
    int consumed = 0;
    char error[2048]{};
    std::unique_ptr<void, decltype(&ovs_python_storage_destroy)> handle(
        ovs_python_storage_adopt(&box, 1, record, &traces, &consumed, error, sizeof(error)),
        ovs_python_storage_destroy);
    require(handle && consumed == 1, std::string("adopting the pending-sign-in stack succeeds: ") + error);
    if (!consumed) ovstorage_cxx17::SharedStack::from_raw(box);
    if (!handle) return 0;
    require(ovs_python_set_default_storage_unscoped(handle.get(), error, sizeof(error)) == 1,
        "the adopted pending-sign-in storage becomes the default");
    auto storage = ovsr::getDefaultResolverStorage();
    require(ovs_python_set_default_storage_unscoped(nullptr, error, sizeof(error)) == 1,
        "clearing the pending-sign-in default succeeds");
    require(storage && storage->resolveVerifiesExistence(), "the adopted storage verifies existence");
    if (!storage) return 0;

    auto stat = std::async(std::launch::async, [&] { return storage->resolveExistence(statUrl); });
    auto materialize = std::async(std::launch::async, [&] { return storage->materialize(assetUrl); });
    require(probe.waitForHeld(1, 1, 5s), "stat and materialize both reach the sign-in hold before release");

    auto close = std::async(std::launch::async, [&] { return closeOwner(handle.release()); });
    const auto completed = [](auto& call, const char* operation) {
        if (call.wait_for(10s) != std::future_status::ready)
        {
            std::cerr << "FAIL: " << operation << " did not return within ten seconds\n";
            std::abort();
        }
        return call.get();
    };
    require(completed(close, "closing the storage") == 1, "the caller closed the adopted storage");
    require(completed(stat, "resolveExistence").status.code == ovsr::StorageErrorCode::Cancelled,
        "closing the storage cancels the held existence check");
    auto result = completed(materialize, "materialize");
    require(result.status.code == ovsr::StorageErrorCode::Cancelled && !result.asset.valid(),
        "closing the storage cancels the held materialization without producing an asset");
    require(probe.cancelled == 2 && probe.served == 0 && probe.expired == 0,
        "both holds end by cancellation without serving a request or expiring");

    const auto& events = traces.events; // Both trace-producing calls have returned.
    for (const auto& event : {TraceFields{"stat.end", statUrl, "cancelled"},
                              TraceFields{"open_asset.end", assetUrl, "cancelled"}})
    {
        require(std::find(events.begin(), events.end(), event) != events.end(),
            "the Python trace callback receives cancelled for " + event[0] + " on " + event[1]);
    }
    require(storage->resolveExistence(statUrl).status.code == ovsr::StorageErrorCode::Unavailable,
        "an existence check after closing the storage reports unavailable");
    std::lock_guard lock(support::pending_sign_in_detail::registryMutex);
    require(support::pending_sign_in_detail::registry.empty(), "the adopted pending-sign-in layer was released");
    return passed ? 1 : 0;
}
catch (const std::exception& error)
{
    std::cerr << "FAIL: pending close fixture: " << error.what() << '\n';
    return 0;
}
