// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "unrouted_stack.hpp"

#include "ovstorage_plugin.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace ovstorage::usd_resolver::test_support
{

struct PendingSignInProbe
{
    explicit PendingSignInProbe(std::chrono::milliseconds timeout = std::chrono::seconds(20)) : holdTimeout(timeout) {}

    const std::chrono::milliseconds holdTimeout;
    std::atomic<std::size_t> heldStats{ 0 };
    std::atomic<std::size_t> heldMaterializes{ 0 };
    std::atomic<std::size_t> cancelled{ 0 };
    std::atomic<std::size_t> served{ 0 };
    std::atomic<std::size_t> expired{ 0 };

    bool waitForHeld(std::size_t stats, std::size_t materializes, std::chrono::milliseconds timeout)
    {
        std::unique_lock<std::mutex> lock(mutex);
        return changed.wait_for(lock, timeout, [&] { return heldStats >= stats && heldMaterializes >= materializes; });
    }

    void recordHeld(std::atomic<std::size_t>& counter)
    {
        std::lock_guard<std::mutex> lock(mutex);
        ++counter;
        changed.notify_all();
    }

private:
    std::mutex mutex;
    std::condition_variable changed;
};

namespace pending_sign_in_detail
{

struct State
{
    ovstorage_cxx17::SharedStack inner;
    UnroutedStack unrouted;
    PendingSignInProbe& probe;
    OvStoragePlugin_LayerVTableV1 vtable;
    std::mutex workersMutex;
    std::vector<std::thread> workers;
};

// Forwarded slots receive the original state pointer, so only the decorated slots need this lookup.
inline std::mutex registryMutex;
inline std::unordered_map<void*, std::unique_ptr<State>> registry;

inline State& lookup(void* state)
{
    std::lock_guard<std::mutex> lock(registryMutex);
    return *registry.at(state);
}

inline void drop(void* state)
{
    std::unique_ptr<State> self;
    {
        std::lock_guard<std::mutex> lock(registryMutex);
        self = std::move(registry.at(state));
        registry.erase(state);
    }
    // A caller can release the stack as soon as the worker delivers its completion.
    std::lock_guard<std::mutex> lock(self->workersMutex);
    for (auto& worker : self->workers)
    {
        worker.join();
    }
}

struct Wakeup
{
    std::mutex mutex;
    std::condition_variable changed;
    bool cancelled = false;

    static void wake(void* data)
    {
        auto& self = *static_cast<Wakeup*>(data);
        std::lock_guard<std::mutex> lock(self.mutex);
        self.cancelled = true;
        self.changed.notify_one();
    }
};

struct Hold
{
    State& state;
    std::atomic<std::size_t>& counter;
    OvStoragePlugin_OnComplete onComplete;
    void* userData;
    OvStoragePlugin_CancelTokenFFI token;
};

inline OvStoragePlugin_CancelTokenFFI cloneToken(const OvStoragePlugin_CancelTokenFFI* cancel)
{
    if (!cancel)
    {
        return {};
    }
    auto token = *cancel;
    token.state = cancel->clone(cancel->state);
    return token;
}

// The native slot may call back inline or later. Only its owned error and the cloned token
// cross onto the worker; the borrowed request never leaves the original slot invocation.
inline void captureError(std::int32_t status, void* result, OvStoragePlugin_Error* error, void* data)
{
    std::unique_ptr<Hold> hold(static_cast<Hold*>(data));
    if (!error)
    {
        std::fputs("FAIL: pending-sign-in fixture expected an error from its unrouted stack\n", stderr);
        std::abort();
    }
    const auto originalCode = error->code;
    error->code = OvStoragePlugin_ErrorCode_Cancelled;
    auto& state = hold->state;
    std::lock_guard<std::mutex> lock(state.workersMutex);
    state.workers.emplace_back([hold = std::move(hold), status, result, error, originalCode] {
        const auto& token = hold->token;
        auto& probe = hold->state.probe;
        Wakeup wakeup;
        const auto subscription = token.state ? token.register_callback(token.state, Wakeup::wake, &wakeup) : 0;
        probe.recordHeld(hold->counter);
        {
            std::unique_lock<std::mutex> waitLock(wakeup.mutex);
            if (wakeup.changed.wait_for(waitLock, probe.holdTimeout, [&] { return wakeup.cancelled; }))
            {
                ++probe.cancelled;
            }
            else
            {
                error->code = originalCode;
                ++probe.expired;
            }
        }
        if (token.state)
        {
            token.unregister_callback(token.state, subscription);
        }
        hold->onComplete(status, result, error, hold->userData);
        if (token.state)
        {
            token.drop(token.state);
        }
    });
}

inline void stat(void* state, const OvStoragePlugin_StatRequest* request,
                 const OvStoragePlugin_CancelTokenFFI* cancel,
                 OvStoragePlugin_OnComplete onComplete, void* userData)
{
    auto& self = lookup(state);
    const auto& unrouted = self.unrouted.stack.raw();
    auto* hold = new Hold{ self, self.probe.heldStats, onComplete, userData, cloneToken(cancel) };
    unrouted.vtable->stat(unrouted.state, request, nullptr, captureError, hold);
}

inline void materialize(void* state, const OvStoragePlugin_ReadRequest* request,
                        const OvStoragePlugin_CancelTokenFFI* cancel,
                        OvStoragePlugin_OnComplete onComplete, void* userData)
{
    auto& self = lookup(state);
    const auto& unrouted = self.unrouted.stack.raw();
    auto* hold = new Hold{ self, self.probe.heldMaterializes, onComplete, userData, cloneToken(cancel) };
    unrouted.vtable->materialize(unrouted.state, request, nullptr, captureError, hold);
}

inline void read(void* state, const OvStoragePlugin_ReadRequest* request,
                 const OvStoragePlugin_CancelTokenFFI* cancel,
                 OvStoragePlugin_OnComplete onComplete, void* userData)
{
    auto& self = lookup(state);
    ++self.probe.served;
    self.inner.raw().vtable->read(state, request, cancel, onComplete, userData);
}

} // namespace pending_sign_in_detail

// The probe must outlive the decorated stack and every operation on it.
inline ovstorage_cxx17::Stack wrapBehindPendingSignIn(const ovstorage_cxx17::StackRef& layer, PendingSignInProbe& probe,
                                                      std::string& outMessage)
{
    namespace detail = pending_sign_in_detail;
    auto shared = layer.share();
    if (!shared)
    {
        outMessage = "share failed: " + shared.status().to_string();
        return {};
    }
    const auto inner = shared.value().raw();
    if (inner.vtable->struct_size < sizeof(OvStoragePlugin_LayerVTableV1)
        || inner.vtable->abi_version != OVSTORAGE_PLUGIN_ABI_VERSION)
    {
        outMessage = "incompatible pending-sign-in layer vtable";
        return {};
    }
    UnroutedStack unrouted;
    if (!buildUnroutedStack(unrouted, outMessage))
    {
        return {};
    }
    std::unique_ptr<detail::State> state(new (std::nothrow) detail::State{
        std::move(shared).value(), std::move(unrouted), probe, *inner.vtable, {}, {} });
    if (!state)
    {
        outMessage = "pending-sign-in layer allocation failed";
        return {};
    }
    state->vtable.struct_size = sizeof(state->vtable);
    state->vtable.drop = detail::drop;
    state->vtable.stat = detail::stat;
    state->vtable.materialize = detail::materialize;
    state->vtable.read = detail::read;
    OvStoragePlugin_LayerHandle wrapped{ inner.state, &state->vtable };
    {
        std::lock_guard<std::mutex> lock(detail::registryMutex);
        if (!detail::registry.try_emplace(inner.state, std::move(state)).second)
        {
            outMessage = "pending-sign-in layer already registered";
            return {};
        }
    }
    auto adopted = ovstorage_cxx17::Stack::adopt(ovstorage_cxx17::SharedStack::from_raw(wrapped));
    if (!adopted)
    {
        outMessage = "adopt failed: " + adopted.status().to_string();
        return {};
    }
    return std::move(adopted).value();
}

} // namespace ovstorage::usd_resolver::test_support
