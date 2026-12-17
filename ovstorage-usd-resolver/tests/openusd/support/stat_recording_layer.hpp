// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Plugin-ABI decorator that records each stat's requested field mask before
// forwarding it to the wrapped stack. It can model a provider that supplies
// modification times only when requested. Optional root_info_for overrides
// describe routes that cannot list or report write access only through stat.
// The wrapper shares the inner handle's state and finds its probe in a
// registry keyed by that state.

#pragma once

#include "ovstorage_cxx17.hpp"
#include "ovstorage_plugin.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace ovstorage::usd_resolver::test_support
{

// What the stats that reached the wrapped stack asked for.
struct StatFlagsProbe
{
    std::atomic<std::size_t> stats{ 0 };
    // Stats that set `StatOptions::versioned_address`.
    std::atomic<std::size_t> versionedAddress{ 0 };
    // Stats whose request was too short to carry the options; always 0 for a
    // producer built against this plugin ABI.
    std::atomic<std::size_t> withoutOptions{ 0 };
    // Configure before wrapping the stack.
    bool withholdUnrequestedMtime = false;
    bool routeCannotList = false;
    bool permissionsOnStatOnly = false;

    void recordFields(std::uint32_t fields)
    {
        std::lock_guard<std::mutex> lock(mutex);
        masks.push_back(fields);
    }

    std::vector<std::uint32_t> fieldMasks() const
    {
        std::lock_guard<std::mutex> lock(mutex);
        return masks;
    }

private:
    mutable std::mutex mutex;
    std::vector<std::uint32_t> masks;
};

namespace stat_recording_detail
{

struct State
{
    // Owned; its `state` is also the wrapper handle's state.
    OvStoragePlugin_LayerHandle inner;
    StatFlagsProbe* probe;
    // The wrapper handle's vtable: `inner`'s own table with the decorated
    // slots replaced. It lives as long as the handle that points at it.
    OvStoragePlugin_LayerVTableV1 vtable;
};

inline std::mutex& registryMutex()
{
    static std::mutex mutex;
    return mutex;
}

inline std::unordered_map<void*, State*>& registry()
{
    static std::unordered_map<void*, State*> states;
    return states;
}

inline State* lookup(void* state)
{
    std::lock_guard<std::mutex> lock(registryMutex());
    const auto found = registry().find(state);
    if (found == registry().end())
    {
        std::fputs("FAIL: stat-recording fixture called with an unregistered state\n", stderr);
        std::fflush(stderr);
        std::abort();
    }
    return found->second;
}

inline void drop(void* state)
{
    std::unique_ptr<State> self;
    {
        std::lock_guard<std::mutex> lock(registryMutex());
        const auto found = registry().find(state);
        if (found == registry().end())
        {
            std::fputs("FAIL: stat-recording fixture dropped an unregistered state\n", stderr);
            std::fflush(stderr);
            std::abort();
        }
        self.reset(found->second);
        registry().erase(found);
    }
    self->inner.vtable->drop(self->inner.state);
}

struct WithheldMtimeCompletion
{
    OvStoragePlugin_OnComplete onComplete;
    void* userData;
};

inline void completeWithoutMtime(int32_t status, void* result, OvStoragePlugin_Error* error, void* userData)
{
    std::unique_ptr<WithheldMtimeCompletion> completion(static_cast<WithheldMtimeCompletion*>(userData));
    if (status == OvStoragePlugin_FFI_STATUS_OK && result != nullptr)
    {
        static_cast<OvStoragePlugin_ObjectInfo*>(result)->mtime_unix_ms.present = false;
    }
    completion->onComplete(status, result, error, completion->userData);
}

struct RootInfoCompletion
{
    OvStoragePlugin_OnComplete onComplete;
    void* userData;
    const StatFlagsProbe& probe;
};

inline void completeRootInfo(int32_t status, void* result, OvStoragePlugin_Error* error, void* userData)
{
    std::unique_ptr<RootInfoCompletion> completion(static_cast<RootInfoCompletion*>(userData));
    if (status == OvStoragePlugin_FFI_STATUS_OK && result != nullptr)
    {
        auto& capabilities = static_cast<OvStoragePlugin_RootInfo*>(result)->capabilities;
        if (completion->probe.routeCannotList)
        {
            capabilities.supports_list = false;
            capabilities.wants_list_backed_stat = false;
        }
        if (completion->probe.permissionsOnStatOnly)
        {
            capabilities.supports_access_check = false;
            capabilities.populates_effective_permissions_on_stat = true;
        }
    }
    completion->onComplete(status, result, error, completion->userData);
}

inline void rootInfoFor(void* state,
                        const OvStoragePlugin_RootInfoForRequest* request,
                        const OvStoragePlugin_CancelTokenFFI* cancel,
                        OvStoragePlugin_OnComplete onComplete,
                        void* userData)
{
    auto* self = lookup(state);
    auto* completion = new RootInfoCompletion{ onComplete, userData, *self->probe };
    self->inner.vtable->root_info_for(state, request, cancel, completeRootInfo, completion);
}

inline void stat(void* state,
                 const OvStoragePlugin_StatRequest* request,
                 const OvStoragePlugin_CancelTokenFFI* cancel,
                 OvStoragePlugin_OnComplete onComplete,
                 void* userData)
{
    auto* self = lookup(state);
    ++self->probe->stats;
    bool withholdMtime = false;
    // Check the outer size before reading the options, and the options' own
    // size before reading their flags.
    if (request->struct_size >= offsetof(OvStoragePlugin_StatRequest, options) + sizeof(OvStoragePlugin_StatOptions)
        && request->options.struct_size >= sizeof(OvStoragePlugin_StatOptions))
    {
        const auto fields = request->options.fields;
        self->probe->recordFields(fields);
        withholdMtime = self->probe->withholdUnrequestedMtime && !(fields & OvStoragePlugin_InfoFields_MTIME_BITS);
        if (request->options.versioned_address)
        {
            ++self->probe->versionedAddress;
        }
    }
    else
    {
        ++self->probe->withoutOptions;
    }
    if (withholdMtime)
    {
        auto* completion = new WithheldMtimeCompletion{ onComplete, userData };
        self->inner.vtable->stat(state, request, cancel, completeWithoutMtime, completion);
        return;
    }
    self->inner.vtable->stat(state, request, cancel, onComplete, userData);
}

} // namespace stat_recording_detail

// The returned handle owns its own reference; `layer` may be dropped
// afterwards. `probe` must outlive the returned stack and every bridge built
// from it. Returns a null handle and sets outMessage on failure.
inline ovstorage_cxx17::Stack wrapRecordingStats(
    const ovstorage_cxx17::StackRef& layer,
    StatFlagsProbe& probe,
    std::string& outMessage)
{
    auto shared = layer.share();
    if (!shared)
    {
        outMessage = "share failed: " + shared.status().to_string();
        return {};
    }
    const OvStoragePlugin_LayerHandle inner = shared.value().release();
    // Copying the whole table needs one at least as large as this build's,
    // from the same plugin ABI.
    if (inner.vtable->struct_size < sizeof(OvStoragePlugin_LayerVTableV1)
        || inner.vtable->abi_version != OVSTORAGE_PLUGIN_ABI_VERSION)
    {
        outMessage = "wrapped layer vtable has struct_size " + std::to_string(inner.vtable->struct_size)
            + " and abi_version " + std::to_string(inner.vtable->abi_version) + "; this build expects "
            + std::to_string(sizeof(OvStoragePlugin_LayerVTableV1)) + " and "
            + std::to_string(OVSTORAGE_PLUGIN_ABI_VERSION);
        inner.vtable->drop(inner.state);
        return {};
    }

    auto* state = new (std::nothrow) stat_recording_detail::State{ inner, &probe, *inner.vtable };
    if (state == nullptr)
    {
        outMessage = "stat-recording wrapper state allocation failed";
        inner.vtable->drop(inner.state);
        return {};
    }
    state->vtable.struct_size = sizeof(state->vtable);
    state->vtable.drop = stat_recording_detail::drop;
    state->vtable.stat = stat_recording_detail::stat;
    if (probe.routeCannotList || probe.permissionsOnStatOnly)
    {
        // Every routing query goes through the decorated async slot.
        state->vtable.root_info_for = stat_recording_detail::rootInfoFor;
        state->vtable.root_info_for_cached = nullptr;
    }
    {
        std::lock_guard<std::mutex> lock(stat_recording_detail::registryMutex());
        if (!stat_recording_detail::registry().emplace(inner.state, state).second)
        {
            outMessage = "stat-recording wrapper state is already registered";
            delete state;
            inner.vtable->drop(inner.state);
            return {};
        }
    }

    OvStoragePlugin_LayerHandle wrapped{};
    wrapped.state = inner.state;
    wrapped.vtable = &state->vtable;

    // The complete vtable satisfies adopt's trust check; the C import consumes
    // wrapped on both success and failure.
    auto imported = ovstorage_cxx17::Stack::adopt(ovstorage_cxx17::SharedStack::from_raw(wrapped));
    if (!imported)
    {
        outMessage = "adopt failed: " + imported.status().to_string();
        return {};
    }
    return std::move(imported).value();
}

} // namespace ovstorage::usd_resolver::test_support
