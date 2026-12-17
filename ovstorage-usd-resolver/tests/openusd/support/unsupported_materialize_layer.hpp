// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Plugin-ABI decorator that makes read_local_file report Unsupported or an
// injected error while every other operation reaches the wrapped layer. An
// optional access probe forces a denial without per-operation denied bits.
// Uses exported stack handles only, so the same fixture works with compiled
// C sources and with a prebuilt C API library.
//
// The wrapper shares the wrapped handle's state and starts from a copy of its
// complete vtable, replacing only `drop`, `read`, `materialize` and
// `check_access`. Every other slot, including any slot a later plugin ABI
// appends, is the wrapped layer's own implementation, so the fixture carries
// no list of slots to keep in step with `OvStoragePlugin_LayerVTableV1`. The
// replaced slots find the wrapper's own state through a registry keyed by the
// shared state pointer.

#pragma once

#include "unrouted_stack.hpp"

#include "ovstorage_cxx17.hpp"
#include "ovstorage_plugin.h"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <unordered_map>
#include <utility>

namespace ovstorage::usd_resolver::test_support
{

struct MaterializeErrorProbe
{
    OvStoragePlugin_ErrorCode code;
    std::size_t materializeCalls = 0;
    std::size_t readCalls = 0;
};

struct WriteAccessDecisionProbe
{
    std::size_t checkAccessCalls = 0;
    bool reasonPresent = false;
};

namespace unsupported_materialize_detail
{

struct State
{
    // Owned; its `state` is also the wrapper handle's state.
    OvStoragePlugin_LayerHandle inner;
    // Answers materialize with the error the probe's code replaces.
    UnroutedStack unrouted;
    MaterializeErrorProbe* probe;
    WriteAccessDecisionProbe* accessProbe;
    // The wrapper handle's vtable: `inner`'s own table with the decorated
    // slots replaced. It lives as long as the handle that points at it.
    OvStoragePlugin_LayerVTableV1 vtable;
};

// Wrapper state by shared state pointer. An entry lives from wrapping until
// the host drops the wrapper handle.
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
        std::fputs("FAIL: unsupported-materialize fixture called with an unregistered state\n", stderr);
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
            std::fputs("FAIL: unsupported-materialize fixture dropped an unregistered state\n", stderr);
            std::fflush(stderr);
            std::abort();
        }
        self.reset(found->second);
        registry().erase(found);
    }
    self->inner.vtable->drop(self->inner.state);
}

struct Completion
{
    OvStoragePlugin_OnComplete onComplete;
    void* userData;
    OvStoragePlugin_ErrorCode code;
};

inline void completeMaterialize(int32_t status, void* result, OvStoragePlugin_Error* error, void* userData)
{
    auto* completion = static_cast<Completion*>(userData);
    if (error == nullptr)
    {
        std::fputs("FAIL: unsupported-materialize fixture expected the unrouted file stack to return an error\n",
            stderr);
        std::fflush(stderr);
        std::abort();
    }
    // Preserve the producer's error allocation and change only its identity.
    error->code = completion->code;
    const auto onComplete = completion->onComplete;
    void* const original = completion->userData;
    delete completion;
    onComplete(status, result, error, original);
}

inline void materialize(void* state,
                        const OvStoragePlugin_ReadRequest* request,
                        const OvStoragePlugin_CancelTokenFFI* cancel,
                        OvStoragePlugin_OnComplete onComplete,
                        void* userData)
{
    auto* self = lookup(state);
    if (self->probe != nullptr)
    {
        ++self->probe->materializeCalls;
    }
    const auto code = self->probe != nullptr ? self->probe->code : OvStoragePlugin_ErrorCode_Unsupported;
    auto* completion = new Completion{ onComplete, userData, code };
    // The unrouted stack's only root is an empty directory of its own, so it
    // rejects every address the test uses. Let its native operation consume the
    // request and allocate the error in the ABI allocator; neither action relies
    // on helper symbols exported by a particular storage.
    const auto& unrouted = self->unrouted.stack.raw();
    unrouted.vtable->materialize(unrouted.state, request, cancel, completeMaterialize, completion);
}

inline void read(void* state,
                 const OvStoragePlugin_ReadRequest* request,
                 const OvStoragePlugin_CancelTokenFFI* cancel,
                 OvStoragePlugin_OnComplete onComplete,
                 void* userData)
{
    auto* self = lookup(state);
    if (self->probe != nullptr)
    {
        ++self->probe->readCalls;
    }
    self->inner.vtable->read(state, request, cancel, onComplete, userData);
}

struct AccessCompletion
{
    OvStoragePlugin_OnComplete onComplete;
    void* userData;
    WriteAccessDecisionProbe* probe;
};

inline void completeCheckAccess(int32_t status, void* result, OvStoragePlugin_Error* error, void* userData)
{
    auto* completion = static_cast<AccessCompletion*>(userData);
    if (error == nullptr && result != nullptr)
    {
        auto* decision = static_cast<OvStoragePlugin_AccessDecision*>(result);
        decision->allowed = false;
        decision->denied_ops = {};
        // Preserve the producer's result and reason allocations unchanged.
        completion->probe->reasonPresent = decision->reason.present;
    }
    const auto onComplete = completion->onComplete;
    void* const original = completion->userData;
    delete completion;
    onComplete(status, result, error, original);
}

inline void checkAccess(void* state,
                        const OvStoragePlugin_CheckAccessRequest* request,
                        const OvStoragePlugin_CancelTokenFFI* cancel,
                        OvStoragePlugin_OnComplete onComplete,
                        void* userData)
{
    auto* self = lookup(state);
    if (self->accessProbe == nullptr)
    {
        self->inner.vtable->check_access(state, request, cancel, onComplete, userData);
        return;
    }
    ++self->accessProbe->checkAccessCalls;
    auto* completion = new AccessCompletion{ onComplete, userData, self->accessProbe };
    self->inner.vtable->check_access(state, request, cancel, completeCheckAccess, completion);
}

} // namespace unsupported_materialize_detail

// The returned handle owns its own reference; layer may be dropped afterwards.
// Optional probes inject a materialization error or access denial and count
// calls; they must outlive the returned stack and every bridge built from it.
// Returns a null handle and sets outMessage on failure.
inline ovstorage_cxx17::Stack wrapWithoutLocalMaterialization(
    const ovstorage_cxx17::StackRef& layer,
    std::string& outMessage,
    MaterializeErrorProbe* probe = nullptr,
    WriteAccessDecisionProbe* accessProbe = nullptr)
{
    auto shared = layer.share();
    if (!shared)
    {
        outMessage = "share failed: " + shared.status().to_string();
        return {};
    }
    // completeMaterialize changes only the error's code, preserving allocator
    // ownership without depending on storage data symbols.
    UnroutedStack unrouted;
    if (!buildUnroutedStack(unrouted, outMessage))
    {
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

    auto* state = new (std::nothrow) unsupported_materialize_detail::State{
        inner, std::move(unrouted), probe, accessProbe, *inner.vtable };
    if (state == nullptr)
    {
        outMessage = "unsupported-materialize wrapper state allocation failed";
        inner.vtable->drop(inner.state);
        return {};
    }
    state->vtable.struct_size = sizeof(state->vtable);
    state->vtable.drop = unsupported_materialize_detail::drop;
    state->vtable.read = unsupported_materialize_detail::read;
    state->vtable.materialize = unsupported_materialize_detail::materialize;
    state->vtable.check_access = unsupported_materialize_detail::checkAccess;
    {
        std::lock_guard<std::mutex> lock(unsupported_materialize_detail::registryMutex());
        if (!unsupported_materialize_detail::registry().emplace(inner.state, state).second)
        {
            outMessage = "unsupported-materialize wrapper state is already registered";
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
