// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Plugin-ABI passthrough that rewrites the range-read strategy a stack
// reports for chosen roots. No shipped backend reports `MaterializeOnly` or
// `Unsupported`, so tests wrap a built stack in this layer to get those
// answers deterministically.
//
// Only the reported strategy changes: `root_info_for` and
// `list_address_roots` forward to the wrapped layer and patch
// `range_read_strategy` on the receiver-owned payload before the original
// completion fires. Every other slot is ovstorage's default passthrough, so
// the wrapped backend still serves the bytes (including range reads on a
// root that now reports `Unsupported`). The `list_address_roots` change
// stream, if any, is forwarded unpatched.
//
// Relies on `OVSTORAGE_PASSTHROUGH_VTABLE`, a data symbol of the ovstorage C
// runtime; build it only where that runtime is compiled into the test.

#pragma once

#include "ovstorage_cxx17.hpp"
#include "ovstorage_defaults.h"
#include "ovstorage_plugin.h"

#include <cstdlib>
#include <new>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ovstorage::usd_resolver::test_support
{

struct RangeStrategyOverride
{
    // Root URL exactly as the wrapped layer reports it in `RootInfo::root`.
    std::string rootUrl;
    OvStoragePlugin_RangeReadStrategy strategy;
};

namespace range_strategy_detail
{

using Overrides = std::vector<RangeStrategyOverride>;

// The default passthrough slots locate the wrapped layer by casting `state`
// to `OvStoragePlugin_LayerHandle *`, so `inner` MUST stay the first member.
struct State
{
    OvStoragePlugin_LayerHandle inner;
    Overrides* overrides;
};

// Per-call completion context. It owns a copy of the table so a completion
// never reads wrapper state the host may already have dropped.
struct Completion
{
    OvStoragePlugin_OnComplete onComplete;
    void* userData;
    Overrides overrides;
};

inline void patchRoot(const Overrides& overrides, OvStoragePlugin_RootInfo& info)
{
    const std::string_view root =
        info.root.ptr == nullptr ? std::string_view() : std::string_view(info.root.ptr, info.root.len);
    for (const auto& entry : overrides)
    {
        if (entry.rootUrl == root)
        {
            info.range_read_strategy = entry.strategy;
            return;
        }
    }
}

inline void completeRootInfoFor(int32_t status, void* result, OvStoragePlugin_Error* error, void* userData)
{
    auto* completion = static_cast<Completion*>(userData);
    if (status == OvStoragePlugin_FFI_STATUS_OK && result != nullptr)
    {
        patchRoot(completion->overrides, *static_cast<OvStoragePlugin_RootInfo*>(result));
    }
    const auto onComplete = completion->onComplete;
    void* const original = completion->userData;
    delete completion;
    onComplete(status, result, error, original);
}

inline void completeListAddressRoots(int32_t status, void* result, OvStoragePlugin_Error* error, void* userData)
{
    auto* completion = static_cast<Completion*>(userData);
    if (status == OvStoragePlugin_FFI_STATUS_OK && result != nullptr)
    {
        auto& roots = static_cast<OvStoragePlugin_ListAddressRootsResult*>(result)->snapshot.roots;
        for (std::size_t i = 0; i < roots.len; ++i)
        {
            patchRoot(completion->overrides, roots.ptr[i]);
        }
    }
    const auto onComplete = completion->onComplete;
    void* const original = completion->userData;
    delete completion;
    onComplete(status, result, error, original);
}

inline void rootInfoFor(void* state,
                        const OvStoragePlugin_RootInfoForRequest* request,
                        const OvStoragePlugin_CancelTokenFFI* cancel,
                        OvStoragePlugin_OnComplete onComplete,
                        void* userData)
{
    auto* self = static_cast<State*>(state);
    auto* completion = new Completion{ onComplete, userData, *self->overrides };
    OVSTORAGE_PASSTHROUGH_VTABLE.root_info_for(state, request, cancel, completeRootInfoFor, completion);
}

inline void listAddressRoots(void* state,
                             const OvStoragePlugin_ListAddressRootsRequest* request,
                             const OvStoragePlugin_CancelTokenFFI* cancel,
                             OvStoragePlugin_OnComplete onComplete,
                             void* userData)
{
    auto* self = static_cast<State*>(state);
    auto* completion = new Completion{ onComplete, userData, *self->overrides };
    OVSTORAGE_PASSTHROUGH_VTABLE.list_address_roots(state, request, cancel, completeListAddressRoots, completion);
}

// The state carries storage of its own, so the default `drop` (drop inner,
// `free` the block) would leak the table: release both explicitly.
inline void drop(void* state)
{
    auto* self = static_cast<State*>(state);
    self->inner.vtable->drop(self->inner.state);
    delete self->overrides;
    std::free(self);
}

inline const OvStoragePlugin_LayerVTableV1* vtable()
{
    static const OvStoragePlugin_LayerVTableV1 table = [] {
        OvStoragePlugin_LayerVTableV1 copy = OVSTORAGE_PASSTHROUGH_VTABLE;
        copy.root_info_for = rootInfoFor;
        copy.list_address_roots = listAddressRoots;
        copy.drop = drop;
        return copy;
    }();
    return &table;
}

} // namespace range_strategy_detail

// Wrap a built stack so the listed roots report the given strategies. The
// returned handle owns its own reference to the wrapped layer; `layer` may
// be dropped afterwards. Returns a null handle and sets `outMessage` on
// failure.
inline ovstorage_cxx17::Stack wrapWithRangeStrategies(
    const ovstorage_cxx17::StackRef& layer,
    std::vector<RangeStrategyOverride> overrides,
    std::string& outMessage)
{
    auto shared = layer.share();
    if (!shared)
    {
        outMessage = "share failed: " + shared.status().to_string();
        return {};
    }
    const OvStoragePlugin_LayerHandle inner = shared.value().release();

    auto* state = static_cast<range_strategy_detail::State*>(std::malloc(sizeof(range_strategy_detail::State)));
    if (state == nullptr)
    {
        inner.vtable->drop(inner.state);
        outMessage = "range-strategy wrapper state allocation failed";
        return {};
    }
    state->inner = inner;
    state->overrides = new range_strategy_detail::Overrides(std::move(overrides));

    OvStoragePlugin_LayerHandle wrapped{};
    wrapped.state = state;
    wrapped.vtable = range_strategy_detail::vtable();

    // The copied vtable satisfies adopt's trust check; the C import consumes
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
