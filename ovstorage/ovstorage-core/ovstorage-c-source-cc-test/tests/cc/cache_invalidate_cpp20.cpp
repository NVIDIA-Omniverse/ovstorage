// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Runtime round trip of the C++20 wrapper's
// `LayerHandle::invalidate_cached_metadata_subtree` against a probe vtable.
// The header-conformance TU only type-checks the method's signature; a
// same-signature miswire in the inline wrapper or broken awaiter plumbing
// would still compile, so this driver executes it: the sweep is reached by
// `co_await`, the probe slot asserts the address it received, and both
// completion and cancellation resume the coroutine with the matching result.
// The C verb's own cancellation contract lives in `cache_cancel_c.c`; this
// TU covers the wrapper layered above it.

#include "ovstorage.hpp"

#include "ovstorage_defaults.h"

#include <cstddef>
#include <iostream>
#include <string>

namespace {

struct RecordingLayer {
    std::size_t calls = 0;
    std::string last_prefix;
};

OvStoragePlugin_Error* record_invalidate(void* state,
                                         const OvStoragePlugin_Str* prefix)
{
    auto* layer = static_cast<RecordingLayer*>(state);
    ++layer->calls;
    layer->last_prefix.assign(prefix->ptr, prefix->len);
    return nullptr;
}

// One coroutine per scenario, so the wrapper's awaiter handshake and chained
// resumption run for every outcome — not just the C call underneath.
ovstorage::task<void> sweep(const ovstorage::LayerHandle& layer,
                            const ovstorage::CancelToken* cancel)
{
    co_return co_await layer.invalidate_cached_metadata_subtree(
        "test://cached/subtree", cancel);
}

}  // namespace

extern "C" int ovstorage_c_source_cache_invalidate_cpp20();

extern "C" int ovstorage_c_source_cache_invalidate_cpp20()
{
    OvStoragePlugin_LayerVTableV1 vtable = OVSTORAGE_UNSUPPORTED_VTABLE;
    vtable.invalidate_cached_metadata_subtree = record_invalidate;
    RecordingLayer state;
    OvStoragePlugin_LayerHandle raw{};
    raw.state = &state;
    raw.vtable = &vtable;
    auto imported = ovstorage::LayerHandle::import_handle(raw);
    if (!imported) {
        std::cerr << "import_handle failed with status "
                  << static_cast<int>(imported.error().code()) << '\n';
        return 1;
    }
    const ovstorage::LayerHandle& layer = imported.value();

    // Completion: the probe slot runs once with the exact address, and the
    // coroutine resumes with success.
    auto swept = ovstorage::sync_wait(sweep(layer, nullptr));
    if (!swept) {
        std::cerr << "invalidate_cached_metadata_subtree failed with status "
                  << static_cast<int>(swept.error().code()) << '\n';
        return 1;
    }
    if (state.calls != 1 || state.last_prefix != "test://cached/subtree") {
        std::cerr << "the invalidation slot saw " << state.calls
                  << " call(s), last prefix `" << state.last_prefix << "`\n";
        return 1;
    }

    // Cancellation: a pre-cancelled token skips the sweep, and the coroutine
    // resumes with Cancelled.
    ovstorage::CancelToken cancel;
    cancel.cancel();
    auto cancelled = ovstorage::sync_wait(sweep(layer, &cancel));
    if (cancelled) {
        std::cerr << "a pre-cancelled sweep reported success\n";
        return 1;
    }
    if (cancelled.error().code() != OvStorage_Status_Cancelled) {
        std::cerr << "a pre-cancelled sweep reported status "
                  << static_cast<int>(cancelled.error().code()) << '\n';
        return 1;
    }
    if (state.calls != 1) {
        std::cerr << "a pre-cancelled sweep still ran the slot\n";
        return 1;
    }
    return 0;
}
