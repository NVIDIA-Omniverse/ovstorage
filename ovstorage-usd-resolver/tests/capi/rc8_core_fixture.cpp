// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Frozen API-1 consumer fixture, compiled against the frozen public C header at
// 7f06102e7ba30d52664a97764682ef21239320c6 (0.2 rc8 baseline). Do not include the
// live header here. The vtable and path payload are test-only, not an ovstorage SDK.
#define OVS_USD_RESOLVER_CORE_EXPORTS
#include "capi/rc8.h"

#include <cstring>

namespace
{
struct Vtable
{
    void (*release)(void*);
};

struct Handle
{
    void* state;
    const Vtable* vtable;
};

Handle active{};
thread_local const char* lastError = "";
} // namespace

extern "C" OVS_USD_RESOLVER_C_API uint32_t ovstorage_usd_resolver_api_version(void)
{
#ifdef OVS_TEST_WRONG_API_VERSION
    return OVS_USD_RESOLVER_API_VERSION + 1;
#else
    return OVS_USD_RESOLVER_API_VERSION;
#endif
}

extern "C" OVS_USD_RESOLVER_C_API ovstorage_usd_resolver_status_t ovstorage_usd_resolver_initialize(
    void* exported, const char* path)
{
    auto* handle = static_cast<Handle*>(exported);
    if (!handle || !handle->state || !handle->vtable || !path || !*path)
    {
        lastError = "[invalid-argument] expected a stack and OpenUSD path";
        return OVS_USD_RESOLVER_INVALID_ARGUMENT;
    }

    const auto taken = *handle;
    *handle = {};
    if (active.state || std::strcmp(path, static_cast<const char*>(taken.state)) != 0)
    {
        taken.vtable->release(taken.state);
        lastError = active.state ? "[already-initialized] a stack is already active"
                                 : "[build-mismatch] OpenUSD path mismatch (\xc3\xa9)";
        return active.state ? OVS_USD_RESOLVER_ALREADY_INITIALIZED : OVS_USD_RESOLVER_BUILD_MISMATCH;
    }
    active = taken;
    return OVS_USD_RESOLVER_OK;
}

extern "C" OVS_USD_RESOLVER_C_API const char* ovstorage_usd_resolver_last_error(void)
{
    return lastError;
}

extern "C" OVS_USD_RESOLVER_C_API ovstorage_usd_resolver_status_t ovstorage_usd_resolver_shutdown(int32_t* liveLeases)
{
    const auto taken = active;
    active = {};
    // A count above 255 exercises more than the low byte of the out-param.
    if (liveLeases)
        *liveLeases = taken.state ? 259 : 0;
    if (!taken.state)
        return OVS_USD_RESOLVER_OK;
    taken.vtable->release(taken.state);
    lastError = "[leases-live] fake leases remain";
    return OVS_USD_RESOLVER_LEASES_LIVE;
}
