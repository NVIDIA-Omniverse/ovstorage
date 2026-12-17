// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include <stdint.h>
#include <type_traits>

#include "ovstorage_usd_resolver/ovstorage_usd_resolver.h"

namespace
{
constexpr uint32_t kLiveApiVersion = OVS_USD_RESOLVER_API_VERSION;
} // namespace

namespace rc8_frozen
{
// Include the frozen rc8 header alongside the live header without modifying rc8.h.
// Only the C-linkage symbol names are prefixed so extern "C" declarations do not collide.
#undef OVS_USD_RESOLVER_API_VERSION
#undef OVS_USD_RESOLVER_C_API
#define ovstorage_usd_resolver_status_t rc8_status_t
#define ovstorage_usd_resolver_api_version rc8_api_version
#define ovstorage_usd_resolver_initialize rc8_initialize
#define ovstorage_usd_resolver_shutdown rc8_shutdown
#define ovstorage_usd_resolver_last_error rc8_last_error
#include "capi/rc8.h"
#undef ovstorage_usd_resolver_status_t
#undef ovstorage_usd_resolver_api_version
#undef ovstorage_usd_resolver_initialize
#undef ovstorage_usd_resolver_shutdown
#undef ovstorage_usd_resolver_last_error
} // namespace rc8_frozen

// Compile-only guard tying the live public header directly to the frozen rc8 header.
using Status = ovstorage_usd_resolver_status_t;
using FrozenStatus = rc8_frozen::rc8_status_t;
using StatusInt = std::underlying_type_t<Status>;
using FrozenStatusInt = std::underlying_type_t<FrozenStatus>;

static_assert(std::is_enum_v<Status> && std::is_enum_v<FrozenStatus>);
static_assert(sizeof(Status) == sizeof(int32_t) && sizeof(Status) == sizeof(FrozenStatus));
static_assert(std::is_same_v<StatusInt, FrozenStatusInt>);
static_assert(kLiveApiVersion == OVS_USD_RESOLVER_API_VERSION && kLiveApiVersion == 1);
static_assert(static_cast<StatusInt>(OVS_USD_RESOLVER_OK) == static_cast<FrozenStatusInt>(rc8_frozen::OVS_USD_RESOLVER_OK));
static_assert(static_cast<StatusInt>(OVS_USD_RESOLVER_INVALID_ARGUMENT) ==
              static_cast<FrozenStatusInt>(rc8_frozen::OVS_USD_RESOLVER_INVALID_ARGUMENT));
static_assert(static_cast<StatusInt>(OVS_USD_RESOLVER_NOT_FOUND) ==
              static_cast<FrozenStatusInt>(rc8_frozen::OVS_USD_RESOLVER_NOT_FOUND));
static_assert(static_cast<StatusInt>(OVS_USD_RESOLVER_BUILD_MISMATCH) ==
              static_cast<FrozenStatusInt>(rc8_frozen::OVS_USD_RESOLVER_BUILD_MISMATCH));
static_assert(static_cast<StatusInt>(OVS_USD_RESOLVER_TWO_OPENUSD) ==
              static_cast<FrozenStatusInt>(rc8_frozen::OVS_USD_RESOLVER_TWO_OPENUSD));
static_assert(static_cast<StatusInt>(OVS_USD_RESOLVER_ABI_MISMATCH) ==
              static_cast<FrozenStatusInt>(rc8_frozen::OVS_USD_RESOLVER_ABI_MISMATCH));
static_assert(static_cast<StatusInt>(OVS_USD_RESOLVER_LATE) ==
              static_cast<FrozenStatusInt>(rc8_frozen::OVS_USD_RESOLVER_LATE));
static_assert(static_cast<StatusInt>(OVS_USD_RESOLVER_ALREADY_INITIALIZED) ==
              static_cast<FrozenStatusInt>(rc8_frozen::OVS_USD_RESOLVER_ALREADY_INITIALIZED));
static_assert(static_cast<StatusInt>(OVS_USD_RESOLVER_LEASES_LIVE) ==
              static_cast<FrozenStatusInt>(rc8_frozen::OVS_USD_RESOLVER_LEASES_LIVE));
static_assert(static_cast<StatusInt>(OVS_USD_RESOLVER_INTERNAL) ==
              static_cast<FrozenStatusInt>(rc8_frozen::OVS_USD_RESOLVER_INTERNAL));
static_assert(std::is_same_v<decltype(&ovstorage_usd_resolver_api_version), decltype(&rc8_frozen::rc8_api_version)>);
static_assert(std::is_same_v<decltype(&ovstorage_usd_resolver_last_error), decltype(&rc8_frozen::rc8_last_error)>);
static_assert(std::is_same_v<decltype(&ovstorage_usd_resolver_initialize), Status (*)(void*, const char*)>);
static_assert(std::is_same_v<decltype(&rc8_frozen::rc8_initialize), FrozenStatus (*)(void*, const char*)>);
static_assert(std::is_same_v<decltype(&ovstorage_usd_resolver_shutdown), Status (*)(int32_t*)>);
static_assert(std::is_same_v<decltype(&rc8_frozen::rc8_shutdown), FrozenStatus (*)(int32_t*)>);
