// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "ovstorage_usd_resolver/export.hpp"
#include "ovstorage_usd_resolver/ovstorage_usd_resolver.h"

#include <stddef.h>

#define OVS_USD_RESOLVER_OPENUSD_ENTRY_VERSION 1
#define OVS_USD_RESOLVER_OPENUSD_ENTRY_SYMBOL "ovstorage_usd_resolver_openusd_entry"

struct OvStoragePlugin_LayerHandle;

namespace ovstorage::usd_resolver
{
struct ResolverOptions;
struct ResolverStorageCreateResult;

namespace capi
{
struct OpenUsdEntryTable
{
    size_t struct_size;
    uint32_t version;

    // Both functions return ovstorage_usd_resolver_status_t values and write
    // untagged, NUL-terminated UTF-8 diagnostics into the caller's buffer.
    // install takes ownership on entry and disposes of the stack exactly once,
    // including on failure. INVALID_ARGUMENT is reserved for core's preflight.
    int32_t (*install)(OvStoragePlugin_LayerHandle stack, const char* runtimeDirectoryUtf8,
                       char* message, size_t capacity);
    int32_t (*shutdown)(int32_t* liveLeases, char* message, size_t capacity);

    // Same-build C++ slots used only by the Python bootstrap.
    ResolverStorageCreateResult (*adoptExportedStack)(OvStoragePlugin_LayerHandle, ResolverOptions);
    ResolverStorageCreateResult (*createStorageFromConfig)(const char* configUtf8, const char* pluginDirectoryUtf8,
                                                           ResolverOptions);
};
} // namespace capi
} // namespace ovstorage::usd_resolver

// Returns a process-lifetime table, or nullptr for an unsupported version.
extern "C" OVS_USD_RESOLVER_OPENUSD_API const ovstorage::usd_resolver::capi::OpenUsdEntryTable*
ovstorage_usd_resolver_openusd_entry(uint32_t version);
