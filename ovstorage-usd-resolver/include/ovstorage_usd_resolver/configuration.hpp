// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "ovstorage_usd_resolver/export.hpp"
#include "ovstorage_usd_resolver/storage_bridge.hpp"

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace ovstorage::usd_resolver
{

struct ResolverTraceEvent
{
    std::string operation;
    // Diagnostic-only identifier. URI userinfo, query/fragment values, and
    // SDF format arguments are removed before the event reaches the sink.
    std::string identifier;
    // Provider messages are redacted at the trace boundary when they contain
    // URI-shaped tokens. Neither field is suitable for replaying an operation.
    StorageStatus status;
    std::string message;
};

using StorageBridgeFactory = std::function<std::unique_ptr<StorageBridge>()>;
// May be invoked concurrently by resolver calls; hosts own sink synchronization.
using ResolverTraceSink = std::function<void(const ResolverTraceEvent&)>;

struct ResolverOptions
{
    std::vector<std::string> remoteUriSchemes;
    // Per-stage/job isolation key used by hosts that run multiple
    // storages side-by-side. Not a security boundary — see
    // docs/configuration.md.
    std::string isolationKey;
    // Called by the resolver when it creates storage state for a resolver
    // context. The resolver owns the returned bridge for that context.
    StorageBridgeFactory storageBridgeFactory;
    ResolverTraceSink traceSink;

    // Legacy-compatible Resolve() behavior. When enabled, claimed remote
    // identifiers are statted through the context-bound bridge before a
    // resolved path is returned. Success and authoritative NotFound results
    // are cached per ResolverStorage; other failures preserve the claimed
    // path and are never cached as absence. Resolve()'s own check reuses a
    // cached Success for the positive TTL but never a cached NotFound, since
    // its caller may have just created the object through another client; the
    // MDL look-here-first and remote search-root probes reuse a NotFound for
    // the negative TTL.
    bool resolveVerifiesExistence = false;
    std::chrono::milliseconds resolveExistencePositiveTtl{ 5000 };
    std::chrono::milliseconds resolveExistenceNegativeTtl{ 1000 };
    std::size_t resolveExistenceCacheMaxEntries = 4096;
};

// Populate a ResolverOptions with the current defaults (the
// first-release URI schemes, unavailable bridge factory, no trace
// sink). There is no resolver-owned on-disk cache, so no path
// parameter — the concrete ovstorage bridge decides where
// materialized bytes live and returns a lease over them.
OVS_USD_RESOLVER_CORE_API ResolverOptions defaultResolverOptions();

OVS_USD_RESOLVER_CORE_API StorageStatus validateResolverOptions(const ResolverOptions& options);
OVS_USD_RESOLVER_CORE_API bool supportsRemoteScheme(const ResolverOptions& options, std::string_view scheme);
OVS_USD_RESOLVER_CORE_API bool hasTraceSink(const ResolverOptions& options);
OVS_USD_RESOLVER_CORE_API std::unique_ptr<StorageBridge> createStorageBridge(const ResolverOptions& options);
OVS_USD_RESOLVER_CORE_API StorageBridgeFactory unavailableStorageBridgeFactory(std::string reason);

// Process-wide hook the resolver calls on the waiting thread around each
// blocking wait, including bridge construction/calls, coalesced requests and the
// C API's serialized initialization and shutdown. A host whose bridge may
// need the waiting thread to give something up first installs one. The Kit wheel
// installs a hook that releases the GIL, so that a Python-owned layer can
// run on an ovstorage worker while a GIL-holding caller waits for it (#315).
//
// `enter` runs before the wait and returns a token that `leave` receives
// after it, on the same thread; neither may throw. The resolver never calls
// either while holding a lock that protects the wait. A nested wait already
// covered by such a lock does not call the hook again. Other nested waits on
// the same thread can call the hook again: `enter` must cope with having
// already given up what it releases (the Python hook then does nothing).
//
// Installing a hook affects scopes entered afterwards; a scope leaves
// through the hook it entered with. A hook whose `enter` or `leave` is null,
// including a default-constructed one, clears it. The installer keeps
// `userData` and the functions valid until it clears the hook and every
// scope already entered has left.
struct BlockingWaitHook
{
    void* (*enter)(void* userData) = nullptr;
    void (*leave)(void* userData, void* token) = nullptr;
    void* userData = nullptr;
};

OVS_USD_RESOLVER_CORE_API void setBlockingWaitHook(const BlockingWaitHook& hook);

} // namespace ovstorage::usd_resolver
