// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "ovstorage_usd_resolver/export.hpp"
#include "ovstorage_usd_resolver/storage.hpp"

#include <pxr/pxr.h>
#include <pxr/usd/ar/defineResolverContext.h>
#include <pxr/usd/ar/resolverContext.h>
#include <pxr/usd/ar/resolverContextBinder.h>

#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ovstorage::usd_resolver
{

// ArResolverContext compares this type via typeid, so its typeinfo must keep
// default visibility. TYPE_VISIBLE is empty on Windows, where type_info
// compares by name and hosts may include this header without linking the plugin.
class OVS_USD_RESOLVER_TYPE_VISIBLE OpenUsdResolverContext
{
public:
    OpenUsdResolverContext() = default;

    OpenUsdResolverContext(std::shared_ptr<ResolverStorage> storage, std::string debugName = {})
        : m_storage(std::move(storage)),
          m_debugName(std::move(debugName))
    {
    }

    const std::shared_ptr<ResolverStorage>& storage() const
    {
        return m_storage;
    }

    const std::string& debugName() const
    {
        return m_debugName;
    }

    bool operator==(const OpenUsdResolverContext& other) const
    {
        return m_storage == other.m_storage && m_debugName == other.m_debugName;
    }

    bool operator<(const OpenUsdResolverContext& other) const
    {
        if (m_storage.owner_before(other.m_storage))
        {
            return true;
        }
        if (other.m_storage.owner_before(m_storage))
        {
            return false;
        }
        return m_debugName < other.m_debugName;
    }

private:
    std::shared_ptr<ResolverStorage> m_storage;
    std::string m_debugName;
};

} // namespace ovstorage::usd_resolver

PXR_NAMESPACE_OPEN_SCOPE
AR_DECLARE_RESOLVER_CONTEXT(ovstorage::usd_resolver::OpenUsdResolverContext);
PXR_NAMESPACE_CLOSE_SCOPE

namespace ovstorage::usd_resolver
{

inline std::size_t hash_value(const OpenUsdResolverContext& context)
{
    return std::hash<const void*>()(context.storage().get()) ^ std::hash<std::string>()(context.debugName());
}

inline std::string ArGetDebugString(const OpenUsdResolverContext& context)
{
    if (!context.storage())
    {
        return "ovstorage-usd-resolver:empty";
    }
    if (context.debugName().empty())
    {
        return "ovstorage-usd-resolver:storage";
    }
    return "ovstorage-usd-resolver:" + context.debugName();
}

inline PXR_NS::ArResolverContext makeOpenUsdResolverContext(
    std::shared_ptr<ResolverStorage> storage,
    std::string debugName = {})
{
    return PXR_NS::ArResolverContext(OpenUsdResolverContext(std::move(storage), std::move(debugName)));
}

// Deprecated compatibility values. Every value has the same behavior: the
// default serves all calls with no ovstorage context bound, writes included.
// Omit the scope argument. Removed in 2.0.0.
//
// The scope surfaces below deliberately carry no C++ [[deprecated]]
// attribute: hosts that build with warnings as errors (Kit's -Werror and /WX)
// and still pass a scope keep compiling until they drop the argument. The
// explicit-scope setter reports the deprecation at run time instead.
enum class DefaultStorageScope
{
    ContextsOnly,
    ContextsAndUnboundReads,
    ContextsAndUnboundCalls,
};

// Register a process-default storage for every call made with no ovstorage
// context bound, reads and writes alike. Not registered by default; passing a
// null shared_ptr clears it. A bound ovstorage context always decides, even
// one with a null or read-only storage. A binding with no ovstorage context
// object, such as the primary resolver's own, does not override the default.
//
// This also supplies the default ArResolverContext for OpenUSD's
// CreateDefaultContext(), CreateDefaultContextForAsset(), and
// CreateContextFromString(). The first two snapshot an explicit binding on
// the calling thread, even if its storage is null; otherwise they use this
// default or return an empty context. CreateContextFromString() deliberately
// uses only the process default and treats its string as a debug label.
//
// OpenUSD dispatches these overrides to the chained primary resolver. A plain
// UsdStage::Open(url) opens its root before creating the stage's context; the
// default serves that root read as well as unbound layer saves. A write uses
// what is bound when it runs, not the storage its stage was opened with: hosts
// with several storages bind stage->GetPathResolverContext() around saves.
// ScopedDefaultContext selects a storage on the current thread; workers
// needing that selection must bind their own copy. To require an explicit
// binding before ovstorage serves a remote call, do not register a process
// default. Unbound calls then do not use ovstorage. With ArDefaultResolver as the
// downstream, the primary refuses remote opens and writes; a downstream chosen with
// setPrimaryDownstreamResolver may serve them.
//
// A storage closed with ResolverStorage::close() is never returned as the
// default. Retirement is lazy: the slot keeps its reference until the next
// default lookup or replacement/clearing. Existing contexts retain their
// original storage, and a call in progress keeps the storage it started with.
// Registration replaces the previous default atomically under a process-static
// mutex. Hosts must synchronize registration with concurrent UsdStage::Open.
OVS_USD_RESOLVER_OPENUSD_API void setDefaultResolverStorage(std::shared_ptr<ResolverStorage> storage);
// Deprecated; removed in 2.0.0. Use setDefaultResolverStorage(storage). The
// ignored scope is accepted for compatibility. Explicit-scope calls from C++,
// Python and the bootstrap share one TF_WARN per process; the one-argument
// form never emits this warning.
OVS_USD_RESOLVER_OPENUSD_API void setDefaultResolverStorage(
    std::shared_ptr<ResolverStorage> storage, DefaultStorageScope scope);
OVS_USD_RESOLVER_OPENUSD_API std::shared_ptr<ResolverStorage> getDefaultResolverStorage();
// Deprecated; removed in 2.0.0. Use getDefaultResolverStorage(). Compatibility
// query of the effective behavior, not the last supplied scope:
// ContextsAndUnboundCalls with a live default, ContextsOnly with none. Like the
// storage getter, it retires a closed default. The two getters read separately.
OVS_USD_RESOLVER_OPENUSD_API DefaultStorageScope getDefaultResolverStorageScope();

// Host-supplied search path for bare asset names such as
// `@open_pbr_uber_base_class.usda@`. Bare names never reach this URI
// resolver: OpenUSD routes them to the primary resolver. This call replaces
// `ArDefaultResolver`'s default search path with `directories` in order,
// followed by the entries of `PXR_AR_DEFAULT_SEARCH_PATH`, so the variable
// keeps working. A bare name is looked up in the current directory, then in
// the bound `ArDefaultResolverContext` (the root layer's directory for a
// default-context `UsdStage::Open`), then in this list.
//
// Entries are local directories or remote search roots (#391). A remote root
// is a `scheme://authority/path` directory URL, such as
// `omniverse://host/mdl` or `https://host/mdl/`, with no userinfo, query,
// fragment, package member or Sdf format arguments; `file:` URLs are not
// roots, pass the local path instead. Any other URI-shaped entry, and an empty
// entry, fails with `InvalidArgument` and leaves the list and resolution
// unchanged. A root is accepted whether or not a storage routes it yet, since
// hosts publish roots before sign-in adds the route. Relative local entries
// are made absolute against the current directory when the call runs, as
// OpenUSD does; existence is not checked.
//
// Only the chained primary type with `ArDefaultResolver` downstream searches a
// remote root, in its place in the list. It joins the name to the root as a
// URL and asks the serving storage (D-0018) for that routed identifier:
// through its existence cache when the storage verifies existence
// (`resolveVerifiesExistence`), which keeps a missing answer for the negative
// TTL as Resolve's own check of an identifier does not, otherwise with one
// uncached probe; inside a cache scope, from the scope's existence result
// for that identifier (`ResolverStorage::statInScope`). Either way the probe
// is an existence-only stat (`StorageBridge::statExistence`), which a
// listing-backed metadata cache in the host's stack can answer (#422), and
// inside a scope the Resolve that follows a hit takes its answer. A hit
// resolves to what
// Resolve returns for the routed identifier, so
// it opens, and has timestamps and asset info, through the route; identifiers
// for bare MDL names stay bare (#369). A root is skipped, and the search goes
// on to the next entry, when no route of the serving storage claims it, when
// the route says NotFound, and on any other error: a root that cannot prove
// the name exists is never returned. An `Unavailable` or `Timeout` answer
// also makes the primary type skip that root, with no probe, for five
// seconds, or until a call to this function changes the list or
// `refreshAddressRoots` reports changed roots. A probe is bounded only by
// the route's own request timeouts. `ArDefaultResolver` never sees remote
// roots: in every other configuration they are kept, returned by the getter
// and ignored. An empty vector removes the host's entries and leaves the
// environment's. `PXR_AR_DEFAULT_SEARCH_PATH` is read on every call, not once
// at startup, so changing the process environment later changes what a call
// appends. Hosts that never call this see unchanged behavior.
//
// The list may be set before the first USD use and changed at runtime. A
// change is honoured by the next resolution on every path a host opens USD
// (default context, explicit context, `ScopedDefaultContext`, or a direct
// `ArGetResolver().Resolve`); layers an open stage already composed keep
// their resolved file until they are opened again. An active
// `ArResolverScopedCache` scope can keep returning a cached result until the
// scope ends, so a change made inside one is seen after it.
//
// The call replaces any search path the host set directly through
// `ArDefaultResolver::SetDefaultSearchPath`; use one or the other. A primary
// resolver other than `ArDefaultResolver` must honour that resolver's default
// search path itself: this call updates `ArDefaultResolver` only and still
// returns success when another primary resolver handles bare names. Calls to
// this function are serialized with each other, and a `ResolverChanged`
// listener may call it or the getter. A call from a listener sends another
// `ResolverChanged` to every listener, so a listener that calls the setter
// must guard against re-entering itself. The nested call's list replaces the
// outer call's, and the outer call still returns success.
//
// Thread safety (#389): while OpenUSD's primary resolver is the chained
// primary type with `ArDefaultResolver` downstream, the call may run while
// other threads resolve and open stages. Once a host has called it, that type
// resolves relative paths itself, as `ArDefaultResolver` does, against a
// locked copy of the list, and the call no longer touches
// `ArDefaultResolver`'s static; each resolution sees the whole old list or the
// whole new one. From then on a search path set directly through
// `ArDefaultResolver::SetDefaultSearchPath` (C++ or Python) is ignored for
// those paths: such a host uses this call only. A host that never calls it
// keeps OpenUSD's setter, unchanged. The `ResolverChanged` notice is sent on
// the calling thread, which need not be the main thread. Otherwise
// (`ArDefaultResolver` primary, even with another instance of the primary
// type alive; another downstream; or before OpenUSD constructs its primary
// resolver) the call updates `ArDefaultResolver` and, as OpenUSD documents
// for `SetDefaultSearchPath`, must not run concurrently with resolution or
// stage opens.
OVS_USD_RESOLVER_OPENUSD_API StorageStatus setDefaultSearchPath(const std::vector<std::string>& directories);

// The host's entries from the last successful `setDefaultSearchPath` call,
// without the `PXR_AR_DEFAULT_SEARCH_PATH` entries. Entries are returned as
// the caller wrote them: a relative entry stays relative here although the
// effective search path made it absolute at call time. Reapplying the list
// after the working directory changes can therefore search different
// directories.
OVS_USD_RESOLVER_OPENUSD_API std::vector<std::string> getDefaultSearchPath();

// Process-wide default message for subsequent ovstorage writes; empty means
// no message. The Kit `set_checkpoint_message` stand-in forwards to this API.
// The message is captured when OpenUSD opens an asset for write, so clearing
// it after open never drops it from an in-flight save: set, await save, clear
// is safe. It applies to Replace and Update and every layer in `UsdStage::Save`.
// Local writes this resolver does not route to ovstorage (for example,
// `ArFilesystemWritableAsset` or a downstream resolver) ignore it.
//
// Nucleus records it as the checkpoint message; other backends keep
// `x_ov_message` or drop it. The concrete bridge drops embedded NUL or invalid
// UTF-8 text instead of failing the write. Trace records absence, valid text's
// byte length, or invalid-text status, never the text itself. Setting and
// clearing the process default are thread-safe.
OVS_USD_RESOLVER_OPENUSD_API void setDefaultWriteMessage(std::string message);
OVS_USD_RESOLVER_OPENUSD_API void clearDefaultWriteMessage();

// Thread-scoped override for hosts that save synchronously. Wins over the
// process default on the constructing thread, with no cross-thread effect.
// Scopes nest and restore the previous thread value on exit; an empty string
// suppresses the process default on that thread. Construct and destroy on the
// same thread. Copy and move are disabled to keep the scope tied to that thread.
class ScopedWriteMessage
{
public:
    OVS_USD_RESOLVER_OPENUSD_API explicit ScopedWriteMessage(std::string message);
    OVS_USD_RESOLVER_OPENUSD_API ~ScopedWriteMessage();

    ScopedWriteMessage(const ScopedWriteMessage&) = delete;
    ScopedWriteMessage& operator=(const ScopedWriteMessage&) = delete;
    ScopedWriteMessage(ScopedWriteMessage&&) = delete;
    ScopedWriteMessage& operator=(ScopedWriteMessage&&) = delete;

private:
    std::optional<std::string> m_previous;
};

// RAII helper that binds a default context for one lexical scope on the
// constructing thread. Every `UsdStage::Open(url)` in that thread and scope
// uses the wrapped storage — no per-stage context construction or
// `Open(url, context)` overload is required. This is not a process-wide
// binding: construct a binder around OpenUSD work on each worker thread, or
// pass the captured `ArResolverContext` explicitly to APIs that accept it.
//
// The binding covers the root layer of a plain UsdStage::Open(url), which
// OpenUSD opens before the stage creates its own default context. A registered
// process default needs no binder for reads or writes; use this binder to
// select a storage explicitly for one scope, overriding that default.
//
// Non-copyable; move is disabled to keep the binding tied to a single stack
// frame and thread.
class ScopedDefaultContext
{
public:
    // Uses the storage last registered via `setDefaultResolverStorage`.
    // If no storage is registered, the bound context has no storage.
    // For an unserved URL, the chained primary resolver's `_OpenAsset` then
    // returns empty and posts one rate-limited diagnostic for this cause
    // across the process.
    ScopedDefaultContext()
        : ScopedDefaultContext(getDefaultResolverStorage())
    {
    }

    // Uses the caller-provided storage; takes precedence over the registered
    // default when a stage captures its context, including dependency loads.
    // Convenient for tests that need to control the storage lifetime
    // explicitly.
    explicit ScopedDefaultContext(std::shared_ptr<ResolverStorage> storage, std::string debugName = "scoped-default")
        : m_context(makeOpenUsdResolverContext(std::move(storage), std::move(debugName))),
          m_binder(m_context)
    {
    }

    ScopedDefaultContext(const ScopedDefaultContext&) = delete;
    ScopedDefaultContext& operator=(const ScopedDefaultContext&) = delete;
    ScopedDefaultContext(ScopedDefaultContext&&) = delete;
    ScopedDefaultContext& operator=(ScopedDefaultContext&&) = delete;

    const PXR_NS::ArResolverContext& context() const { return m_context; }

private:
    PXR_NS::ArResolverContext m_context;
    PXR_NS::ArResolverContextBinder m_binder;
};

} // namespace ovstorage::usd_resolver
