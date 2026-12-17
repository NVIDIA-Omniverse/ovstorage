// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "ovstorage_usd_resolver/storage.hpp"

#include <chrono>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace ovstorage::usd_resolver::detail
{

// Clear this owner's default, preserving a concurrently installed replacement.
void clearDefaultResolverStorageIfCurrent(const std::shared_ptr<ResolverStorage>& storage);

// The primary pins its read or write storage immediately before delegating
// to the routed engine. Its next storage lookup consumes this snapshot, so
// replacing the default during route classification cannot change the storage
// that serves the call. Reentrant calls take their own snapshots. Pins nest
// and restore the slot they found. Construct and destroy on one thread.
class ScopedRoutedStoragePin
{
public:
    explicit ScopedRoutedStoragePin(std::shared_ptr<ResolverStorage> storage);
    ~ScopedRoutedStoragePin();

    ScopedRoutedStoragePin(const ScopedRoutedStoragePin&) = delete;
    ScopedRoutedStoragePin& operator=(const ScopedRoutedStoragePin&) = delete;

private:
    std::shared_ptr<ResolverStorage> m_storage;
    const std::shared_ptr<ResolverStorage>* m_previous;
};

// Whether a relative MDL module name (`assetPath`: a search-path form such as
// `OmniPBR.mdl` or `nvidia/x.mdl`, not `./` or `../`) joined to a routed
// anchor as `routedIdentifier` is missing there, by the storage's verified
// existence probe (#369). Only a storage that verifies existence is asked,
// with `routeExistence`, and only NotFound counts as
// missing, so a transient failure keeps the join.
bool mdlNameMissingThroughRoute(
    ResolverStorage* storage,
    const std::string& assetPath,
    const std::string& routedIdentifier);

// The bare identifier for `assetPath`, a search-path name: its path
// normalized, Sdf format arguments kept as written. MDL modules (#369) and
// names under a local anchor a route claims (#417) both use it.
std::string bareMdlIdentifier(const std::string& assetPath);

// Whether the route says `fileUrl` is missing, for a local MDL module whose
// file is not on disk (a local anchor a route claims; an alias may serve it
// from elsewhere): what `routeExistence` answers. Only NotFound counts as
// missing.
bool routeSaysMissing(ResolverStorage* storage, const std::string& fileUrl);

// Whether the routed engine leaves `assetPath`, an MDL module name joined to its
// anchor as `joined`, bare (#369). A local `file:` result (not a share) is
// missing when it is a folder (#400), present when it is otherwise on disk,
// and otherwise missing unless a route claiming it says otherwise
// (`routeSaysMissing`). Any other result is missing when no
// route serves it, or when the route's verified probe says NotFound
// (`mdlNameMissingThroughRoute`). False for every other name.
bool mdlNameStaysBare(ResolverStorage* storage, const std::string& assetPath, const std::string& joined);

// Whether `assetPath` is an Sdf variable expression, `SdfVariableExpression::
// IsExpression`'s test: more than two characters, opening and closing with a
// backtick (`` `if(${ROS}, "./ros.usda")` ``). It is not a path: Sdf and Pcp
// evaluate it before anything is resolved, so identifier creation returns it
// unchanged under every anchor, never joined or normalized (#393).
bool isVariableExpression(const std::string& assetPath);

// Whether `assetPath` is an MDL module named by a search-path form: relative,
// no scheme, not `./` or `../`, extension `.mdl` (any case; Sdf format
// arguments ignored). Like ArDefaultResolver's search-path test, only forward
// slashes mark a file-relative form, so on Windows `.\x.mdl` counts as a
// search-path name, as it does there.
bool isMdlSearchPathName(const std::string& assetPath);

// Takes the pin alive on this thread, if one is untaken: its storage (possibly
// null), and the pin then serves no other lookup. The routed engine takes it at
// its storage lookup before calling the host, so its pin cannot reach a
// reentrant call.
std::optional<std::shared_ptr<ResolverStorage>> takePinnedRoutedStorage();

// How long the primary type skips a remote search root after a probe under it
// found the root unreachable (`Unavailable` or `Timeout`), so an offline
// server costs one bounded probe per window instead of one per resolution
// (#391).
constexpr std::chrono::seconds kUnreachableSearchRootBackoff{ 5 };

// Minimum interval between missing-storage or missing-route diagnostics for the same cause.
constexpr std::chrono::seconds kReadDiagnosticInterval{ 60 };

// The reachability of one remote search root, per serving storage: a probe
// that finds the root unreachable through one storage backs off that storage
// only, so a context bound to another storage, with its own routes and
// credentials, still probes the root. A new list starts every root reachable.
// Storages that have been destroyed are pruned on the next backoff.
class RemoteSearchRootHealth
{
public:
    // Whether the root is inside a backoff window for `storage` at `now`.
    bool skipped(const std::shared_ptr<const void>& storage, std::chrono::steady_clock::time_point now) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        const auto it = m_skipUntil.find(storage);
        return it != m_skipUntil.end() && now < it->second;
    }

    void backOff(const std::shared_ptr<const void>& storage, std::chrono::steady_clock::time_point now)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (auto it = m_skipUntil.begin(); it != m_skipUntil.end();)
        {
            it = it->first.expired() ? m_skipUntil.erase(it) : std::next(it);
        }
        m_skipUntil[storage] = now + kUnreachableSearchRootBackoff;
    }

    void clear()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_skipUntil.clear();
    }

private:
    mutable std::mutex m_mutex;
    std::map<std::weak_ptr<const void>, std::chrono::steady_clock::time_point, std::owner_less<>> m_skipUntil;
};

// One entry of the effective default search path: an absolute local
// directory, or a remote root (#391), a `scheme://authority/path/` directory
// URL a name is joined to with `joinIdentifier`.
struct DefaultSearchPathEntry
{
    std::string location;
    // Set for a remote root only.
    std::shared_ptr<RemoteSearchRootHealth> remote;

    bool operator==(const DefaultSearchPathEntry& other) const
    {
        return location == other.location && (remote == nullptr) == (other.remote == nullptr);
    }
    bool operator!=(const DefaultSearchPathEntry& other) const { return !(*this == other); }
};

// The default search path the primary type searches once a host has called
// `setDefaultSearchPath` (#389): the host's entries then
// PXR_AR_DEFAULT_SEARCH_PATH's, held behind a lock instead of in
// ArDefaultResolver's unprotected static, so the setter may run while other
// threads resolve. Local entries are absolute, as ArDefaultResolverContext
// makes them; remote roots keep their place in the host's order.
std::shared_ptr<const std::vector<DefaultSearchPathEntry>> defaultSearchPathSnapshot();

// The remote search root a host entry names, normalized and ending in `/`, or
// nothing when the entry is not one: a `scheme://authority/...` URL other
// than `file:`, with a non-empty authority and no userinfo, query, fragment,
// package member or Sdf format arguments (#391).
std::optional<std::string> remoteSearchRoot(const std::string& entry);

// Ends the backoff of every remote root in the current list, for a host that
// refreshes a storage's address roots (any successful `refreshAddressRoots`,
// changed or not): a reconnected server is searched again at once.
void clearRemoteSearchRootBackoff();

// The route's answer about `identifier`, as the MDL and search-root probes
// ask it: `routeStat` of its provider object with `ScopedStat::Existence`.
// With no cache scope open that is the storage's cached `resolveExistence`,
// missing answers included, when it verifies existence, otherwise one direct
// existence stat; neither asks the stack for metadata (#422). A null storage
// answers Unavailable. `answeredFromScope` is `routeStat`'s.
StorageStatResult routeExistence(
    ResolverStorage* storage,
    const std::string& identifier,
    bool* answeredFromScope = nullptr);

// The cache scopes open on the calling thread (#415). The chained primary
// type calls these from its `_BeginCacheScope` and `_EndCacheScope` with the
// scope's stat scope, which every thread that carries the scope shares, so
// the primary and its routed engine read the innermost one through `routeStat`.
void pushCacheScope(std::shared_ptr<StatScope> scope);
void popCacheScope();
bool hasActiveStatScope();

// Stat the provider object (SDF format arguments and package inner path
// removed). `fields` names what the caller reads. With no cache scope open,
// Metadata makes a fresh stat for those fields on every call. Both existence
// kinds request None through resolveExistence. Existence reuses a cached
// absence for the negative TTL, while ExistenceThenMetadata reprobes because
// Resolve's caller may have just created the object through another client.
//
// Inside a cache scope, statInScope uses `kind` to share results per object.
// Existence probes (MDL and search roots) need only status. Metadata requests
// the union of asset info's and the timestamp's fields. ExistenceThenMetadata
// takes an existing scoped answer or requests that same union, so Resolve,
// asset info and the timestamp can share one bridge stat for a layer.
// `answeredFromScope`, when given, reports whether the scope held the answer.
StorageStatResult routeStat(
    ResolverStorage& storage,
    const std::string& providerIdentifier,
    ScopedStat kind,
    StorageStatFields fields,
    bool* answeredFromScope = nullptr);

// The stat `Resolve` makes for the `GetAssetInfo` that follows it (#483).
// OpenUSD asks for a new layer's asset info while it holds its layer-registry
// lock (`SdfLayer::FindOrOpen` constructs the layer under it), so a storage
// request made there keeps every other layer open waiting. It calls `Resolve`
// for the layer before it takes that lock, on the same thread, so `Resolve`
// makes the stat asset info reads and `GetAssetInfo` answers from it.
//
// Only an identifier Sdf can open as a layer is prepared (`namesLayer`):
// nothing asks for the asset info of a texture or an MDL module.

// How long a result `keepAssetInfoStat` kept stays usable. It only has to
// outlast the wait for OpenUSD's layer-registry lock; past it `assetInfoStat`
// stats again, so asset info a caller asks for by itself is never older. A
// layer open that waits longer than this for the registry lock, behind a
// holder that is itself slow, therefore makes its asset info stat under the
// lock, as every open did before #483.
inline constexpr std::chrono::seconds kKeptAssetInfoStatMaxAge{ 5 };

// What `Resolve` kept on a thread for the `GetAssetInfo` that follows it
// (`keepAssetInfoStat`). The storage is held weakly: a thread must not keep
// a storage alive, and a storage created later, even at the same address,
// never matches.
struct KeptAssetInfoStat
{
    std::weak_ptr<ResolverStorage> storage;
    std::string providerIdentifier;
    StorageStatResult result;
    std::chrono::steady_clock::time_point keptAt;
};

// Names the provider object the calling thread's next `Resolve` prepares
// asset info for, when it is not the object that `Resolve` is given. The
// primary type resolves a routed native path through its `file:` URL but
// returns a native path, and OpenUSD asks for asset info under the URL of
// the path returned, which can spell the object differently (on Windows a
// `c:` path resolves to `C:` where the route claims both). `Resolve` still
// checks existence on the identifier it is given. The `Resolve` claims the
// name when it begins, so a resolver call made inside it, by a trace sink or
// a bridge, does not see it. `providerIdentifier` must outlive this object.
class ScopedAssetInfoObject
{
public:
    explicit ScopedAssetInfoObject(const std::string& providerIdentifier);
    ~ScopedAssetInfoObject();
    ScopedAssetInfoObject(const ScopedAssetInfoObject&) = delete;
    ScopedAssetInfoObject& operator=(const ScopedAssetInfoObject&) = delete;

private:
    const std::string* m_previous;
};

// The object a `ScopedAssetInfoObject` named for the `Resolve` that calls
// this, or null. The name is claimed: a second call returns null.
const std::string* takeAssetInfoObject();

// Whether Sdf has a file format for the extension of `providerIdentifier`
// (a provider object: no SDF format arguments, no package inner path), read
// from the registered extensions without loading a format plugin. OpenUSD
// constructs a layer, and so asks for asset info under its lock, only for
// such an identifier.
bool namesLayer(const std::string& providerIdentifier);

// `Resolve`'s part, for a provider object `namesLayer` accepts. Inside a cache
// scope it makes sure the scope holds the object's metadata stat, which
// `assetInfoStat` then reads there on any thread that carries the scope, and
// returns nothing. With no scope open it makes one stat for size and entity
// tag, as an unscoped `GetAssetInfo` does, and returns its result, success or
// failure, for `keepAssetInfoStat`. A bridge or trace sink that throws is a
// failure too (`BackendError`), as in the scoped stat and the existence
// probe: preparing asset info never makes `Resolve` throw, and the
// `GetAssetInfo` that follows reports no info without asking again.
std::optional<StorageStatResult> statForAssetInfo(ResolverStorage& storage, const std::string& providerIdentifier);

// Keeps `result` for the calling thread's next `assetInfoStat` of the same
// object through the same storage. A thread keeps one result at a time.
// `Resolve` calls this last, after its final trace event, so a resolver call
// a host's trace sink makes on the thread cannot replace what it kept.
void keepAssetInfoStat(
    const std::shared_ptr<ResolverStorage>& storage,
    std::string providerIdentifier,
    StorageStatResult result);

// Drops what the calling thread kept. `Resolve` begins with it, in both
// resolver types and for every class of path, so a result is only ever the
// latest `Resolve`'s, and so do the calls that start a write
// (`ResolveForNewAsset`, `OpenAssetForWrite`) and the one that commits it
// (the writable asset's `Close`): what `Resolve` saw must not describe an
// object the thread is replacing or has replaced. A `GetAssetInfo` that
// reaches no storage drops it too. A write a host makes with
// `ResolverStorage::write` itself does not reach this, so the next
// `GetAssetInfo` can still report what `Resolve` found before it.
void dropKeptAssetInfoStat();

// Takes what the calling thread kept, leaving nothing. `GetAssetInfo` begins
// with it, before its first trace event and before any early return, so
// every `GetAssetInfo` uses up what `Resolve` kept whether or not it reports
// it, and a resolver call its trace sink makes cannot replace it.
std::optional<KeptAssetInfoStat> takeKeptAssetInfoStat();

// Pass the primary's snapshot to the routed engine after route classification.
void restoreKeptAssetInfoStat(std::optional<KeptAssetInfoStat> kept);

// `GetAssetInfo`'s stat of the provider object. Inside a cache scope it is
// the scope's metadata stat. With no scope open it is `kept`, what the
// caller took with `takeKeptAssetInfoStat`, when that is for this storage
// instance and this object, no older than `kKeptAssetInfoStatMaxAge` and the
// storage is open: no storage request, and one `asset_info.from_resolve`
// trace event. Otherwise it is one stat for size and entity tag.
StorageStatResult assetInfoStat(
    const std::shared_ptr<ResolverStorage>& storage,
    const std::string& providerIdentifier,
    std::optional<KeptAssetInfoStat> kept);

// Whether a host has called `setDefaultSearchPath` successfully. Until then the
// primary type forwards relative paths to ArDefaultResolver as before, so a host
// that sets its search path only through OpenUSD's own setter keeps it.
bool hostSetsDefaultSearchPath();

// Registers (or removes) a constructed primary type with ArDefaultResolver
// downstream, which searches the locked list itself once a host sets it.
void primaryOwnsSearchPath(const void* instance, bool owns);

// Whether OpenUSD's primary resolver is one of those instances, so
// `setDefaultSearchPath` must leave ArDefaultResolver's static alone. Asks
// OpenUSD only while such an instance exists, so it never constructs the
// resolver before a host's first use.
bool underlyingResolverOwnsSearchPath();

} // namespace ovstorage::usd_resolver::detail
