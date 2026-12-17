// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "ovstorage_usd_resolver/configuration.hpp"
#include "ovstorage_usd_resolver/export.hpp"
#include "ovstorage_usd_resolver/materialization_cache.hpp"

#include <chrono>
#include <cstddef>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace ovstorage::usd_resolver
{

// What `ResolverStorage::refreshAddressRoots` found.
struct AddressRootsRefreshResult
{
    // The bridge's listing status. On an error nothing else is set.
    StorageStatus status;
    // True when the root set differs from the previous successful listing,
    // or when there was none to compare with.
    bool changed = false;
    // Sorted, without duplicates: roots in this listing and not the previous
    // one, and the reverse. Every root is `added` when there was no previous
    // listing.
    std::vector<std::string> added;
    std::vector<std::string> removed;
    // The fields below are declared after the vectors so
    // `{status, changed, added, removed}` still initializes this aggregate as
    // before.
    //
    // True when this listing was compared with a previous successful one.
    // False when there was none: the first listing failed at creation, or an
    // earlier refresh failed and forgot it. `removed` is then incomplete (a
    // root that went away since is not reported), and every root is `added`.
    // Also false when `status` is an error, and for a null or closed storage.
    bool comparedWithPrevious = false;
    // True when an `added` or `removed` root covers an address this storage
    // has been asked about, or when the storage stopped recording addresses
    // because it reached its limit and so cannot tell. False when nothing
    // changed.
    bool coversAskedAddress = false;
    // Set by `refreshAddressRoots(storage)` (openusd_host.hpp): true when it
    // sent `ArNotice::ResolverChanged`. Always false from
    // `ResolverStorage::refreshAddressRoots`, which sends nothing.
    bool notified = false;
};

// One cache scope's stat results (#415): what `ResolverStorage::statInScope`
// keeps for the lifetime of the scope, such as one `ArResolverScopedCache`.
// Opaque and metadata-only; it never holds object bytes. Create it with
// `createStatScope` when the scope begins and share it with every thread that
// carries the scope. One scope may be used with several storages; each keeps
// its own results in it.
class StatScope;

// Begin a stat scope. A result enters it only from a stat that started after
// this call, so a new scope never repeats what an earlier one, or the
// Resolve-existence cache, saw before it.
OVS_USD_RESOLVER_CORE_API std::shared_ptr<StatScope> createStatScope();

// What a caller of `ResolverStorage::statInScope` reads from the result.
enum class ScopedStat
{
    // Only the status: does the object exist? For a probe whose object's
    // metadata nothing reads afterwards, such as the MDL and search-root
    // probes. On a miss the scope makes an existence-only stat
    // (`StorageBridge::statExistence`), which a listing-backed metadata cache
    // in the host's stack can answer (#422).
    Existence,
    // The metadata read by asset info and timestamps. The scope asks for
    // size, entity tag and modification time with `StorageBridge::stat`.
    Metadata,
    // Only the status, asked by a caller whose object's metadata is read
    // next: Resolve's existence check of a layer, which OpenUSD follows with
    // asset info and the timestamp. Answered like `Existence` by a result
    // the scope already holds; on a miss the scope makes the metadata stat, so
    // the metadata calls that follow share it and the object costs one stat.
    ExistenceThenMetadata,
};

// Whether `ResolverStorage::resolveExistence` may answer from a missing
// answer the storage keeps: a `NotFound` its Resolve-existence cache holds for
// `ResolverOptions::resolveExistenceNegativeTtl`.
enum class CachedAbsence
{
    // Answer from it. For the probes of names a lookup tries rather than names
    // a caller asked for, which find most names missing and ask about each one
    // many times: the MDL look-here-first check and the remote search-root
    // walk.
    Reuse,
    // Probe again. For Resolve's existence check of the identifier its caller
    // named, which may be an object the caller has just created through
    // another client: Kit's loader creates a missing edit layer with the
    // Client Library between two Resolves of it. A found answer is still
    // reused for the positive TTL.
    Reprobe,
};

class ResolverStorage
{
public:
    // How many distinct asked addresses a storage records before it reports
    // every change as covering one (`refreshAddressRoots`).
    static constexpr std::size_t kMaxAskedAddresses = 65536;

    OVS_USD_RESOLVER_CORE_API explicit ResolverStorage(ResolverOptions options);
    OVS_USD_RESOLVER_CORE_API ~ResolverStorage();

    ResolverStorage(const ResolverStorage&) = delete;
    ResolverStorage& operator=(const ResolverStorage&) = delete;
    OVS_USD_RESOLVER_CORE_API ResolverStorage(ResolverStorage&&) noexcept;
    OVS_USD_RESOLVER_CORE_API ResolverStorage& operator=(ResolverStorage&&) noexcept;

    // From any thread, mark the storage closed, call the bridge's cancelPending(),
    // then drain in-flight bridge calls. Cancellation ends an operation still
    // waiting on the bridge with StorageErrorCode::Cancelled without trying
    // another route. Once those calls have ended, close() drops the bridge and
    // retained storageBridgeFactory, including their references to the host's
    // stack, and returns. close() is idempotent. Concurrent callers wait until
    // both are released. Factory captures are destroyed outside the storage mutex.
    // Later storage operations fail with Unavailable / "storage closed";
    // capability queries report none.
    // The traceSink is retained and still called for failed operations. Its
    // code and captured resources must remain valid through destruction of
    // the last storage reference, even after close().
    // There is no timeout. If cancelPending() does nothing or throws, close()
    // still waits for outstanding calls. A call that ignores cancellation or
    // a hung bridge destructor can block close() indefinitely.
    // Returns the number of still-live MaterializedAsset leases without waiting
    // for them. A LocalDelegate-backed lease still calls into the stack when
    // dropped, so release stages and their leases before unloading plugins.
    // Must not be called from a trace sink, inside a bridge call (including
    // cancelPending()), or during destruction of the bridge or factory captures. Surviving
    // OpenUsdResolverContext copies remain valid and their equality/hash are
    // unchanged. As with destruction, moving the storage requires exclusive access.
    OVS_USD_RESOLVER_CORE_API std::size_t close();
    OVS_USD_RESOLVER_CORE_API bool isClosed() const noexcept;

    // Materialize the identifier through the storage bridge and
    // return a lease over the resulting local file. The resolver
    // does not own an on-disk cache — the concrete ovstorage bridge
    // hands back an `ovstorage::LocalDelegate` (wrapped in an opaque
    // `LocalLeaseHandle`) whose lifetime is what keeps the
    // materialized file alive. Emits `open_asset.begin` and
    // `open_asset.end` trace events around the call.
    OVS_USD_RESOLVER_CORE_API MaterializationResult materialize(std::string_view identifier);

    // Ask for object metadata through `StorageBridge::stat` without materializing.
    OVS_USD_RESOLVER_CORE_API StorageStatResult stat(std::string_view identifier);

    // Ask the bridge for exactly these fields through `StorageBridge::statFields`.
    // Both overloads emit `stat.begin` and `stat.end` around the operation.
    OVS_USD_RESOLVER_CORE_API StorageStatResult stat(std::string_view identifier, StorageStatFields fields);

    // `stat` within a cache scope (#415). The key is the identifier without
    // SDF format arguments or a package's inner path. A scope keeps, per key,
    // at most one result of each kind (`ScopedStat`), success or failure,
    // except for `Cancelled`. Only the caller making a cancelled stat and
    // callers already waiting on it receive that result. The next call stats again.
    //
    // - `Metadata`: the first call asks for size, entity tag and modification
    //   time in one bridge metadata stat. Every later
    //   `Metadata` call in the scope gets that result without a bridge call.
    //   It is never answered from an existence-only stat, whose metadata may
    //   lack fields (#422).
    // - `Existence`: the first call makes one existence-only stat and later
    //   `Existence` calls get that result. A storage that verifies existence
    //   (`resolveVerifiesExistence`) makes it through Resolve's probe, so it
    //   is shared with concurrent `resolveExistence` callers and their cache.
    //   A call is answered without that stat by whichever result the scope
    //   already holds that settles the question, Success or NotFound: its
    //   existence result first, otherwise its `Metadata` result, since a
    //   metadata stat says whether the object exists. A stat that failed any
    //   other way settles nothing, so a failed metadata stat never replaces what
    //   an existence stat found.
    // - `ExistenceThenMetadata`: answered as `Existence` is by a result that
    //   settles the question. Otherwise it is a `Metadata` call: it reads the
    //   scope's metadata stat of the object, or makes it, and later `Metadata`
    //   calls share that stat.
    //
    // Concurrent first calls of one kind share one stat. Nothing expires
    // inside a scope, so a scope must be short-lived relative to how stale
    // its callers may read: OpenUSD's reload opens a new one.
    //
    // A result enters the scope only from a stat that started after the scope
    // was created. For `Existence` on a verifying storage that includes an
    // entry the Resolve-existence cache took from a probe started after the
    // scope was created. A scoped caller waiting on an older probe retries
    // after it completes, except that cancellation ends the wait immediately.
    //
    // A bridge write to the key drops both its results from every live scope,
    // with the same outcomes as for the Resolve-existence cache (see `write`),
    // and detaches a stat in flight: callers already waiting may still get its
    // pre-write result, later calls stat again. `refreshAddressRoots` drops
    // every result of this storage when the roots changed. A closed storage,
    // and a moved-from one, stat without the scope.
    // Emits `stat_scope.hit`, `stat_scope.wait` and `stat_scope.coalesced`
    // for calls answered from the scope; a call that stats emits what `stat`
    // or `resolveExistence` emits.
    //
    // `answeredFromScope`, when given, is set to whether the scope already
    // held the result when the call began (a `stat_scope.hit`). It is false
    // for a call that stats, and for one that waits for a stat in flight,
    // since that stat ends during the call. A caller that reacts to a
    // failure, for example by backing off, uses it to tell a failure it just
    // observed from one the scope replays.
    OVS_USD_RESOLVER_CORE_API StorageStatResult statInScope(
        StatScope& scope,
        std::string_view identifier,
        ScopedStat kind,
        bool* answeredFromScope = nullptr);

    // Whether this storage asks the provider to verify existence during
    // OpenUSD Resolve(). The generic resolver default is false; legacy-shape
    // hosts such as Kit opt in explicitly.
    OVS_USD_RESOLVER_CORE_API bool resolveVerifiesExistence() const noexcept;

    // Stat an identifier for an existence check, Resolve()'s or a probe's,
    // using the storage-owned bounded positive/NotFound cache and coalescing
    // concurrent first probes. The provider key is derived by stripping SDF
    // arguments and package-inner paths. Callers interpret Success as present,
    // NotFound as absent, and every other status as unknown rather than
    // absent.
    //
    // The probe is the bridge's `statExistence`, which asks for no metadata
    // beyond a plain stat, so a listing-backed metadata cache in the host's
    // stack can answer it (#422). The metadata of a successful result may
    // therefore lack fields `stat` fills. A storage that does not verify
    // existence keeps no cache: each call is one such probe.
    //
    // This overload reuses a kept missing answer (`CachedAbsence::Reuse`).
    OVS_USD_RESOLVER_CORE_API StorageStatResult resolveExistence(std::string_view identifier);

    // `resolveExistence` with a choice of whether a kept missing answer may
    // answer the call. Under `CachedAbsence::Reprobe` the call answers
    // `NotFound` only from a stat that started after the call began: a cached
    // `NotFound`, or the `NotFound` of a probe already in flight when the call
    // began, makes it probe again. That probe's result is cached as any
    // probe's is, replacing the entry, so a later `Reuse` call takes what it
    // found. A cached found answer, and every answer of a probe that started
    // after the call began, is taken as under `Reuse`.
    OVS_USD_RESOLVER_CORE_API StorageStatResult resolveExistence(
        std::string_view identifier,
        CachedAbsence absence);

    // Push a whole-object PUT to the storage bridge. The request is accepted
    // by value so callers can move its potentially large byte buffer while
    // the storage canonicalizes the identifier. SDF format arguments are stripped;
    // package-inner identifiers are rejected because they are not standalone
    // provider objects. Emits
    // `write.begin` before and `write.end` after (with the final
    // status). All three precondition kinds are wired: `Overwrite`
    // (LWW default), `Fail` (create-only), and `MatchEtag` (backed
    // by ovstorage's `WriteOptions::if_match_etag`). A bridge
    // whose backend cannot enforce the precondition returns
    // `Unsupported` and the storage propagates that status. The ovstorage
    // runtime owns materialized bytes. When Resolve-existence verification is
    // enabled, every bridge write outcome except the definite pre-commit refusals
    // `Conflict`, `Unsupported`, and `InvalidArgument` invalidates the affected
    // metadata entry and detaches an in-flight probe so later lookups cannot
    // join it and it cannot repopulate the cache. Existing waiters may still
    // receive that probe's pre-write result.
    // This includes success and ambiguous errors that may have committed.
    // The same outcomes drop the target's result from every live stat scope
    // (`statInScope`), whether or not existence verification is enabled, and
    // emit `stat_scope.invalidate` when a scope held one.
    OVS_USD_RESOLVER_CORE_API StorageWriteResult write(StorageWriteRequest request);

    // Advertise the storage bridge's capabilities so the OpenUSD
    // `_CanWriteAssetToPath` override can gate on backend-declared
    // write support without holding a raw bridge reference. Prefer
    // `canWriteRoute` (below) for the actual per-write gating; this
    // method is the diagnostic "any write-capable backend?" signal.
    OVS_USD_RESOLVER_CORE_API StorageCapabilities storageCapabilities() const;

    // Route-specific write capability check. Answers the precise
    // question `_CanWriteAssetToPath` needs to answer: does this
    // identifier route to a write-capable backend?
    OVS_USD_RESOLVER_CORE_API bool canWriteRoute(std::string_view identifier) const;

    // Per-identifier range-read mode. `storageCapabilities().canReadRange`
    // is only an advisory aggregate; use this query for the selected route.
    // Disabled remote schemes return Unavailable without calling the bridge.
    // Otherwise forwards the exact identifier and emits no trace events.
    OVS_USD_RESOLVER_CORE_API StorageRangeReadMode rangeReadModeForRoute(std::string_view identifier) const;

    // True when the identifier uses a core remote scheme enabled in this
    // storage's `remoteUriSchemes` subset. Use `routesIdentifier` to ask
    // whether a storage route serves an identifier of any scheme.
    OVS_USD_RESOLVER_CORE_API bool supportsRemoteIdentifier(std::string_view identifier) const;

    // True only when the identifier has a URI scheme and a live route of the
    // bridge claims its provider object (SDF format arguments and
    // package-inner paths removed). Any scheme qualifies, including `omniverse:`
    // and `file:`. A root added after startup routes as soon as the bridge
    // reports it. A core remote scheme must also pass `supportsRemoteIdentifier`.
    // Scheme-less paths, drive letters (`C:/x`) and disabled schemes return
    // false without calling the bridge; a closed storage routes nothing.
    // Emits no trace events. The chained primary resolver serves an
    // identifier only when this is true.
    OVS_USD_RESOLVER_CORE_API bool routesIdentifier(std::string_view identifier) const;

    // Whether the selected route can enforce an ETag precondition.
    OVS_USD_RESOLVER_CORE_API bool canWriteIfMatchRoute(std::string_view identifier) const;

    // Probe per-address write access once per call, without caching. Emits
    // `write_access.begin` / `write_access.end` around the bridge call and
    // never turns transient failures into a denial.
    OVS_USD_RESOLVER_CORE_API StorageWriteAccessResult checkWriteAccess(std::string_view identifier);
    // Whether the selected route can enforce a create-only precondition.
    // Shares the write-target canonicalization and scheme gate of
    // `canWriteIfMatchRoute`; package-inner and disabled-scheme identifiers
    // answer false without reaching the bridge, and so does a closed storage.
    // False therefore also covers "the route could not be asked"; the
    // writable asset refuses a missing-target Update in either case.
    OVS_USD_RESOLVER_CORE_API bool canWriteNoOverwriteRoute(std::string_view identifier) const;

    // Re-list the bridge's address roots (`StorageBridge::listAddressRoots`)
    // and compare them with the previous successful listing, which the
    // storage first takes when it is created. A host calls this after it
    // changes the stack's roots: adds, removes or replaces a connection, or
    // changes an alias. ovstorage reports no such change by itself.
    //
    // Roots compare by address only, so replacing a connection with one that
    // serves the same roots (a credential rotation) is no change. On a change
    // the storage drops its Resolve-existence cache, since an entry may name
    // an identifier whose route appeared or disappeared, and keeps the new
    // listing for the next comparison. It drops this storage's results from
    // every live stat scope (`statInScope`) for the same reason. Calls are
    // serialized, so each change is reported once.
    //
    // A listing error, a closed storage (`Unavailable`) and a bridge that
    // reports no roots (`Unsupported`) are returned with `changed` false. An
    // error also forgets the previous listing, so the next successful call
    // reports a change: the storage cannot prove nothing changed in between.
    // Emits one `address_roots.refresh` trace event.
    //
    // Asked addresses (#409). The storage records each distinct address it
    // hands its bridge (route queries, stats, existence checks,
    // materializations, writes and write checks), in that routed form: the
    // provider object, without SDF format arguments or a package's inner path.
    // Lookups that found nothing are recorded too, since a root added later
    // can make them resolve. A changed result sets `coversAskedAddress` when
    // an added or removed root covers a recorded address, as ovstorage's
    // router decides containment: the same scheme and host, and the root's
    // path segments start the address's. A root shaped like a scheme
    // fallback root (`s3:///`, or `https://anonymous-fallback.invalid/`)
    // covers every address on its scheme, and so does any root on the scheme
    // of an address whose host cannot be put in the router's form. A special
    // scheme's authority is read as its URL parser reads it (`https:/host/x`).
    // Where the router cannot be matched exactly the comparison errs toward
    // covering. The record lives
    // as long as the storage and is dropped by `close()`. It holds at most
    // `kMaxAskedAddresses` addresses; past that the storage stops recording
    // and reports every change as covering one, so an overflow can cost a
    // needless resync but never a missed one.
    //
    // This only updates the storage. An OpenUSD host calls
    // `refreshAddressRoots(storage)` (openusd_host.hpp) instead, which also
    // tells OpenUSD; calling this method directly would consume a change
    // that OpenUSD then never hears about.
    OVS_USD_RESOLVER_CORE_API AddressRootsRefreshResult refreshAddressRoots();

    // Push a trace-sink event. No-op when the storage was configured
    // without a traceSink. Exposed publicly so the OpenUSD ArResolver
    // subclass can record identifier-creation, resolve, and open-asset
    // activity through the same sink the storage already uses for
    // materialize events. Safe to call concurrently — the sink itself
    // is documented as callable concurrently by resolver calls; hosts
    // own sink synchronization.
    OVS_USD_RESOLVER_CORE_API void emitTrace(
        std::string operation,
        std::string identifier,
        StorageStatus status,
        std::string message = {}) const;

private:
    struct BridgeState;
    struct ResolveExistenceState;
    struct AddressRootsState;
    struct StatScopeState;

    // waitCovered skips only this internal bridge call's hook; host callbacks
    // still enter their own scopes even when an outer logical wait is active.
    StorageAddressRootsResult listAddressRoots(bool waitCovered = false) const;
    enum class BridgeStat { Existence, Metadata, Fields };
    StorageStatResult statThroughBridge(
        std::string_view identifier, BridgeStat kind,
        StorageStatFields fields = StorageStatFields::None, bool waitCovered = false);
    // Records `identifier`'s provider object as an asked address (#409).
    void recordAskedAddress(std::string_view identifier) const;
    void dropResolveExistenceCache();
    // `resolveExistence` for the canonical `cacheKey`. With `startedAfter`, a
    // cached result or an in-flight probe counts only when its stat started
    // after that time. An in-flight cancellation always reaches its waiters.
    // With `notFoundStartedAfter`, a `NotFound` counts only
    // when its stat started after that time: under `CachedAbsence::Reprobe`
    // the public call passes when it began, before it normalized the
    // identifier. Every probe is the existence-only `statExistence`.
    StorageStatResult probeExistence(
        const std::string& cacheKey,
        const std::chrono::steady_clock::time_point* startedAfter,
        const std::chrono::steady_clock::time_point* notFoundStartedAfter);
    // Drops `cacheKey`'s results, or every result when it is null, from each
    // live stat scope. Returns whether a scope held one.
    bool dropStatScopeResults(const std::string* cacheKey);

    ResolverOptions m_options;
    std::unique_ptr<BridgeState> m_bridgeState;
    std::unique_ptr<ResolveExistenceState> m_resolveExistenceState;
    std::unique_ptr<AddressRootsState> m_addressRootsState;
    // Shared so a stat scope can hold it: the scope keys this storage's
    // results by it, and a storage created later at the same address never
    // sees them.
    std::shared_ptr<StatScopeState> m_statScopeState;
};

struct ResolverStorageCreateResult
{
    StorageStatus status;
    std::shared_ptr<ResolverStorage> storage;

    OVS_USD_RESOLVER_CORE_API bool ok() const;
};

OVS_USD_RESOLVER_CORE_API ResolverStorageCreateResult createResolverStorage(ResolverOptions options);

} // namespace ovstorage::usd_resolver
