// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Storage bridge — resolver-facing CONTRACT.
//
// `StorageBridge` is the narrow interface the resolver storage calls into for
// every read/stat/materialize/write operation. It intentionally does not
// mention ovstorage — the concrete backend (ovstorage_stack_bridge.hpp) is
// one implementation; hosts can also supply an already-built stack or plug
// in a test double. See docs/architecture.md § "ovstorage Boundary".

#pragma once

#include "ovstorage_usd_resolver/export.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ovstorage::usd_resolver
{

// Type-erased local-lease handle. Concrete bridges subclass this and
// destroy their backing resource in the subclass destructor:
//
//   - the concrete ovstorage bridge owns a `::ovstorage::LocalDelegate`
//     inside its subclass; destroying the delegate asks the ovstorage
//     runtime to GC the underlying local file per its own policy.
//   - fake test bridges own a temp-file path; the subclass destructor
//     unlinks the file.
//
// The base class is intentionally empty — this is a lifetime hook, not
// a data-carrying interface. Callers use the sibling path in
// `StorageMaterializeResult::localPath` and simply keep the handle
// alive for as long as they need the local bytes. Nothing in the
// resolver's public header mentions `::ovstorage::LocalDelegate`; the
// no-SDK build stays ovstorage-free.
class OVS_USD_RESOLVER_TYPE_VISIBLE LocalLeaseHandle
{
public:
    virtual ~LocalLeaseHandle() = default;
};

enum class StorageErrorCode
{
    Success,
    Unavailable,
    NotFound,
    PermissionDenied,
    Unsupported,
    Timeout,
    InvalidArgument,
    BackendError,
    AbiMismatch,
    // Destination-side precondition failed. A write with
    // `no_overwrite` found the object already present, or a write with
    // `if_match_etag` observed a different etag on the backend. Callers
    // use this to distinguish "your intent conflicts with concurrent
    // state" from generic backend errors — the typical response is
    // "reload, re-apply, retry" rather than "give up."
    Conflict,
    // Cancellation ended the operation before the backend answered. Existence
    // is unknown, so never report this as NotFound or cache the result.
    Cancelled,
};

OVS_USD_RESOLVER_CORE_API std::string_view toString(StorageErrorCode code);

struct StorageStatus
{
    StorageErrorCode code = StorageErrorCode::Success;
    std::string message;

    OVS_USD_RESOLVER_CORE_API bool ok() const;

    OVS_USD_RESOLVER_CORE_API static StorageStatus success();
    OVS_USD_RESOLVER_CORE_API static StorageStatus error(StorageErrorCode code, std::string message);
};

// How a route serves a byte-range read (`StorageReadRequest::range`).
// The concrete ovstorage bridge derives it from the route's reported
// range-read strategy alone, never from the provider kind, the URI
// scheme, or the outcome of an earlier read.
enum class StorageRangeReadMode
{
    // Range reads are refused: the route reports no range-read strategy,
    // no route claims the identifier, or the bridge is not initialized.
    // Strategies this resolver does not recognize also map here (fail
    // closed).
    Unavailable,
    // The backend serves the requested window directly.
    Native,
    // ovstorage serves the window on the resolver's behalf by caching or
    // materializing the whole object first; correct but may transfer the
    // whole object.
    Synthesized,
};

// Stable diagnostic name: `unavailable`, `native`, or `synthesized`.
OVS_USD_RESOLVER_CORE_API std::string_view toString(StorageRangeReadMode mode);

struct StorageCapabilities
{
    bool canStat = false;
    bool canRead = false;
    // Advisory any-reduction over the bridge's discovered address roots:
    // true iff at least one root's range-read mode is not `Unavailable`.
    // It answers "does some route in this stack serve range reads?", never
    // "does this identifier?" — a heterogeneous stack can report true while
    // a given identifier's route refuses ranges, and routes may change
    // after discovery. False when discovery is empty or failed, and when
    // every discovered root refuses ranges even though `canRead` is true.
    // Ask `StorageBridge::rangeReadModeForRoute()` for a specific
    // identifier.
    bool canReadRange = false;
    bool canMaterialize = false;

    // Write capability of the configured backend/route. `canWrite` is
    // false for read-only backends (public HTTP endpoints, CDN URLs,
    // buckets without PUT permission). The OpenUSD resolver's
    // `_CanWriteAssetToPath` consults this to decide whether the write
    // path is worth attempting.
    bool canWrite = false;
    // Optimistic-concurrency capabilities the backend advertises.
    // Consumed by the write-collision-mode dispatch when a caller sets
    // a `StorageWritePrecondition` other than `Overwrite` on a
    // `StorageWriteRequest`.
    bool canWriteNoOverwrite = false;
    bool canWriteIfMatch = false;
};

struct StorageObjectMetadata
{
    std::optional<std::uint64_t> size;
    std::optional<std::string> contentType;
    std::optional<std::string> entityTag;
    // Backend version ID, when returned. ArAssetInfo.version uses the entity tag on every route.
    std::optional<std::string> version;
    // Backend-reported modification time, in nanoseconds since the Unix
    // epoch. Present when the provider surfaces one through ovstorage
    // (S3 LastModified, HTTP Last-Modified, file mtime, ...). The OpenUSD
    // ArResolver's `_GetModificationTimestamp` uses this to invalidate
    // remote layers on reload.
    std::optional<std::uint64_t> mtimeUnixNanos;
    // Whether a range read on the route of the identifier this result
    // describes is served; equal to `rangeReadMode != Unavailable`. Set
    // from that route's range-read mode (see `rangeReadModeForRoute`) on
    // stat, read, and materialize results alike. A successful whole-object
    // read proves nothing about ranges and does not set it. Write results
    // carry the same metadata type but leave both fields at their
    // `Unavailable` / false defaults; they are not route range reports.
    bool supportsRangeRead = false;
    StorageRangeReadMode rangeReadMode = StorageRangeReadMode::Unavailable;
};

struct StorageReadRequest
{
    std::string identifier;
    std::uint64_t offset = 0;
    std::optional<std::uint64_t> length;

    OVS_USD_RESOLVER_CORE_API bool isRange() const;

    OVS_USD_RESOLVER_CORE_API static StorageReadRequest all(std::string identifier);
    OVS_USD_RESOLVER_CORE_API static StorageReadRequest range(
        std::string identifier, std::uint64_t offset, std::uint64_t length);
};

struct StorageReadResult
{
    StorageStatus status;
    std::vector<std::uint8_t> bytes;
    std::optional<StorageObjectMetadata> metadata;
};

struct StorageStatResult
{
    StorageStatus status;
    std::optional<StorageObjectMetadata> metadata;
};

struct StorageMaterializeResult
{
    StorageStatus status;
    std::string localPath;
    // Owning lease over the local materialized file. As long as the
    // lease is alive, `localPath` names a valid on-disk file the caller
    // may `mmap`/`fopen`/`copy_file` from. Dropping the lease releases
    // the file back to the concrete bridge's own GC: the ovstorage
    // runtime owns the disk bytes; the resolver holds a handle, not
    // a copy.
    std::unique_ptr<LocalLeaseHandle> lease;
    std::optional<StorageObjectMetadata> metadata;
};

// Destination-side precondition for a write request, mirroring
// ovstorage's SPI `IfDestExists::{Overwrite, Fail, MatchEtag(etag)}`
// shape. Modeling as a single union field (rather than boolean plus
// optional etag) avoids illegal combinations at the bridge boundary.
// All three kinds are wired end-to-end. `MatchEtag` is enforced by
// the concrete ovstorage bridge via `WriteOptions::if_match_etag`
// through the required ovstorage API; a specific bridge or backend may
// still return `Unsupported` when it cannot enforce the
// precondition.
struct StorageWritePrecondition
{
    enum class Kind
    {
        Overwrite,
        Fail,
        MatchEtag,
    };
    Kind kind = Kind::Overwrite;
    std::string etag;

    OVS_USD_RESOLVER_CORE_API static StorageWritePrecondition overwrite();
    OVS_USD_RESOLVER_CORE_API static StorageWritePrecondition fail();
    OVS_USD_RESOLVER_CORE_API static StorageWritePrecondition matchEtag(std::string etag);
};

struct StorageWriteRequest
{
    std::string identifier;
    std::vector<std::uint8_t> bytes;
    std::optional<std::string> contentType;
    StorageWritePrecondition precondition;
    // Absent or empty means no message. Versioning backends (Nucleus) use
    // this as the checkpoint message; other backends store it as x_ov_message
    // user metadata where supported or drop it. It never fails a write: the
    // concrete bridge drops messages with embedded NUL or invalid UTF-8 bytes.
    std::optional<std::string> message;
};

struct StorageWriteResult
{
    StorageStatus status;
    std::optional<StorageObjectMetadata> metadata;
};

enum class StorageWriteAccessOutcome
{
    Allowed,
    Denied,
    Unreported,
    Error,
};

OVS_USD_RESOLVER_CORE_API std::string_view toString(StorageWriteAccessOutcome outcome);

struct StorageWriteAccessResult
{
    StorageWriteAccessOutcome outcome = StorageWriteAccessOutcome::Unreported;
    // Denying address: either the target itself or a parent prefix.
    std::string address;
    std::string reason;
    // Set only for Error; other outcomes leave the default success status.
    StorageStatus status;

    OVS_USD_RESOLVER_CORE_API static StorageWriteAccessResult allowed();
    OVS_USD_RESOLVER_CORE_API static StorageWriteAccessResult denied(std::string address, std::string reason);
    OVS_USD_RESOLVER_CORE_API static StorageWriteAccessResult unreported();
    OVS_USD_RESOLVER_CORE_API static StorageWriteAccessResult error(StorageStatus status);
};

// A snapshot of the address roots a bridge's live routes serve
// (`StorageBridge::listAddressRoots`).
struct StorageAddressRootsResult
{
    StorageStatus status;
    // Each root's address as the bridge reports it, such as
    // `omniverse://host.example/`; empty when `status` is an error.
    std::vector<std::string> roots;
};

// Fields the stat caller reads. A bridge asks its backend for these fields
// and may return more. None asks for existence only. Metadata is what stat asks for.
enum class StorageStatFields : std::uint32_t
{
    None = 0,
    Size = 1u << 0,
    EntityTag = 1u << 1,
    ModificationTime = 1u << 2,
    Metadata = Size | EntityTag | ModificationTime,
};

constexpr StorageStatFields operator|(StorageStatFields lhs, StorageStatFields rhs)
{
    return static_cast<StorageStatFields>(static_cast<std::uint32_t>(lhs) | static_cast<std::uint32_t>(rhs));
}

constexpr StorageStatFields operator&(StorageStatFields lhs, StorageStatFields rhs)
{
    return static_cast<StorageStatFields>(static_cast<std::uint32_t>(lhs) & static_cast<std::uint32_t>(rhs));
}

class OVS_USD_RESOLVER_TYPE_VISIBLE StorageBridge
{
public:
    virtual ~StorageBridge() = default;

    virtual StorageCapabilities capabilities() const = 0;

    // Route-specific write capability. `capabilities().canWrite` is a
    // bridge-level "any write-capable backend is configured?" signal;
    // this method asks "would a write to *this specific identifier*
    // route to a write-capable backend?" — which is what
    // `_CanWriteAssetToPath` actually needs to answer.
    //
    // Default implementation falls back to the global
    // `capabilities().canWrite`. The concrete ovstorage bridge overrides
    // this with `LayerHandle::root_info_for()` so canonicalization and route
    // selection are identical to the operation itself. A bridge whose live
    // router does not claim the identifier returns `false`. Fake
    // test bridges keep the default behavior — they either advertise
    // write globally or not.
    OVS_USD_RESOLVER_CORE_API virtual bool canWriteRoute(std::string_view identifier) const;

    // Route-specific conditional-write capability. Writable Update uses this
    // to decide whether missing coherent validator metadata must fail closed.
    // The concrete bridge asks ovstorage's authoritative per-address route;
    // mixed stacks must not fall back to a bridge-global capability bit.
    OVS_USD_RESOLVER_CORE_API virtual bool canWriteIfMatchRoute(std::string_view identifier) const;

    // Route-specific range-read mode. `capabilities().canReadRange` is an
    // advisory bridge-level any-reduction; this method asks "how would a
    // range read of *this specific identifier* be served?"
    //
    // Default implementation falls back to the global
    // `capabilities().canReadRange`, reporting `Native` or `Unavailable`.
    // The concrete ovstorage bridge overrides this with
    // `LayerHandle::root_info_for()` so canonicalization and route
    // selection are identical to the operation itself. A bridge whose live
    // router does not claim the identifier returns `Unavailable`.
    OVS_USD_RESOLVER_CORE_API virtual StorageRangeReadMode rangeReadModeForRoute(std::string_view identifier) const;

    // Composite-route adapter diagnostic. The concrete bridge asks
    // ovstorage's live per-address route query for `owning_target`, which is
    // the backend name rather than the outer composite root name. Returns
    // `std::nullopt` when the matched root has no owning_target, or
    // when no root claims the identifier. The base implementation
    // returns `std::nullopt` unconditionally; the concrete
    // ovstorage bridge overrides it.
    OVS_USD_RESOLVER_CORE_API virtual std::optional<std::string> resolveOwningTargetForIdentifier(
        std::string_view identifier) const;

    // Route ownership: does a live route claim *this specific identifier*?
    // The chained primary resolver serves an identifier only when one does
    // and forwards it otherwise.
    //
    // The default implementation routes the fixed core remote schemes when
    // the bridge advertises canRead or canWrite. A write-only bridge can
    // therefore own an identifier and accept a Replace write. Without per-route
    // metadata a bridge cannot vouch for `file:`, `omniverse:` or an unknown
    // scheme. The concrete ovstorage bridge overrides this with
    // `LayerHandle::root_info_for()` so canonicalization and route selection
    // are identical to the operation itself, whatever the scheme; it returns
    // `false` when no root claims the identifier.
    OVS_USD_RESOLVER_CORE_API virtual bool routesIdentifier(std::string_view identifier) const;

    // Metadata stat. Requests size, entity tag and modification time.
    virtual StorageStatResult stat(std::string_view identifier) = 0;
    virtual StorageReadResult read(const StorageReadRequest& request) = 0;
    // Materialize the identifier to a local filesystem path. The
    // bridge decides where the file lives — the resolver does not
    // own an on-disk cache and does not pick the destination path.
    // For the concrete ovstorage bridge, the ovstorage runtime owns
    // the local file. The caller reads bytes from
    // `StorageMaterializeResult::localPath` and keeps
    // `StorageMaterializeResult::lease` alive until it is done. See
    // `LocalLeaseHandle` for the lease contract.
    virtual StorageMaterializeResult materialize(std::string_view identifier) = 0;

    // Buffered whole-object PUT. All three precondition kinds are
    // wired: `Overwrite` (matches the C++ wrapper's `no_overwrite =
    // false` default), `Fail` (create-only), and `MatchEtag`
    // (backed by `WriteOptions::if_match_etag`).
    // A concrete bridge may still return `Unsupported` for a
    // precondition its backend cannot enforce, and any bridge that
    // reports `canWrite = false` in `capabilities()` returns
    // `Unsupported` from this method — the resolver-side check on
    // `_CanWriteAssetToPath` is the primary gate but the bridge
    // remains defensively strict.
    virtual StorageWriteResult write(const StorageWriteRequest& request) = 0;

    // Per-address permission probe. Non-const because it can perform backend
    // IO, like stat. Defaults to unreported() so UnavailableStorageBridge and
    // third-party bridges preserve their existing behavior. After its other
    // gates, OpenUSD's _CanWriteAssetToPath treats Allowed, Unreported, and
    // Error as writable; only Denied rejects the path. Close remains the
    // authority for whether a write succeeds.
    OVS_USD_RESOLVER_CORE_API virtual StorageWriteAccessResult checkWriteAccess(std::string_view identifier);

    // Route-specific create-only capability. Writable Update of a missing
    // destination requires it: a capable route closes with
    // `StorageWritePrecondition::fail()` so the object must remain absent;
    // a route without it refuses the open, with no overwrite fallback.
    //
    // The default implementation answers from the bridge-wide
    // `capabilities().canWriteNoOverwrite` any-reduction. That is exact only
    // for a bridge whose routes all share one answer (fake test bridges,
    // `UnavailableStorageBridge`); a bridge serving a stack with mixed
    // routes must override it, as the concrete ovstorage bridge does with
    // `LayerHandle::root_info_for()`, or a non-capable route is reported as
    // create-only and its close fails late with `Unsupported`.
    //
    // Declared last, after `write` and `checkWriteAccess`, so the vtable slots
    // of the earlier virtuals keep their positions. Bridge implementations and
    // shared-core consumers built against the previous header must still be
    // rebuilt: there is no C++ ABI promise in 0.1 (see docs/api-stability.md).
    OVS_USD_RESOLVER_CORE_API virtual bool canWriteNoOverwriteRoute(std::string_view identifier) const;

    // The address roots the bridge's live routes serve now. The storage
    // compares two snapshots to tell whether a root appeared or disappeared
    // (`ResolverStorage::refreshAddressRoots`). Like ovstorage's
    // `list_address_roots`, the snapshot is advisory: it never decides
    // whether an identifier is routed, which stays `routesIdentifier`'s
    // answer.
    //
    // The default implementation returns `Unsupported`: a bridge without
    // per-route metadata routes a fixed set of schemes and has no roots that
    // could change. A bridge whose routes can change after it is created must
    // override it, as the concrete ovstorage bridge does with
    // `LayerHandle::list_address_roots()`, or a change is never reported.
    //
    // Declared after `canWriteNoOverwriteRoute`, for the same vtable reason.
    OVS_USD_RESOLVER_CORE_API virtual StorageAddressRootsResult listAddressRoots() const;

    // Stat for existence only: is there an object at this identifier? The
    // storage calls it for Resolve's existence check and for the MDL and
    // remote search-root probes (`ResolverStorage::resolveExistence`), which
    // read the status and no metadata field. Success means present,
    // `NotFound` absent, and any other status unknown.
    //
    // This asks for no metadata fields, so a backend can answer from a
    // cached directory listing (#422). A successful result can still carry
    // metadata the backend supplied.
    //
    // The default implementation calls `stat`, which is exact for a bridge
    // with one kind of stat (fake test bridges, `UnavailableStorageBridge`).
    //
    // Declared after `listAddressRoots`, for the same vtable reason.
    OVS_USD_RESOLVER_CORE_API virtual StorageStatResult statExistence(std::string_view identifier);

    // Defaults to `statExistence` for None and `stat` for any requested fields.
    // Declared after `statExistence`, for the same vtable reason.
    OVS_USD_RESOLVER_CORE_API virtual StorageStatResult statFields(std::string_view identifier, StorageStatFields fields);

    // ResolverStorage::close() calls this once on the closing thread after
    // marking the storage closed and before draining in-flight calls. It runs
    // concurrently with bridge calls on other threads. Every call still waiting
    // on the backend or reaching it afterwards must return promptly with
    // Cancelled. Cancellation is permanent. An override must not call close()
    // on the storage. If it throws, close() swallows the exception and drains.
    //
    // The default does nothing, so close() waits for outstanding calls to
    // finish as before. The concrete ovstorage bridge overrides this hook.
    //
    // Declared after `statFields`, for the same vtable reason.
    OVS_USD_RESOLVER_CORE_API virtual void cancelPending();
};

class OVS_USD_RESOLVER_TYPE_VISIBLE UnavailableStorageBridge final : public StorageBridge
{
public:
    OVS_USD_RESOLVER_CORE_API explicit UnavailableStorageBridge(std::string reason);

    OVS_USD_RESOLVER_CORE_API StorageCapabilities capabilities() const override;
    OVS_USD_RESOLVER_CORE_API StorageStatResult stat(std::string_view identifier) override;
    OVS_USD_RESOLVER_CORE_API StorageReadResult read(const StorageReadRequest& request) override;
    OVS_USD_RESOLVER_CORE_API StorageMaterializeResult materialize(std::string_view identifier) override;
    OVS_USD_RESOLVER_CORE_API StorageWriteResult write(const StorageWriteRequest& request) override;

private:
    StorageStatus unavailableStatus() const;

    std::string m_reason;
};

} // namespace ovstorage::usd_resolver
