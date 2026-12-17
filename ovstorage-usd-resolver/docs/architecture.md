# Architecture Reference

## Runtime Flow

```text
USD application
  |
  | opens root layer
  v
OpenUSD
  |
  | local file path
  v
OvStorageUsdPrimaryResolver (default local handling)
  |
  v
OpenUSD filesystem assets on local disk
```

```text
USD application
  |
  | opens remote root layer or remote dependency
  v
OpenUSD
  |
  | identifier unclaimed by another plugin's URI resolver
  v
OvStorageUsdPrimaryResolver (storage routes the identifier or outer package)
  |
  | read/stat/range/materialize
  v
ovstorage
  |
  | provider-specific implementation
  v
configured ovstorage provider
```

The resolver composes USD layers and resolves USD asset paths. It can also be
used standalone with ovstorage to validate or materialize USD assets without
rendering them.

## Local vs Remote Behavior

With the chained primary selected, local files use OpenUSD's filesystem assets
by default and need no ovstorage connection. Hosts can opt into storage routing
for local paths. Remote assets use ovstorage when the serving storage has a
route for the identifier. A failure on that route surfaces through
the resolver's diagnostics. With the default downstream resolver, a core-scheme
URL resolves to its normalized identifier when no storage or no matching route
is available for the read. Opening it reports which is missing. A core scheme
disabled by the storage and other unrouted URLs resolve to an empty path.

## Resolver Registration Posture

The plugin registers one OpenUSD type, `OvStorageUsdPrimaryResolver` (D-0019).
Its `plugInfo.json` declares no `uriSchemes`. When selected as primary, it
receives every asset path that no other plugin's URI resolver claims. It
handles local identifiers itself and asks `ResolverStorage::routesIdentifier`
whether the serving storage claims a remote identifier or a package's outer
path. A live route of any scheme, including `omniverse://` or a provider's
own scheme, can answer. The primary delegates routed operations to its
internal `OvStorageRoutedResolver` and forwards remaining paths to its
downstream resolver, subject to the unrouted URL behavior below.

The core has a fixed list of remote schemes (`s3`, `http`, `https`, `hf`).
A storage can narrow that list with `ResolverOptions::remoteUriSchemes`.
A disabled core scheme cannot reach the bridge. Other schemes depend on the
storage's live routes, including routes added after startup. The core list
is independent of OpenUSD registration and has no build option.

**Hosts that relied on the URI type** must select the chained primary. After
registering the plugin, call `ArSetPreferredResolver(kPrimaryResolverTypeName)`
before the first `ArGetResolver()`. The C API `ovstorage_usd_resolver_initialize`
and Python `initialize(stack)` make this selection during initialization (#461).
If OpenUSD selects another primary, `verifyResolverDispatch()` returns
`Unavailable`. To keep a host's own resolver, configure it as the downstream
with `setPrimaryDownstreamResolver` before that first call.

The chained primary owns local identifiers (D-0019 items 8, 9 and 13):
`/x`, `C:/x`, UNC forms and `file:` URLs. It keeps these local by default (D-0020).
When a host opts into routing, it asks a route about each as its
`file:` URL, the only place it uses that URL, so an alias onto a local root
serves a native path through ovstorage; the storage then receives that URL and
the caller keeps their form. A local form no route claims needs no storage. It
keeps the caller's form as its identifier (a `file:` URL its exact spelling
and percent-encoding, a native path `ArDefaultResolver`'s normalization), and
resolves to its native path when the file exists. A UDIM tile-set pattern
resolves to itself when a tile exists, and empty otherwise. Reads, writes and
timestamps use `ArFilesystemAsset` and `ArFilesystemWritableAsset`, so `.usdc`
stays memory-mapped and saves stay atomic, and the write check reads the
file's or directory's permissions. PR #271's `file:` rejection table (NUL
bytes, escapes that decode to package or SDF-argument syntax, queries and
fragments, invalid escapes, relative paths and Windows drive-relative forms)
is refused at every entry point. UNC forms are refused the same way, with no
filesystem call, unless the host allows network shares with
`setPrimaryNetworkShareAccess` (`openusd_host.hpp`) before the first
`ArGetResolver()`; on Linux and macOS they are always refused. To route local forms through the stack, a host calls
`setPrimaryLocalFormRouting(LocalFormRouting::Route)` before the first
`ArGetResolver()`. With the default `KeepLocal`, every local form follows the
filesystem path described above without a route query.

In identifier creation a relative path takes its anchor's class: under a
routed anchor the engine joins it to the anchor. Under a `file:` or UNC local
anchor it is joined in the anchor's form, with `ArDefaultResolver`'s
look-here-first rule for `CreateIdentifier`; under any other native local
anchor, or with none, it is forwarded with the anchor; under a `scheme://`
anchor that no route claims it is joined as a URL and stays absolute. Under a
single-slash core-scheme anchor such as `s3:/scene/root.usda`, `./child.usda`
becomes `s3:/scene/child.usda` even without storage.
Under a local anchor that a route claims, a search-path name other than a UDIM pattern
also follows look-here-first with `ArDefaultResolver` downstream, the route
answering for a file not on disk (#417), so a bare-name sublayer composes from
the search path whether or not the host routes local files. A
`scheme://` identifier that no route claims stays absolute at identifier
creation. With `ArDefaultResolver` downstream, an unrouted URL resolves for
a new asset to itself and cannot be opened or written. The type forwards
every other call verbatim to a downstream resolver that it
creates with `ArCreateResolver` and owns. The downstream is `ArDefaultResolver`
unless the host chooses another `ArResolver` type with
`setPrimaryDownstreamResolver` (`openusd_host.hpp`), by `TfType` or by
registered type name, before OpenUSD constructs the primary type at its first
`ArGetResolver()`; a later call is refused with `Unavailable` and changes
nothing, and an unknown name, a type that is not an `ArResolver`, a type no
plugin declares or the primary type itself is `InvalidArgument`. Context
creation merges the ovstorage context with the downstream's, so one
`ArResolverContext` holds the resolver's context object next to the
downstream's, such as an `ArDefaultResolverContext` search path; binding,
refresh and the current context go to the downstream.
The primary declares `implementsScopedCaches` and caches `Resolve` results
by asset path. It passes cache scopes on only to a downstream whose
plugInfo declares scoped caches. Each of its scopes also carries a stat
cache for the primary and its engine to share (see
[Cache Boundary](#cache-boundary)). Without a preference, OpenUSD chooses
the first eligible plugin primary in type-name order, with `ArDefaultResolver`
last. Native local paths resolve, open and save as they
do with `ArDefaultResolver`, except that the write check reports a file or
directory the process cannot write. A downstream's native local resolved path
is opened and written through Ar's filesystem assets too, so a downstream that
needs its own I/O resolves to a non-local form.

Because a root can appear or disappear while stages are open, a host that
changes its stack's roots (a connection added, removed or replaced, or an
alias changed) then calls `refreshAddressRoots(storage)` (`openusd_host.hpp`);
ovstorage reports no such change itself. The storage re-lists its roots and
compares them, by address, with the previous listing. Only when the set
changed in a way that can change an answer the storage already gave does the
call send one `ArNotice::ResolverChanged` (#409): an added or removed root
covers an address the storage was asked about (it records each distinct
address it hands its bridge, in that routed form, failed lookups included,
up to `ResolverStorage::kMaxAskedAddresses`), or there was no previous listing
to compare with. Cover follows ovstorage's router: same scheme and host, and
the root's path segments start the address's, except that a root shaped like
a scheme fallback root (`s3:///`, `https://anonymous-fallback.invalid/`),
which the router answers for any authority on its scheme, covers the whole
scheme; where the router cannot be matched exactly it errs toward covering. So a rotation that keeps the same roots, and
a sign-in that adds roots no open stage asked about, send nothing, and the
host needs no scope check of its own. Ar scopes that notice by context, never by
asset path: it affects contexts holding an `OpenUsdResolverContext` for that
storage, and contexts holding no ovstorage context object when the storage is
the process default, which serves all calls made with no ovstorage context
bound, reads and writes alike (D-0018). A context holding another storage,
or a null one, is unaffected. An affected stage re-resolves all of its asset
paths, not only those under the changed roots. OpenUSD recomposes a sublayer, reference or payload only when
its computed identifier changes, so an arc that failed to open under an
`omniverse://` identifier before its root existed is opened only when the host
reloads the stage (`UsdStage::Reload()`, which binds the stage's context);
asset-path values and direct `Resolve` calls follow at once.

## Default storage and explicit bindings

`setDefaultResolverStorage(storage)` (Python `set_default_storage(storage)`)
registers the process default for all calls made with no ovstorage context
bound, including root-layer opens, metadata queries and writes on any thread.
A bound ovstorage context always wins, including null or read-only storage;
a binding containing no ovstorage context object does not override the default.
A save uses the binding present when it runs, not automatically the storage
used to open the stage. Bind the stage's context around saves to select that
storage explicitly. Leaving the default unset, or clearing it with C++
`setDefaultResolverStorage(nullptr)` or Python `clear_default_storage()`,
prevents unbound calls from using ovstorage: remote opens and writes fail with
the stock `ArDefaultResolver` downstream, while a host-selected downstream may
serve them.

`DefaultStorageScope` and explicit-scope registrations are deprecated and
ignored. They share one OpenUSD `TF_WARN` per process across C++, Python and
bootstrap calls; canonical registration and clearing do not emit it. Removal
is scheduled for 2.0.0; see [API stability](api-stability.md#default-storage-compatibility).

## ovstorage Boundary

The resolver calls ovstorage through the narrow `StorageBridge` contract. It
exposes only the operations used by the resolver:

- whole-object and range reads;
- stat and object metadata;
- bridge-owned local materialization leases;
- whole-object writes with explicit destination preconditions;
- aggregate and per-address capability checks, including range-read mode;
- per-address owning-target lookup for adapter diagnostics; and
- normalized storage status and error codes.

The resolver does not call provider SDKs directly.

The host-provided `ovstorage_cxx17::Stack` is the sole operational router.
`stat`, read, materialize, and write calls reach it without a resolver-side
route preflight. Per-address capability and ownership decisions use
`StackRef::root_info_for()`, which shares ovstorage's aliasing,
canonicalization, and live route table. `list_address_roots()` is retained only
for aggregate advisory capabilities and, through
`StorageBridge::listAddressRoots()`, for detecting that the root set changed;
it never decides a route, and discovery failure does not make otherwise
routable data operations fail.

## Write Boundary

`ArResolver` writes are whole-provider-object operations. The write target is
normalized once before capability lookup or local staging; SDF format
arguments are removed because they select file-format behavior rather than a
different stored object. A package-inner identifier is rejected before
materialization or PUT. Callers replace an outer USDZ only by naming the outer
package directly; editing individual package members is outside the resolver's
write contract.

`ArResolver::WriteMode` controls local staging and the close-time storage
condition. `Replace` starts from an empty file and uploads with overwrite
semantics. `Update` seeds from the existing object and preserves every byte
outside ranges written by the client. A missing `Update` target starts from an
empty seed and closes with a create-only precondition, so a concurrent creator
produces `Conflict` instead of being overwritten; it is admitted only on a
route that advertises create-only writes. The resolver never infers a new
logical EOF from the highest offset written; clients request `Replace` for
whole-object replacement.

Writable assets stage in a uniquely created private directory. The
suffix-bearing target file is created exclusively before OpenUSD opens it, so
format dispatch retains `.usd`, `.usda`, `.usdc`, or another validated suffix
without a check-then-open pathname race. Cleanup removes the owned directory,
including any sibling left by a failed `TfSafeOutputFile` rename, before a
failed local close can reach the provider PUT.

For an existing `Update` target, the selected route's If-Match capability
controls the close precondition. A capable route requires a nonempty ETag from
the seed materialization; missing or empty validators abort the open. Routes
without If-Match support use overwrite even if materialization returns an ETag.
For a missing `Update` target, the selected route's create-only capability
decides admission: a capable route closes with create-only, and a route that
does not advertise `supports_no_overwrite_write` is refused at open, before
any bytes are staged, with a diagnostic naming the route and the missing
capability, or saying create-only support could not be confirmed when the
route could not be asked (closed storage, or no writable route claims the
identifier). There is no overwrite fallback: failing late at `Close()` with
`Unsupported` would lose the save, and an unconditional create could replace
a concurrent creator. The open is the single enforcement point.
`CanWriteAssetToPath` carries no write mode and stays mode-agnostic, so
`SdfLayer::CreateNew` and `UsdStage::CreateNew`, which consult it before
their `Replace` save, keep working on such routes; `UsdStage::Export` is
unaffected because it always uses `Replace` and never consults the
writability query. Both decisions come from
ovstorage's per-address route query, never from the aggregate bridge
capability bits. A rejected conditional close is never retried as overwrite.
Other materialization failures abort the open rather than turning into a
create.

The bridge contract is represented in
`include/ovstorage_usd_resolver/storage_bridge.hpp`. It deliberately models
capabilities and normalized resolver-facing errors before choosing whether the
concrete ovstorage binding is linked directly, loaded dynamically, or provided
by an embedding host.

Layering (two files, two responsibilities):

- `storage_bridge.hpp/.cpp` — the resolver-facing **contract**. Declares the
  abstract `StorageBridge` interface, the value types the resolver hands
  callers (`StorageStatus`, `Capabilities`, request/response records), and
  the always-available `UnavailableStorageBridge` used when no concrete
  backend is configured.
- `ovstorage_stack_bridge.hpp/.cpp` — one **concrete implementation** of that
  contract, backed by an `ovstorage_cxx17::Stack`. Provides
  `OvStorageBridgeOptions`, the `createOvStorageBridge` /
  `ovStorageBridgeFactory` entry points, and the internal
  `OvStorageStackBridge` class the factory returns. Additional implementations
  (host-provided stacks, in-memory bridges for tests) can be added alongside
  it without touching the contract.

The resolver core links against the contract; the concrete implementation is
optional at build time. no-SDK builds link `storage_bridge` only and report
`UnavailableStorageBridge` through the storage.

Configuration uses a host-provided bridge factory plus explicit resolver
scope. This lets standalone tools and embedded hosts
create resolver-owned bridge instances without relying on a
process-global raw ovstorage handle.

## Configuration

The configuration model supports standalone OpenUSD usage, embedded
application initialization, and optional diagnostic tracing, and does not
require any private endpoint to be baked into docs or tests.

`ResolverOptions` carries the resolver-facing pieces of that model: a storage
bridge factory, an optional trace sink, an isolation key hosts may use as a
per-stage/per-job label, the per-storage remote scheme list, and an opt-in
legacy-compatible Resolve-existence policy. The
configuration API does not use a process-global raw ovstorage handle — hosts
build their own bridge (or point at a stack-config file) and hand it to the
resolver through the factory.

See [configuration.md](configuration.md) for the field-by-field contract and
the host/bridge/resolver ownership split.

### Diagnostic boundary

Storage operations use exact identifiers and return provider status messages
unchanged to their direct caller. Before a trace event crosses into a
host-provided `ResolverTraceSink`, the storage removes URI userinfo and hides
query values, fragment values, and SDF format arguments from identifiers. It
also redacts scheme-prefixed URI tokens and query and fragment values in
scheme-less HTTP request targets such as `GET /scene.usda?signature=...`
in trace status messages and event detail. Userinfo removal in messages fails
closed: after each `://`, everything through the last `@` before the next `/`
or whitespace is removed, even across quotes and field separators, so a later
field containing `@` in that span is removed too. If the text to remove
contains `?` or `#`, it may be a query or fragment, so everything after `://`
up to the next whitespace becomes `<redacted>`. Providers must omit
credentials from the surrounding prose.
The CLI applies the same policy before storing doctor records and
before formatting other passive command output and errors. Exact `resolve`
output remains functional data rather than a passive diagnostic.

When `OvStorageRoutedResolver::_OpenAsset` fails to materialize a remote asset,
it also posts one TF diagnostic on the calling thread, independently of whether
the storage has a trace sink. The text is
`ovstorage-usd-resolver: could not open '<identifier>': <code>: <message>`,
with the final `: <message>` omitted when the provider message is empty.
The code comes from `toString(StorageErrorCode)`, the caller's resolved
identifier passes through `redactIdentifierForDiagnostics`, and the provider
message passes through `redactDiagnosticMessage`. `NotFound` posts `TF_WARN`
because Sdf/Usd already report a missing-layer error; every other failure code
posts `TF_RUNTIME_ERROR`. Existing trace events remain unchanged. This path
does not add diagnostics for `_GetModificationTimestamp`, `_GetAssetInfo`,
disabled schemes, or a local `ArFilesystemAsset::Open` failure after
successful materialization.

With the default downstream and no storage on the calling thread, `Resolve`
preserves the normalized core-scheme identifier. Opening a remote stage or
composing a remote reference reaches `OpenAsset`, just as a direct open
does. The primary returns an empty asset and posts a `TF_RUNTIME_ERROR` with
the redacted identifier and the reason its storage lookup failed. An unbound
call can find no registered process default. The other cause is a bound
ovstorage context that contains no storage (it still decides and fails closed).
A binding that holds no ovstorage object does not override. The message tells
the caller to keep `ScopedDefaultContext(storage)` active from stage creation
through the first open, pass a context with storage to
`UsdStage::Open(url, context)`, or, for calls with no ovstorage context bound,
register a default with `setDefaultResolverStorage(storage)` (Python
`set_default_storage(storage)`). The first call for each cause posts the error.
Further calls for that cause across the process suppress it until
`kReadDiagnosticInterval` (60 seconds) has elapsed since the last post.

When a storage enables the core scheme but has no route for the identifier,
`Resolve` also returns the normalized identifier, with existence verification
on or off. `OpenAsset` posts `no storage route serves '<redacted identifier>'`
without requesting a stat or materialization. The primary suppresses repeats
for each of the last 64 distinct redacted identifiers for up to 60 seconds.
If the bound storage has been closed, the open reports that cause directly.
For a stack built from TOML, a missing route can also mean the configuration
failed to load. Run `ovstorage-usd-resolver doctor --stack-config <path> --json`
with the host's provider directory and inspect `ovstorage_stack_config` for
the setup error.

When existence verification reports a named remote object missing,
`OvStorageRoutedResolver::_Resolve` records the `resolve.end` trace and posts
`TF_WARN` before returning an empty path. The warning reads
`ovstorage-usd-resolver: could not resolve '<identifier>': not_found: <message>`,
with the same redaction and optional provider message as the open diagnostic.
When a host handles an expected miss, it calls `resolveForExistenceCheck`
from `openusd_host.hpp`, for example before creating an edit layer. This
performs the same Ar lookup and keeps the `resolve.end` trace while silencing
the missing-object warning for that probe. When an Sdf operation such as
`SdfLayer::Find` or `SdfLayer::SetIdentifier` performs the lookups internally,
the host can enclose it in an `ExpectedMissScope`. This suppresses the same
warning for every lookup on the calling thread until the outermost scope
ends. The scope preserves lookup results, traces and Ar's cache semantics.
A plain `ArResolver::Resolve` outside the scope carries only the identifier.
Routed local forms keep the usual quiet local miss. During UDIM tile
discovery, `Resolve` receives each expanded filename. It treats a run of
exactly four digits from 1001 through 1100 as a possible tile number and
suppresses the warning even when the number touches letters, as in
`albedo1001.exr`. This is the range UsdShade and Storm probe in OpenUSD
25.11. If a digit touches the tag, as in `albedo_v2<UDIM>.exr`, the expanded
name `albedo_v21002.exr` is indistinguishable from an ordinary numbered file.
Discovery still finds existing tiles, but each missing tile in that pattern
can warn. A missing `wood_2048.png` also warns. A registered Sdf layer
extension takes precedence, so a missing layer such as `shot.1002.usda` still
warns. The MDL look-here-first and remote search-root checks use
`routeExistence` for their initial probes. When the routed engine rechecks a
candidate found under a search root, it still treats that lookup as a probe.
If the object has disappeared, the search continues quietly to the next root.
Metadata stats and resolves with verification disabled also stay quiet.

## Package and USDZ Boundary

USDZ support separates a remote outer package from its package-relative inner
paths. The resolver materializes the outer provider object to a leased local
file when OpenUSD asks it to open that object; OpenUSD's package resolver then
seeks and reads the package contents.

Implemented behavior for valid package identifiers:

- remote outer package path is resolved through ovstorage;
- inner path is preserved;
- a path-relative dependency authored inside a package preserves the package
  anchor when its joined member path is nonempty. Relative joins may retain
  leading `..` segments when climbing above the
  innermost package root; this does not validate member containment.
  A root-relative path starts at that root and clamps parent traversal there,
  with its leading slash stripped. References naming only that root (`/`,
  `/..`, `/a/..`, or relative `.` and `..` when they reach that root) pass
  through unanchored because they name no package member.
  Authority-relative, query-only, and fragment-only references
  are not anchored to a package member. An absolute URI leaves the package and can
  resolve through another scheme if the same storage routes it;
- SDF format arguments are preserved;
- materialized package files are scoped and cleaned up;
- errors distinguish missing outer package from missing inner package.

OpenUSD's built-in package resolver owns the contents of the materialized
package. The ovstorage resolver resolves, preflights, reads, or materializes
the remote outer package while preserving the full package identifier for
OpenUSD package machinery.

## Cache Boundary

The resolver holds no materialized-byte cache. Every `ResolverStorage::materialize`
call goes straight through the storage bridge; the bridge returns a
`MaterializedAsset` whose opaque `LocalLeaseHandle` keeps the local
file alive until the asset drops. The ovstorage runtime (or, for the
HTTP fallback, the bridge-owned `TempFileLease`) owns the on-disk
bytes and picks its own GC cadence.

When `ResolverOptions::resolveVerifiesExistence` is enabled, the storage does
hold a bounded metadata-only cache for `_Resolve()` stat results. It is scoped
to one storage/context, caches only success and authoritative `NotFound`, uses
separate positive and negative TTLs, and coalesces concurrent same-key probes.
`_Resolve()`'s own check reuses only a found answer: a cached `NotFound`, or
the `NotFound` of a probe that started before the check began, makes it probe
again (`CachedAbsence::Reprobe`), since its caller may have just created the
object through another client. The MDL look-here-first check and the remote
search-root walk, which find most names missing, reuse missing answers for
the negative TTL (`CachedAbsence::Reuse`).
Package inner paths and SDF format arguments key the remote outer object. A
successful resolver write invalidates that key and prevents an older in-flight
probe from repopulating it. A refresh that finds the address roots changed
(`ResolverStorage::refreshAddressRoots`) drops the whole cache the same way,
since an entry may name an identifier whose route appeared or disappeared.
Authentication, routing, transient, and backend failures are never cached as
absence.

One lock guards the cache, and every `_Resolve()` existence lookup takes it,
so the per-key operations do not walk the entries: a hit, an insert, an
eviction and a write's invalidation of its key each do an amortized constant
amount of work whatever the bound (`src/resolve_existence_cache.hpp`);
amortized because an insert that grows the map can make it rehash. The one
linear operation is the drop of the whole cache on a root change, which
destroys every entry under the lock. Entries are kept in order of use, and
per result class in order of expiry, which is insertion order because a class
shares one TTL. An expired entry is never returned. It is dropped when it is
looked up, an insert reclaims at most two, and an insert at the bound takes an
expired entry before it evicts the least recently used live one. Until then an
expired entry counts toward the bound.

The concrete bridge names the fields each caller reads in
`StatOptions::fields`. Outside a scope, a verifying `Resolve` requests no
fields for its existence check, `_GetModificationTimestamp` requests
modification time, and asset info requests size and entity tag, in the stat
`Resolve` makes for a layer (see below) or else in `_GetAssetInfo`.
`ArAssetInfo.version` is the object's entity tag on every route (D-0021). The MDL look-here-first and
remote search-root probes request no fields even inside a scope.
`CanWriteAssetToPath` requests permissions when the bridge checks access by
stat. With the negative TTL at zero the resolver keeps no missing answer,
so repeated probes rely on the host's stack to bound backend requests.
See [Existence probe cost](configuration.md#existence-probe-cost).

A cache scope holds the second piece of metadata-only state: stat results
for as long as the scope is open (#415). Opening a layer asks about the same
object up to three times (`Resolve`'s existence check, `_GetAssetInfo`,
`_GetModificationTimestamp`), and `UsdStage::Reload` asks all three again for
every layer. Inside an `ArResolverScopedCache` the chained primary type gives
every thread that carries the scope one `ResolverStorage::statInScope` scope,
which the primary and its routed engine share. It keeps two results per provider
object, success or failure, because the two kinds of stat differ (see above):

- A metadata result from one stat asking for size, entity tag and modification
  time. A verifying `Resolve`, `_GetAssetInfo` and `_GetModificationTimestamp`
  share it. A listing entry on S3, Azure or GCS carries this union, so a
  listing-backed `metadata_cache` can answer even the first in-scope
  `Resolve` without a per-layer HEAD. Asset info and timestamps always use
  the metadata result because an existence-only stat requests no fields.
- An existence result, from the existence-only stat, for the MDL
  look-here-first check and the search-root walk, whose object's metadata
  nothing reads afterwards. A metadata cache in the host's stack can
  therefore answer them inside a scope as it does outside one. A verifying
  storage makes that stat through the Resolve-existence probe and shares its
  cache entry.

An existence question is answered by whichever of the two settles it, with
Success or NotFound, so `Resolve`'s check makes no stat for an object a
search-root probe already found, and a metadata stat that failed some other way
never replaces what an existence stat found.

Concurrent first calls of one kind share one stat. A result enters a scope
only from a stat that started after the scope began, so a new scope, such as
the one `UsdStage::Reload` opens, always asks the stack again, whatever an
earlier scope or the Resolve-existence cache holds. Nothing expires inside a
scope. A bridge write drops both results of the written object from every
live scope, with the same outcomes as for the Resolve-existence cache, and a
root change drops the storage's results. The state is bounded by the scope's
lifetime and holds no bytes.

A layer opened inside a scope by its identifier therefore costs one shared
metadata stat, whether or not the storage verifies existence, and a reload in the same
scope costs none. A layer found by a bare name under a remote search root
costs more: the walk adds at most one existence-only stat for each remote
root it tries, and none for a root whose answer the scope already holds;
`Resolve` then takes the walk's answer, and asset info and the timestamp
still need the shared metadata stat, which an existence result cannot answer.

With no scope open, `_GetModificationTimestamp` makes one stat for its own
field on every call, and asset info costs one stat for its fields per
`Resolve` and `_GetAssetInfo` pair (below). OpenUSD compares the timestamp to
decide whether to re-read a layer, so a reused one could hide a change, and
neither call reads the Resolve-existence cache, whose results come from
existence-only stats. The routed engine receives scoped stat results only through the
chained primary's cache scopes.

Asset info's stat is made in `Resolve`, not in `_GetAssetInfo` (#483).
`SdfLayer::FindOrOpen` constructs a new layer, and asks for its asset info,
while it holds Sdf's layer-registry lock, so a storage request made in
`_GetAssetInfo` keeps every other layer open in the process waiting for it:
layers open one at a time, each paying a round trip under the lock. OpenUSD
calls `Resolve` for the layer first, on the same thread and before it takes
that lock. For an identifier Sdf can open as a layer (its extension is one a
registered Sdf file format claims; a texture or an MDL module is not
prepared), a `_Resolve` that returns the identifier therefore ends by making
the stat asset info reads:

- Inside a scope it makes sure the scope holds the object's metadata result,
  which `_GetAssetInfo` then reads. A verifying `Resolve` already made that
  stat; a non-verifying one makes it here.
- With no scope open it makes the size and entity tag stat and keeps the
  result for the calling thread (`detail::keepAssetInfoStat`). The thread's
  next `_GetAssetInfo` for the same object through the same storage answers
  from it, makes no storage request and emits `asset_info.from_resolve`.

The kept result is a handover between two adjacent calls, not a cache. A
thread keeps one, the latest `Resolve`'s. Every `GetAssetInfo` on the thread
takes it before it does anything else, whether or not it reports it, so a
second call asks the storage, and so does one that follows a call that
returned early or went to the downstream resolver. `_ResolveForNewAsset`,
`_OpenAssetForWrite` and the writable asset's `Close` drop it, because the
thread is replacing what `Resolve` saw. The primary and its routed engine drop it at the
start of these calls and of `_Resolve`, for a path of any class. A write a
host makes with `ResolverStorage::write` itself is not a resolver call and
does not drop it: a `GetAssetInfo` that directly follows a `Resolve` made
before such a write reports the object as that `Resolve` found it, and the
next call reports the written one. It is used only for the same storage
instance and the same provider object, and not after five seconds
(`kKeptAssetInfoStatMaxAge`) or once the storage is closed. Any
`_GetAssetInfo` that no `Resolve` on the same thread directly preceded makes
the stat itself, as before. The stat never changes what `Resolve` returns: a
storage that does not verify existence still resolves an object the stat
found missing, and the asset info that follows is empty. A bridge whose stat
throws does not make `Resolve` throw either: the failure is kept like any
other, and the asset info that follows is empty without a second request.

The primary type resolves a native path a route claims through its `file:`
URL and returns a native path, and OpenUSD then asks for asset info under the
URL of the path returned, which can spell the object differently: on Windows
a `c:` path resolves to `C:` where the route claims both spellings. The
primary type therefore names the object as it will be asked for
(`detail::ScopedAssetInfoObject`), and the routed engine's `_Resolve` prepares
asset info for that object while it still checks existence on the caller's
URL.

A layer open costs the same number of stats as before; one of them moved from
under the lock to before it. What changed is the cost of a `Resolve` that no
open follows, for a layer identifier only: with no scope open it makes one
size and entity tag stat per call, and in a scope on a storage that does not
verify existence it makes the object's one shared metadata stat. Asset info
read directly after a `Resolve` on the same thread describes the object as
that `Resolve` found it.

Some paths still make a storage request under the layer-registry lock, as
many as before this change. `SdfLayer::Reload` begins with
`SdfLayer::UpdateAssetInfo`, which takes the lock and calls `Resolve` and
then `GetAssetInfo` under it, so the stats `Resolve` makes are under it too
and the resolver has no earlier call to make them in; only a scope that
already holds the layer's metadata answers both without a request. OpenUSD
reloads layers one after another (`SdfLayer::ReloadLayers`).
`SdfLayer::CreateNew` calls `ResolveForNewAsset`, which prepares nothing, so
its `GetAssetInfo` makes the stat. A layer open with no scope that waits more
than five seconds for the registry lock, behind a holder that is itself slow
such as a reload making its stats, finds what its `Resolve` kept too old to
use and makes the stat under the lock. Inside a scope the primary type
answers a repeated `Resolve` from the scope's resolved paths without reaching
the routed engine. When a resolver write has dropped
the scope's metadata for a layer since its first `Resolve`, a first open of
that layer in the same scope makes the stat in `GetAssetInfo`, under the lock.

Known residual: Pcp opens the sublayers of a layer that has two or more on
worker threads that bind the context but open no scope. Those opens cost
what an unscoped open costs, and a later reload inside the host's scope
makes one shared metadata stat for each such layer.
Removing it needs OpenUSD to hand the caller's scope to
those tasks, as it does for prim indexing.

The concrete bridge requires ovstorage's `ovstorage_cxx17::Status::code_name` field. Only an
object-operation error with coarse `NotFound` and fine-grained `NotFound`
is authoritative absence. `NotConfigured` and no-route failures map to
`Unsupported`; missing or unrecognized identity maps to `BackendError`.
Setup failures (configuration loading, stack construction, plugin loading)
never describe missing USD objects, even if ovstorage reports `NotFound`.
Classification does not inspect human-readable error messages.

Direct storage callers can request ranges through `StorageBridge::read` with
an offset and length. OpenUSD asset opening uses bridge materialization because
`ArAsset` needs a stable backing object; the bridge falls back to a whole-object
read when a provider does not supply native local materialization.

The concrete bridge derives `StorageCapabilities::canReadRange` as an advisory
any-reduction over the discovery snapshot's `range_read_strategy`: it is true
when at least one discovered root serves ranges. Empty or failed discovery
returns false. A nonempty stack can therefore report false. For a specific
identifier, `rangeReadModeForRoute` and the per-result `supportsRangeRead` /
`rangeReadMode` metadata use `StackRef::root_info_for()` for the identifier
operated on. The aggregate is never a per-identifier answer: heterogeneous
stacks and dynamic routes use the live route lookup rather than the snapshot.

`StorageRangeReadMode::Native` maps ovstorage's `Native` strategy;
`Synthesized` maps `CachedReadThrough` and `MaterializeOnly`, where ovstorage
serves the window by caching or materializing the whole object. `Unsupported`,
unknown strategies, unavailable bridges, and failed route lookups map to
`Unavailable`. `supportsRangeRead` equals `rangeReadMode != Unavailable` on
stat, whole-object and range read, and materialize metadata. Neither stack
non-emptiness nor a successful whole-object read implies range support, and
the derivation uses no scheme or provider checks. Operation failures still
propagate independently of this capability report.

`ResolverStorage::rangeReadModeForRoute` applies the storage's remote scheme
gate before forwarding the exact identifier to the bridge. The base
`StorageBridge` implementation defaults to `Native` when its aggregate
`canReadRange` is true and `Unavailable` otherwise; adapters with heterogeneous
routes override that default, as the concrete ovstorage bridge does.

`include/ovstorage_usd_resolver/materialization_cache.hpp` exposes only the
`MaterializedAsset` lease type despite its filename; the resolver has no
materialized-byte cache API.

Two concrete lease shapes ship with the resolver:

- The concrete ovstorage bridge routes to
  `Stack::read_local_file` and, on success, hands back a lease
  wrapping the ovstorage runtime's own `ovstorage_cxx17::LocalDelegate`.
  The bridge reads `LocalDelegate::info()` before moving the delegate into
  that lease, so the local bytes and returned metadata describe one
  materialization operation; it never follows a successful materialization
  with a separate `stat`.
  Dropping the delegate asks the ovstorage runtime to GC the local
  file per its own policy — resolver-side eviction, budget, and LRU
  are gone with the cache. This is the path the `file` layer takes.
- Backends whose Layer surface does not implement `read_local_file`
  (including the shipped HTTP plugin) fall back to a bridge-owned
  `TempFileLease`: the bridge reads bytes and writes them to a temp
  path whose lease unlinks the file on drop. The resolver's public
  header still sees only the type-erased `LocalLeaseHandle`; no
  ovstorage type leaks.

`MaterializedAsset` is move-only; ordinary destruction runs the
lease's deleter and releases the file. There is no `release()` verb
— `ovstorage_cxx17::LocalDelegate` has no detach API, so a resolver-side
`release()` returning only a path would either be unsafe or would
require an ovstorage-side extension. Callers that need the file
beyond the lease's lifetime `std::filesystem::copy_file` before the
`MaterializedAsset` drops. The CLI's `materialize --out` command is
the one in-tree consumer that needs this and does exactly that.

Concurrent `materialize` calls are independent by construction: the storage
holds no per-identifier mutex or byte cache, calls the bridge for each request,
and receives a separate lease for each result.

## Search-Path Boundary

Relative dependencies of an explicit remote layer anchor to the layer's URL.
The primary resolves the resulting identifier through the serving storage
when a route claims it. Without a remote anchor, a bare name follows the
local search path by default. Hosts can explicitly add remote search roots
as described below.

### Host-supplied search path

Hosts can call `ovstorage::usd_resolver::setDefaultSearchPath` from
[`openusd_context.hpp`](../include/ovstorage_usd_resolver/openusd_context.hpp)
before the first USD use and again whenever their search directories change.
It replaces `ArDefaultResolver`'s process-wide default search path with the
host's directories in order followed by the current entries of
`PXR_AR_DEFAULT_SEARCH_PATH`. Hosts that never call it retain unchanged
OpenUSD behavior.

For a bare name, resolution searches the current directory, the bound
`ArDefaultResolverContext` (such as the root layer's directory for a
default-context open), the host entries in order, then the environment entries.
OpenUSD's identifier creation first anchors a bare name beside its layer when
that file exists; otherwise it leaves the name bare for search resolution.

This is resolver-global state, not context state: it reaches default-context
root and session opens, explicit and captured contexts, `ScopedDefaultContext`,
`ArResolverContextBinder`, and direct `ArGetResolver().Resolve` calls.
Captured contexts need no rebuild. A change is honoured by the next
resolution, except inside an active `ArResolverScopedCache` scope, which can
keep returning a cached result until it ends; an already-open stage keeps its
composed bare-name layers' resolved files until re-opened. A context-based
alternative is insufficient: when merging default contexts, OpenUSD keeps the
primary resolver's `ArDefaultResolverContext` and discards a second object of
that type supplied by a URI resolver.

`PXR_AR_DEFAULT_SEARCH_PATH` is read on every call rather than once at
startup, so changing the process environment after startup can make a call
append entries that differ from the unset baseline.

Entries are local directories or remote search roots (#391): a
`scheme://authority/path` directory URL with no userinfo, query, fragment,
package member or Sdf format arguments. Empty entries, `file:` URLs and other
URI-shaped entries return `InvalidArgument` without changing the list or
resolution. A root is accepted before any route serves it. Only the chained
primary type with `ArDefaultResolver` downstream searches remote roots, in list
order with local directories: it joins the name to the root as a URL and asks
the serving storage whether that routed identifier exists, as Resolve does.
A hit resolves to the routed identifier's Resolve result. An unrouted root, a
NotFound and any other error move on to the next entry; `Unavailable` and
`Timeout` also skip the root without a probe for five seconds, for the
storage that answered so (D-0006, 2026-11-17 #391 update): another storage
that routes the root still probes it. `ArDefaultResolver` is never given
remote roots.
A host that publishes remote roots:
- calls `refreshAddressRoots(storage)` (`openusd_host.hpp`) after sign-in,
  reconnect or any other change to the roots its stack serves. That ends every
  root's backoff, so a reconnected server is searched again at once instead of
  after the window;
- keeps `ResolverOptions::resolveVerifiesExistence` on, so a probe under a
  remote root is cached by the storage (a hit for the positive TTL, a miss
  for the negative TTL; Resolve's own check reuses only hits). Without it no
  answer is kept: a lookup that no cache
  scope answers probes again every routed root the search reaches, and the
  search stops at the first root that has the name. With it on and the
  negative TTL at zero, hits are still kept but misses are not: a lookup
  probes again each root it reaches where the name was missing, once the
  previous probe of that address has completed and unless a cache scope
  already holds the lookup's result. What a probe costs is the stack's to
  bound (see [Existence probe cost](configuration.md#existence-probe-cost));
- passes only local directories to any search path it sets on
  `ArDefaultResolver` directly, for example while the ovstorage resolver is off:
  `ArDefaultResolver` would search a URL entry as a local path.

Relative entries become absolute against the current directory
at call time, and directory existence is not checked. A single-letter prefix
such as `C:\` or `C:/` is a Windows drive letter, not a URI scheme, and is
accepted as a local path. An empty vector clears the host entries while
retaining the environment entries. `getDefaultSearchPath()` returns the host's
entries from the last successful call, without environment entries, exactly as
the caller wrote them: relative entries stay relative, so reapplying them
after a working-directory change can search different directories.

A primary resolver other than `ArDefaultResolver` must honour that resolver's
default search path itself: the call updates `ArDefaultResolver` only and still
returns success, so hosts using another primary must configure its search path
themselves. Do not mix this API with direct
`ArDefaultResolver::SetDefaultSearchPath` calls: each setter replaces the
previous default list. Calls to `setDefaultSearchPath` are serialized with each
other, so the getter and the effective list always come from the same call, and
a `ResolverChanged` listener on the setting thread may call the setter or the
getter; the setter returns only after those listeners do. A setter call from a
listener sends another `ResolverChanged` to every listener, so that listener
must guard against re-entry. The nested call's list replaces the outer call's,
and the outer call still returns success.

Thread safety depends on OpenUSD's primary resolver (#389):
- **The chained primary type with `ArDefaultResolver` downstream:** the call may
  run while other threads resolve. Once a host calls it, that type searches a
  locked copy of the list itself, and a search path set directly through
  `ArDefaultResolver::SetDefaultSearchPath` no longer applies.
- **Any other configuration:** as with OpenUSD's setter, the call is not
  thread-safe with other `ArResolver` operations, and hosts must serialize
  changes against resolution and stage opens.

### Hierarchical reference anchoring

`joinIdentifier`, the engine's `OvStorageRoutedResolver::_CreateIdentifier`,
and CLI `--base` joins resolve hierarchical references against URL-shaped
`<scheme>://` anchors using RFC 3986 section 5 component rules:

- path-relative references merge with the anchor's directory and remove dot
  segments;
- root-relative references (`/shared/material.usda`) keep the anchor's scheme
  and authority and replace its path;
- authority-relative references (`//other.example/material.usda`) keep the
  anchor's scheme and replace its authority and path;
- query-only references (`?q`) keep the anchor's path and replace its query;
- fragment-only references (`#f`) keep the anchor's path and query;
- query-plus-fragment references (`?q#f`) keep the anchor's path and replace
  its query and fragment.

Path and authority references never inherit the anchor's query: they use
their own query when present, and the result has no query when it is absent.
Nonempty references never inherit the anchor's fragment: they use their own
fragment when present, and the result has no fragment when it is absent.
References with their own scheme are independent of the anchor and retain
normal identifier normalization. Percent escapes are preserved without decoding.

The resolver retains its existing path canonicalization alongside RFC
component inheritance. When resolving a path reference, repeated slashes in
the URI path collapse to one: `/a//b.usd` becomes `/a/b.usd`. Subsequent
normalization of claimed remote identifiers applies the same rule. These
joins address the canonicalized object key even if the provider treats the
original spelling as a distinct object. URI query and fragment bytes are not
subject to this slash collapsing.

For a valid package reference from a URL anchor, only its outer asset follows
these URI rules. The inner identifier is preserved byte-for-byte, including
dot segments, duplicate slashes, and nested package syntax. This preservation
requires `parsePackageIdentifier` to report a valid package; malformed
package-shaped references can instead be normalized as URI path bytes.

An empty reference to `joinIdentifier` names the normalized anchor, including
its fragment and SDF format arguments, for compatibility. OpenUSD's
`_CreateIdentifier` returns an empty identifier for an empty asset path before
calling the join helper. For nonempty references, the anchor's SDF format
arguments are never inherited; only the reference's arguments are preserved.
A reference containing only SDF format arguments is still nonempty: against
a non-package URL-shaped anchor, it inherits the anchor's path and query,
drops the anchor's fragment and SDF arguments, and keeps its own arguments.

Valid package anchors preserve the outer package and apply path joins to the
innermost member path. Relative joins can retain leading `..` segments:
`../../x.usd` against `pkg.usdz[dir/root.usd]` becomes `pkg.usdz[../x.usd]`.
Preserving the package anchor does not guarantee member containment.
Root-relative paths start at the innermost package root and clamp parent
traversal there; `/../x.usd` against the same anchor becomes `pkg.usdz[x.usd]`.
For these package-anchored path joins, `?`, `#`, and their following bytes are
part of the member path, not URI query or fragment components. Slash collapsing
and dot-segment normalization apply to that whole path:
`child.usd?value=a/../b` against `pkg.usdz[dir/root.usd]` becomes
`pkg.usdz[dir/b]`; replacing `?` with `#` gives the same result. With a leading
slash, either reference instead produces `pkg.usdz[b]`. SDF format arguments
are split off before joining and preserved outside the package brackets.
Paths naming only the package root (including `.` or `..` when they reach that
root) and references containing only SDF format arguments pass through unanchored.
Authority-relative, query-only, fragment-only, and query-plus-fragment
references also pass through without anchoring. The result is a bare reference
such as `?v=1` or `#f`, with no remote package member to resolve; these forms
cannot address a package member through this resolver. To name a member, use
a path-relative reference such as
`../shared/child.usda`, a root-relative member path such as `/shared/child.usda`,
or an absolute package identifier such as
`https://example.com/pkg.usdz[shared/child.usda]`. These package rules also
apply to valid local and opaque-scheme package anchors: `child.usd` against
`./pkg.usdz[scene.usd]` becomes `./pkg.usdz[child.usd]`. Non-package anchors
written as scheme-less filesystem paths, Windows drive-letter paths, or
opaque-scheme identifiers pass references through normal identifier
normalization without anchoring. A non-package `file://` anchor is URL-shaped
and follows the hierarchical rule: `child.usd` against
`file:///assets/root.usd` becomes `file:///assets/child.usd`. A path-absolute
anchor with no authority, such as `file:/assets/root.usd`, follows the same
rule and keeps its single-slash form: `child.usd` becomes
`file:/assets/child.usd`. An authority-relative reference (`//host/x`) against
such an anchor has no authority to replace and passes through unanchored. The primary
handles `file:` identifiers according to its local routing policy.

The hierarchical rule depends on URL shape. Direct `joinIdentifier` calls
can join URLs of any scheme. In OpenUSD, the primary applies the URL join
to `/path` and `//host/path` under a hierarchical core-scheme anchor, even
when no storage serves the anchor. Resolution, opens and write checks use
the joined identifier. Under a provider-specific anchor such as
`omniverse://server/Projects/root.usda`,
those references keep their native path or network-share semantics for both
`CreateIdentifier` and `CreateIdentifierForNewAsset`.

Under a hierarchical core-scheme anchor, an ordinary reference such as
`\exports\shot.usda` joins the anchor's directory with its backslashes
preserved as URL path bytes. Backslash-prefixed UNC and device paths keep
their native handling.

## No-omniclient Boundary

For this repo, "no hidden omniclient dependency" means:

- the resolver does not link against omniclient;
- the resolver does not load omniclient to resolve or materialize USD assets;
- required tests do not need Nucleus or omniclient services.

It does not claim that every possible downstream consumer has removed all
legacy byte-IO paths.

## Legacy Resolver Coexistence

OpenUSD dispatches a scheme claimed by another plugin's URI resolver to that
resolver before consulting the primary. For example, if the legacy Omni USD
resolver claims `omni` and `omniverse`, it receives those URLs even when an
ovstorage route could serve them. To send them through ovstorage, the host
selects the chained primary, configures a matching storage route and ensures
that no URI resolver claims the scheme. A host can keep a legacy primary
resolver as the downstream for paths the chained primary forwards.

Checkpoint messages on save pass through the host API (`setDefaultWriteMessage`,
`clearDefaultWriteMessage`, and `ScopedWriteMessage`) to
`StorageWriteRequest::message` and the concrete bridge's
`WriteOptions::checkpoint_message`. The message is captured when each asset
opens for write; see [embedded usage](configuration.md#embedded-usage) for
precedence and the local-write exception. Registering a Nucleus-backed route
does not provide checkpoint history/restoration, live edit, or subscription
APIs. Those remain provider/application integration; ordinary object resolution
and writes still follow the route's capabilities.

## Related Repositories

- `ovstorage`: storage library and provider behavior.
