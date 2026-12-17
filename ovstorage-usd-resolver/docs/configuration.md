# Configuration Contract

The resolver supports both standalone OpenUSD usage and embedded application
usage. Configuration is explicit so that multiple
stages, jobs, or tests can run without accidentally sharing unsafe global
state.

## Runtime Properties

- Local USD files work without ovstorage.
- Remote USD identifiers require ovstorage and fail clearly when ovstorage is
  missing or misconfigured.
- The product API must not require a process-global raw library handle.
- Host applications can configure resolver behavior before opening remote USD.
- Diagnostics can be run before the first remote OpenUSD operation.
- Materialized-file lifetime is owned by the storage bridge; the resolver
  keeps only the bridge-supplied lease and drops it when the caller is done.

## Configuration Inputs

Hosts configure the resolver by building a `ResolverOptions` value (declared in
`include/ovstorage_usd_resolver/configuration.hpp`) and passing it to
`createResolverStorage()`. Its fields are:

- `remoteUriSchemes` — enables all or a subset of the fixed remote schemes
  (`s3`, `http`, `https`, `hf`) for this storage. Validation rejects entries
  outside that list. A disabled scheme bypasses this storage. Other schemes
  can be served through a live route as described below.
- `isolationKey` — a per-stage/per-job label hosts may use for their own
  bookkeeping. Not a security boundary and not used to partition any
  resolver-owned state.
- `storageBridgeFactory` — host-provided factory invoked once when the storage
  builds its storage bridge. The default (`unavailableStorageBridgeFactory`)
  returns a bridge that reports every operation as unavailable, so a missing or
  mis-wired factory produces a resolver-owned diagnostic instead of a crash or
  hidden fallback.
- `traceSink` — optional callback invoked at selected resolver/storage
  operation boundaries and raw-input points. Before invocation, identifiers
  lose URI userinfo and sensitive query, fragment, and SDF-argument values;
  URI-shaped tokens in status/detail messages receive the same treatment.
  The emitted event families are `create_identifier.*`, `resolve.*`,
  `resolve_for_new_asset.*`,
  `open_asset.*` (including a `open_asset.raw_input` for the pre-normalization
  identifier handed by OpenUSD), `stat.*`, and `write.*`, plus
  `modification_timestamp.raw_input` and `asset_info.raw_input` on the
  metadata paths, and `asset_info.from_resolve` when `GetAssetInfo` answers
  from the stat the preceding `Resolve` made (see
  [Asset info and the layer-registry lock](#asset-info-and-the-layer-registry-lock)).
  Compatibility probing additionally emits
  `resolve_existence_cache.{hit,miss,wait,coalesced,invalidate}`, and a
  call answered from a cache scope's stat result emits
  `stat_scope.{hit,wait,coalesced}`, with `stat_scope.invalidate` when a
  write drops a result a scope held. `stat.begin` therefore counts the
  storage's stat attempts, not the calls a scope or the existence cache
  answered. It is emitted before the storage checks that it is open and that
  the scheme is enabled, so it matches the bridge's stat calls only for an
  open storage and an enabled scheme. Hosts own
  sink synchronization; the resolver may invoke it from multiple threads.
- `resolveVerifiesExistence` - when true, `_Resolve()` stats a claimed remote
  object through the bound storage before returning it. `Success`
  returns the normalized path, authoritative `NotFound` returns empty, and all
  other failures preserve the path so later IO can report the real auth,
  routing, or backend error. One exception: an identifier whose path names a
  UDIM tile set (`<UDIM>`, `<UVTILE0>` or `<UVTILE1>`, each delimiter raw or
  percent-encoded) is a set of objects, not one, so it resolves to itself
  without a stat, whether or not any tile exists; the consumer that expands
  the tiles checks them. A nonempty `Resolve()` therefore does not prove that a
  tile set has tiles. Concrete tiles, and tags outside the path (SDF format
  arguments, a package's inner path, the URI's query or fragment), keep the
  check. See D-0010. The generic default is false. Legacy-replacement
  hosts enable it when their clients use a nonempty `Resolve()` result as an
  existence signal. Whatever the value, `Resolve()` of a layer identifier
  makes the stat `GetAssetInfo` reads, which never changes the result; see
  [Asset info and the layer-registry lock](#asset-info-and-the-layer-registry-lock).
- `resolveExistencePositiveTtl` and `resolveExistenceNegativeTtl` - retention
  periods for successful and authoritative missing results. Defaults are five
  seconds and one second. Zero disables retention for that result class;
  negative durations fail option validation. A kept missing answer serves the
  look-here-first and search-root probes only: `Resolve`'s own check probes
  again rather than take one, since its caller may have just created the
  object through another client, and reuses only a found answer. With the
  negative TTL at zero the storage keeps no missing answer, so what a probe of
  a missing object costs is decided by the host's stack: see
  [Existence probe cost](#existence-probe-cost).
- `resolveExistenceCacheMaxEntries` - hard per-storage metadata-entry bound,
  default 4096. Least-recently-used entries are evicted at the bound, after
  any entry that has expired. The cost of a lookup or an insert does not
  depend on the bound. It must be nonzero when existence verification is
  enabled.

Provider selection, credentials, endpoint configuration, and read-policy knobs
(range-read strategy, chunk sizes, retries) live on the ovstorage side — either
in the host-built `LayerHandle` handed to `OvStorageBridgeOptions::layerHandle`,
or in the stack configuration file pointed at by
`OvStorageBridgeOptions::configPath`. Those two options apply to source builds;
a package host passes its exported stack to `createStorageForSharedStack`. The
resolver has no view into them and no duplicate resolver-side knobs.

**Scheme routing.** Select `OvStorageUsdPrimaryResolver` as OpenUSD's primary
resolver. For each remote identifier it receives, the primary checks whether
the storage routes it. The four fixed remote schemes must also be enabled in
`remoteUriSchemes`. For any other scheme, a matching route is sufficient,
including one added after startup, and no rebuild is needed: a routed
`msc://` or `dss://` layer can be a remote stage's sublayer or its root layer
(#442). For a plain `UsdStage::Open(url)`, bind the storage context before
the open or register a default storage for unbound reads (see the
[host guide](primary-resolver-host-guide.md#the-context-binding-contract-ovstage-relies-on)).
OpenUSD sends a scheme claimed by another plugin's URI resolver directly to
that plugin.

The CLI uses the fixed list for its scheme checks. `doctor --json` reports
it under `supported_remote_schemes`, and `doctor --uri` skips the probe for
a scheme outside the list. `materialize`, `trace`, `put`, and `benchmark`
distinguish `scheme_not_owned` (category `configuration`) from a URI in the
list without a route (category `route`).

The declarative construction path creates an ovstorage `Registry`, asks
`StackConfig` to parse and build the graph, and does not inspect provider kinds
or URI schemes. Ovstorage seeds that registry with only the built-in `file`
provider. If the TOML names plugin-provided kinds, the host sets
`OvStorageBridgeOptions::pluginDirectory` to an explicitly trusted directory
of native provider libraries: `libovstorage_plugin_*.so` on Linux,
`ovstorage_plugin_*.dll` on Windows, or `libovstorage_plugin_*.dylib` on macOS. The bridge registers every matching
plugin and keeps it alive until after the built `LayerHandle` is destroyed.
Standalone CLI commands map `OVSTORAGE_PLUGIN_DIR` to this field. Hosts that
need an exact plugin allowlist build their own registry and `LayerHandle`, then
use the host-handle path.

`configPath` and `loadDefaultConfig` are mutually exclusive. The latter uses
ovstorage's documented search order (`./ovstorage.toml`, then the XDG user
config path); the CLI selects it when `--stack-config` is omitted.

### Hugging Face read-only example

The shipping scheme list includes `hf`, but registration is not provider
configuration. The host still supplies an ovstorage connection for each Hub
repository it wants to expose. This minimal StackConfig mounts one immutable
dataset revision through ovstorage's Hugging Face plugin:

```toml
[ovstorage]
root = "huggingface"

[ovstorage.layers.huggingface]

[[ovstorage.connections]]
backend_kind = "huggingface"
config = { repo_id = "namespace/repository", repo_type = "dataset", revision = "<commit-sha>" }
```

With the trusted ovstorage plugin directory configured, OpenUSD consumers use
logical addresses such as
`hf://datasets/namespace/repository/path/to/root.usd`. The resolver neither
turns these addresses into HTTP URLs nor implements Hugging Face behavior;
ovstorage owns Hub authentication, routing, and CDN redirects. The shipped
provider is read-only. MDL, texture, and other non-USD consumers in a host need
their own `hf://` integration because this resolver handles USD layers and
packages only.

There is no resolver-owned materialization cache: no cache root, no cache
budget, no LRU. Every `materialize` call returns a `MaterializedAsset` lease
over an on-disk file the concrete storage bridge placed (and, for the shipped
ovstorage bridge, the ovstorage runtime GCs). Hosts that want a global
materialization-size budget configure it on the ovstorage layer.

The optional Resolve-existence cache is separate metadata-only state. It is
owned by one `ResolverStorage`, coalesces concurrent first probes for the same
provider key, and stores only success and authoritative `NotFound`. Every bridge
write outcome except a definite pre-commit refusal (`Conflict`, `Unsupported`,
or `InvalidArgument`) invalidates the affected key and suppresses an older
in-flight probe from repopulating it. This includes success, `Timeout`,
`BackendError`, and all other non-refusal errors, since the destination may
have changed even when the write reports failure. Resolves started after the
write cannot join that older probe; callers already waiting on it may still
receive its pre-write result. With no cache scope open, `Resolve`'s own check
never answers from a kept `NotFound`, nor from the `NotFound` of a probe that
started before it was called (`CachedAbsence::Reprobe`). It asks the stack
again at once, and that probe's answer replaces the entry, so it sees an
object another client created as soon as the stack reports it. A cache in the
host's stack can delay that: a `metadata_cache` that took the directory's
listing before the create reports the object missing until the listing
expires or is dropped (see [Existence probe cost](#existence-probe-cost)).
Other external changes become visible after the configured TTL: a deleted
object still resolves while its found answer is kept, and the look-here-first
and search-root probes reuse a missing answer until it expires, unless an
unscoped `Resolve` of the object finds it first and its answer replaces the
entry. Package inner paths and SDF format arguments share the outer
provider-object key.

The `resolve_existence_cache.invalidate` trace event carries the bridge write's
status, including errors for ambiguous outcomes. It records metadata
invalidation and does not indicate that the write succeeded.

Stat results inside a cache scope are separate metadata-only state as well,
and need no option (#415). With the chained primary type, an
`ArResolverScopedCache` keeps two results per provider object, success or
failure, on every thread that carries the scope:

- a metadata result with size, entity tag and modification time, which
  `Resolve`'s existence check,
  `GetAssetInfo` and `GetModificationTimestamp` share. OpenUSD resolves a
  layer and then asks for both, so a layer opened in a scope by its
  identifier costs one stat, whether or not `resolveVerifiesExistence` is on,
  and a reload in the same scope costs none;
- an existence result, from an existence-only stat, for the probes nothing
  follows with a metadata call: the MDL look-here-first check and the remote
  search-root walk. `Resolve`'s check takes this answer instead of statting
  when the scope already holds one, as after a search-root probe found the
  object. Metadata calls use the shared metadata stat because an existence
  probe requests no metadata fields (#422). A layer
  that a remote search root supplies for a bare name therefore costs the
  walk's existence-only probes, at most one for each remote root tried and
  none where the scope already holds the answer, and then one shared metadata stat.

The guarantees:

- A scope never reuses a resolver stat that started before it began, including
  an unexpired Resolve-existence entry. A reload in a new scope asks the stack
  again, even if the stack still holds the same directory listing.
- Inside one scope, stat results have no TTL. If another client changes a
  layer after the scope caches its timestamp, a reload in that scope still
  sees the cached timestamp. Hold a scope around one operation, such as a
  stage open and the reload that follows it, and end the scope even if the
  stage stays open.
- A write through the resolver or `ResolverStorage::write` drops the written
  object from every live scope, with the write outcomes listed above, and a
  changed `refreshAddressRoots` drops the storage's results.
- With no scope open, each `GetModificationTimestamp` call asks the stack for
  modification time, and asset info asks for size and entity tag: in the
  `Resolve` of a layer, whose result the `GetAssetInfo` that follows it on the
  same thread reports, and otherwise in each `GetAssetInfo` call (see
  [Asset info and the layer-registry lock](#asset-info-and-the-layer-registry-lock)).
  Both bypass the resolver's Resolve-existence cache. A listing-backed
  `metadata_cache` can answer either call from a directory listing that
  covers the requested fields. If another client changes the layer,
  `SdfLayer::Reload` can see the old timestamp until the listing expires
  or is dropped.
- A remote search root backs off only for an `Unavailable` or `Timeout` its
  lookup just observed. One a scope replays is still not a hit, but starts no
  backoff.

`stat_scope.invalidate` carries the bridge write's status in the same way.
A write drops the existence entry and the scopes' results before it emits
either invalidation event, so a trace sink that throws cannot leave one
holding the pre-write result.

`createResolverStorage()` is the core storage hook. It validates
`ResolverOptions`, constructs the configured bridge, and returns an explicit
storage handle. Multiple storage handles can coexist in one process.

OpenUSD callers bind explicit storage handles through `ArResolverContext` with
`makeOpenUsdResolverContext()`. If no ovstorage context is bound and no
process default is registered, a direct `OpenAsset` on a remote URL fails
with the default downstream. It posts a `TF_RUNTIME_ERROR` naming the cause and remedy, at most
once per cause per 60 seconds across the process.
The bound storage also determines the active scheme subset, so different
contexts in one process can enable different portions of the compiled list and
can disagree about the existence of the same URI without cache leakage.

A host with one storage registers it with `setDefaultResolverStorage(storage)`.
The default then serves every call made with no ovstorage context bound — reads
and writes alike, including the root layer of a plain `UsdStage::Open(url)`,
which OpenUSD opens before it creates the stage's default context, and calls
on threads the host does not own. Any bound ovstorage context wins, including
one with a null storage or one whose storage cannot write; a binding that
holds no ovstorage object does not override. A write uses what is bound when
it runs, not the storage its stage was opened with, so a host with several
storages binds `stage->GetPathResolverContext()` around saves.

The explicit-scope overloads and `DefaultStorageScope` are deprecated and
ignored, with one native OpenUSD warning per process and removal scheduled
for 2.0.0. Python's `set_default_storage(storage)` has the same behavior.
See [default-storage compatibility](api-stability.md#default-storage-compatibility).
To require explicit binding for remote work, leave the default unset rather
than selecting a scope.

### Existence probe cost

The resolver asks storage whether an object exists in three places:

- `Resolve`, when `resolveVerifiesExistence` is on;
- `CreateIdentifier`, for an MDL module named by a search-path form
  (`OmniPBR.mdl`) under a routed anchor (look-here-first). An authoritative
  `NotFound` leaves the name bare. Every other answer keeps it joined to the
  anchor: found, or inconclusive, such as a timeout or a permission error. A
  remote module is probed only when `resolveVerifiesExistence` is on; with it
  off there is no probe and the name is joined. An anchored identifier
  therefore does not prove that the module exists next to the layer;
- the search for a bare name under a remote root of the default search path.

The concrete bridge sets `StatOptions::fields` to the fields each caller reads:

| Caller | Fields requested |
| --- | --- |
| Unscoped `Resolve` existence check, MDL look-here-first probe, remote search-root probe | None (existence only) |
| Unscoped `GetModificationTimestamp` | Modification time |
| Unscoped `Resolve` of a layer identifier, for the asset info that follows it | Size and entity tag |
| Unscoped `GetAssetInfo` that no `Resolve` of the same object directly preceded on the thread | Size and entity tag |
| Shared layer stat inside the chained primary resolver's cache scope | Size, entity tag and modification time |
| `CanWriteAssetToPath` when the bridge checks access by stat | Permissions |

Inside a scope, a verifying `Resolve` can reuse an existence result from
either probe. Otherwise its first check of a layer requests the shared
fields, so asset info and the timestamp can reuse the same stat. The probes
themselves still request no fields.

### Asset info and the layer-registry lock

OpenUSD asks for a new layer's asset info while it holds its layer-registry
lock, which every layer open in the process takes. A storage request made
there makes layers open one at a time. OpenUSD resolves the layer first, on
the same thread and outside that lock, so the resolver makes asset info's
stat in `Resolve` and `GetAssetInfo` answers without a storage request:

- `Resolve` does this only for an identifier OpenUSD can open as a layer: one
  whose extension a registered Sdf file format claims (`.usd`, `.usda`,
  `.usdc`, `.usdz` and the formats of installed plugins). A texture or an MDL
  module is not prepared.
- Inside a cache scope, `Resolve` makes sure the scope holds the layer's
  shared metadata stat. With no scope open it asks for size and entity tag
  and keeps the answer for the same thread's next `GetAssetInfo` of the same
  object, which reports it once and emits `asset_info.from_resolve`.
- The kept answer is only the latest `Resolve`'s, for the same storage and
  object. Any `GetAssetInfo` on the thread uses it up, and any `Resolve`,
  `ResolveForNewAsset`, `OpenAssetForWrite` and a writer's `Close` drop it.
  It is not used after five seconds. Any other `GetAssetInfo` asks the
  storage, as before. A write made with `ResolverStorage::write` itself,
  not through the resolver, does not drop it: resolve again after such a
  write before asking for asset info.
- A bridge whose stat throws does not make `Resolve` throw: the asset info
  that follows is empty.
- `resolveVerifiesExistence` still decides what `Resolve` returns. With it
  off, `Resolve` returns the identifier of an object the stat found missing,
  and the asset info that follows is empty.

Opening a layer costs the same number of stats as before. A `Resolve` of a
layer identifier that no open follows, such as `SdfLayer::Find` for a layer
that is already open or a host's own `ArResolver::Resolve`, now costs the
stat the open would have made: one size and entity tag stat per call with no
scope open, and the layer's one shared metadata stat inside a scope on a
storage that does not verify existence. Hold an `ArResolverScopedCache`
around code that resolves the same layers repeatedly.

A reload is different, and unchanged. `SdfLayer::Reload` and
`UsdStage::Reload` take the lock first and call `Resolve` and `GetAssetInfo`
for the layer under it, so the resolver has no earlier call to make the stat
in: a reload still makes its stats under the lock, as many as before, unless
the open cache scope already holds the layer's metadata. OpenUSD reloads
layers one after another. `GetModificationTimestamp` is unchanged and is
called outside the lock. The five second limit has one consequence for
opens: a layer opened with no cache scope that waits longer than that for
the lock, behind a reload or another slow holder, makes its asset info stat
under the lock, as before this change. So does the first open of a layer
that, inside one cache scope, was resolved through the chained primary type
and then written through the resolver: the scope answers the open's
`Resolve` from its resolved paths, and the write dropped the layer's
metadata from the scope.

A listing entry on S3, Azure or GCS carries size, entity tag and modification
time. A listing-backed `metadata_cache` can therefore answer the probes and
all three layer calls, including an in-scope `Resolve`, without a per-layer
HEAD. `ArAssetInfo.version` is the object's entity tag on every route,
including versioned buckets (D-0021).

A call does not always reach the storage. Inside an `ArResolverScopedCache`,
once the scope's cache holds the `Resolve` result for an asset path, found or
not, later `Resolve` calls for that path that see the cache add no storage
probe. The chained primary keeps this cache. The lookup that fills the cache can ask more
than once: a bare name is probed under each remote search root the search has
to try. `CreateIdentifier`
results are not cached by a scope, so every call makes the look-here-first
check. Under the chained primary type the scope does keep each probe's
answer per provider object (#415), found or missing, so a repeat of the check
for the same module in the same scope sends no probe to the stack, whatever
the negative TTL. The rest of this section counts calls that reach the
storage's existence check (`ResolverStorage::resolveExistence`), which is
every probe made with no scope open and, inside one, the first look-here-first
or search-root probe of each object.

Two caches decide how many of those reach a backend, and the resolver owns
only the first:

- The Resolve-existence cache above decides how many probes the resolver
  sends to the stack, not what a probe costs there. It exists only when
  `resolveVerifiesExistence` is on; without it every probe goes to the stack.
  It is keyed by the provider object's address: for the look-here-first probe,
  the anchor directory joined with the name. A cached answer under one
  directory therefore says nothing about the same name under another. While an
  answer for an address stays cached the resolver sends no probe for it: a
  found answer for the positive TTL and, to the look-here-first and search-root
  probes, a missing one for the negative TTL, unless the entry is evicted at
  `resolveExistenceCacheMaxEntries` or invalidated first, by a write to the
  object through the resolver or by a refresh that finds the address roots
  changed, or replaced by the answer of an unscoped `Resolve`'s probe. Lookups
  of one address that overlap share one probe. With no cache scope open,
  `Resolve`'s own check never takes a missing answer from a stat that started
  before it was called, whatever the negative TTL. `Resolve`s of a missing
  object that reach the storage one after another therefore send one probe
  each; ones that overlap can share a probe that started after each of them
  began. So an object another client creates resolves as soon as the stack
  reports it, which a listing the stack keeps can delay (next item). A host
  that sets the negative TTL to zero keeps no missing answer for the probes
  either: a `CreateIdentifier` of a module that is not next to its layer sends
  one probe to the stack each time it starts after the previous probe of that
  address has completed.
- The host's stack. ovstorage's `metadata_cache` layer answers a plain stat
  from the parent directory's listing, found or missing, on a route whose
  provider opts into list-backed stats (in ovstorage 0.5 the S3, GCS, Azure
  and Nucleus providers; not `file`). A complete listing of the directory,
  once cached, then answers every probe in it until the stack's TTL expires,
  or a write through the stack or a watch event drops it. The layer collects
  the whole listing before it answers and never answers from a partial one,
  so fetching it costs one backend request per page: one request when the
  directory fits in one page, more when the backend paginates it (the S3
  provider asks for 1000 keys a page). A directory with more entries than the
  layer's `max_entries` is never cached: a probe of a missing object in it
  reads the listing up to that limit and then falls back to a backend stat.
  A listing can also answer a metadata stat when the route's listing entries
  cover every requested field. Without that layer, or on a route that does not
  opt in, a missing answer always reaches the backend.

So the cost bound on the look-here-first probe is a property of the stack the
host composes, not of the resolver. With the negative TTL above zero the
resolver bounds its look-here-first and search-root probes: once it has cached
`NotFound` for an address (anchor directory and name) it sends no further such
probe for that address until the entry expires, is evicted or is invalidated.
With no cache scope open, `Resolve`s of that address made one after another
still send one probe each while it stays missing; ones that overlap can share a
probe that started after each of them began. What a probe the resolver does
send costs is the stack's, and is one of three things:

- no backend request, when `metadata_cache` already holds the directory's
  complete listing, for example after the probe of a sibling, or holds a stat
  row for a present object;
- one backend request per page, to fetch a listing it does not hold, on a
  route that opts into list-backed stats;
- one backend stat, without `metadata_cache` or on a route that does not opt
  in. A directory too large for the layer to cache costs that stat after the
  list requests that found it too large.

With verification on and the negative TTL at zero the resolver sends one
probe for every lookup of a missing object that reaches the storage, except
that lookups of one address that overlap share a probe, and a bound on
backend requests holds only when `metadata_cache` sits above the route and
the directory's complete listing fits in the layer's `max_entries`. It is
then one complete listing per directory, shared by every name in it, for as
long as the listing stays cached: one backend request when the directory fits
in one page, and one per page otherwise. The `existence_probe_listing` test
covers that configuration with directories that fit in one page:
`metadata_cache` over the S3 provider with the negative TTL at zero, where
100 `CreateIdentifier("OmniPBR.mdl", anchor)` calls and 100 `Resolve` calls of
present and missing siblings in one directory, made one after another with
no cache scope open, reach the backend as one list request and no stat. It
does not cover a paginated directory.

## Standalone Usage

Source consumers follow the [build guide](building.md) for the supported
host SDK layout and the ovstorage library: floor 0.4.0, and this revision is
built and qualified against the 0.5 line. No native resolver wheels are published;
only the pure-Python [front wheel](python-wheels.md) is on PyPI. The [optional locally built Kit 25.11 package](python-wheels.md#kit-2511-wheel)
provides explicit registration and storage binding for the pinned SDK. For a source build:

1. point `PXR_PLUGINPATH_NAME` at the build tree's `plugInfo.json`;
2. run `doctor` to validate CLI setup and ovstorage bridge
   availability;
3. open a remote USD through OpenUSD;
4. run `materialize` or `trace` for debugging.

No renderer or OV application is required for this path.

## Embedded Usage

Embedded applications configure the resolver before the first OpenUSD resolver
selection. In particular, they do not select or replace
the resolver after OpenUSD has already initialized `ArGetResolver()`.

For bare asset names, call `setDefaultSearchPath` in `openusd_context.hpp`
with ordered local directories and remote search roots at startup and
whenever they change; see
[host-supplied search path](architecture.md#host-supplied-search-path) for
precedence, environment preservation, synchronization requirements, and what a
host publishing remote roots must also do.

For checkpoint messages on remote saves, use
`ovstorage::usd_resolver::setDefaultWriteMessage` and
`clearDefaultWriteMessage` from
[`openusd_context.hpp`](../include/ovstorage_usd_resolver/openusd_context.hpp)
to set or clear the process-wide default. `ScopedWriteMessage` overrides that
default on the constructing thread for synchronous saves. Scopes nest and
restore the previous thread value on exit; construct and destroy them on the
same thread. An empty message means none: an empty default clears the message,
and an empty thread scope suppresses the process default.

The resolver captures an owned copy of the effective message when OpenUSD
opens each asset for write, then forwards it on close through
`StorageWriteRequest::message` to ovstorage's `WriteOptions::checkpoint_message`.
Changing or clearing the default after an asset opens cannot change that
asset's message. Set the default, await the save, then clear it; keep it set
until all layers have opened. This applies to both `Replace` and `Update` and
every layer written by `UsdStage::Save`. The default is shared across threads,
so hosts must coordinate overlapping saves that need different messages;
thread scopes do not propagate to worker threads. Any bound ovstorage context
wins for reads and writes alike, including one with a null storage or one
whose storage cannot write; a binding that holds no ovstorage object does not
override.

Local writes handled by `ArFilesystemWritableAsset` or a downstream resolver
instead of this resolver's ovstorage write path ignore the message. A configured
Nucleus provider records it as the checkpoint message; other backends retain
it as `x_ov_message` metadata or drop it according to their contract (the `file`
backend drops it). The concrete bridge also drops a message containing embedded
NUL or invalid UTF-8 bytes so malformed checkpoint text cannot fail the write.
This does not add checkpoint creation or version-listing
APIs to the resolver. `write.begin` reports `write message: none`, the byte
length of valid text, or `write message: invalid text` for a message the concrete
bridge drops. It never includes the message text. Trace validation leaves the
original request intact for host-provided bridges.

For remote asset reads, embedded applications:

1. build a `ResolverOptions` value;
2. enable `resolveVerifiesExistence` when replacing a legacy resolver contract
   that treats nonempty `Resolve()` as proof of existence;
3. call `createResolverStorage()`;
4. create an OpenUSD resolver context with `makeOpenUsdResolverContext()`;
5. pass that context to `UsdStage::Open(path, context)` when opening a stage;
6. bind that context with OpenUSD's thread-local `ArResolverContextBinder` on
   each thread that performs lower-level direct resolver or asset operations.

Passing the context into `UsdStage::Open` is the preferred stage-composition
contract. It keeps the resolver storage available for sublayers, references,
payloads, and package-internal assets that OpenUSD resolves after the root
layer starts loading.

`setDefaultResolverStorage` registers a process-wide storage choice used when
creating a default context; it does not bind that context across threads.
`ScopedDefaultContext` wraps the same thread-local binder, so create one around
OpenUSD work on every worker thread or pass the context explicitly.

Ownership is divided as follows:

- the host owns the ovstorage context or configuration;
- the host provides the bridge factory before remote USD use;
- the resolver owns OpenUSD identifier and asset behavior;
- ovstorage owns provider-specific IO and owns the on-disk materialized bytes
  (the resolver holds a bridge-supplied `LocalLeaseHandle`, not a byte cache);
- the host owns application-specific non-USD asset IO.

## Bridge Contract

The resolver calls ovstorage through the narrow, fake-testable
`StorageBridge` interface. It exposes:

- whole-object and range reads;
- stat and object metadata;
- bridge-owned local materialization leases;
- whole-object writes with explicit destination preconditions;
- aggregate and per-address capability checks;
- per-address owning-target lookup for adapter diagnostics; and
- normalized storage status and error codes.

The bridge contains no:

- provider SDK calls;
- hidden omniclient calls;
- private endpoint assumptions;
- process-global raw handles as the product configuration API.

## Materialization directory permissions

The concrete bridge creates lease files atomically in the system temporary
directory and removes them when the lease ends. POSIX files have mode 0600.
Windows files inherit the temporary directory's DACL; CRT read/write flags do
not create an owner-only ACL. Windows hosts must select a per-user temporary
directory with access limited to the application identity and trusted
administrators before starting the process. A shared writable/readable TEMP
directory does not provide confidentiality for materialized assets.
