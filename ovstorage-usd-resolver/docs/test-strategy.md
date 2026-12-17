# Test Strategy

The resolver is infrastructure for OpenUSD remote composition. Its required
test suite proves correctness without GPUs, private endpoints, or deployed
services.

## Principles

- Required CI tests must be deterministic.
- Cloud behavior should be tested with fakes or local compatible services
  before optional live smoke tests.
- Test names should describe user-visible behavior, not implementation trivia.
- Failure cases are as important as success cases because resolver failures
  otherwise look like generic USD composition errors.
- Optional live smokes should never block ordinary development unless a release
  manager opts in.

## Python GIL waits

The installed-wheel `test_shared_stack.py` opens a Python-owned layer through
`ctypes.PyDLL`, keeping the calling thread's GIL held. It requires the exact
composed prim count and a read of that call's unique root. A separate child
process repeats the open with the hook disabled and must hit its faulthandler
watchdog. This is the regression oracle for #315, not a credential-callback
or direct `pxr.Usd.Stage.Open` qualification.

The SDK-free `gil_release` test checks admission before save, drain through
completion of restore, and closed admission. `gil_release_daemon_exit` uses
the production hook implementation and Python shutdown function in a subprocess:
a daemon enters via PyDLL and stays in a native wait until atexit begins the
CDLL drain. The parent watchdog rejects hangs and abnormal exits. These run
in the ordinary CTest suite with Python 3.10+. The storage unit test covers a
factory waiting for a simulated GIL on a worker. Factory and slow-path trace
callbacks also take that GIL back and call a second storage, proving its hook
runs again; a coalesced Reprobe must finish while its owner is still blocked in
GIL restore. The SDK-backed bootstrap test observes both construction-time
address-root listings, keeps one admission across adoption and checked
configuration, and calls the real shutdown export with a lone admitted caller.
It verifies that shutdown waits through that caller's GIL restore.

## C application initialization

The SDK-free `c_getters` test links a C99 client to the current core. It checks
both spellings of the API version and every status at compile time, then
compares the getters for the version and an invalid initialization diagnostic.
The `detect_ovstorage_sdk` fixtures accept a wrapper without the old C build
name and reject one missing `Stack::build` even if a comment names the C function.

Use the Linux or Windows native Release build with tests and both SDKs
enabled. The `c_api_*` scenarios run in separate processes so each starts
before OpenUSD has selected its primary resolver.

| CTest suffix | What it checks |
| --- | --- |
| `c_api_malformed-handle`, `c_api_unloaded-path` | Invalid arguments preserve the caller's handle. |
| `c_api_relative-core`, `c_api_relative-core-chdir` | Linux initialization finds the relatively loaded core. After a directory change it also matches a relatively loaded OpenUSD module to the host's absolute library path. |
| `c_api_not-found`, `c_api_build-mismatch`, `c_api_library-name`, `c_api_two-openusd` | The core refuses an invalid runtime, a different build, a different library name, or a duplicate OpenUSD module before loading the plugin. |
| `c_api_split-ar-build-mismatch` | The primary USD library matches the manifest, but the loaded Ar library has a different build identity. Initialization refuses before loading the plugin. |
| `c_api_success-scope`, `c_api_second-initialize`, `c_api_late`, `c_api_abi-mismatch`, `c_api_shutdown` | Primary selection, default storage scope, repeated or late initialization, stack ABI refusal, and lease reporting. No `c_api_*` scenario may emit the `DefaultStorageScope` deprecation warning. |
| `c_api_shutdown-hook` | The host wait hook runs outside the C API process lock for initialization and shutdown; shutdown covers its close drain in the same scope. |
| `core_dependencies`, `plugin_ovstorage_exports` | The core has no OpenUSD or ovstorage library dependency. The bridged plugin's only `ovstorage_*` export is its internal entry. |
| `core_ovstorage_exports` | Checks every Windows core DLL export against the C++ inventory and the six public C entry points. |
| `windows_core_exports_fixture` | Exercises the export check on every platform with an extra C++ function and a forwarded C export. |
| `json_subset`, `process_modules`, `build_info`, `build_info_writer` | Manifest parsing, loaded module discovery, runtime directory validation, and generation of installed-file digests. |

Run the focused tests from the repository root. The maintainer checkout also
supplies the relocated-package qualifier. Set `USD_SDK` to the matching SDK
root and `PROVIDER_DIR` to the matching ovstorage provider directory with HTTP support.

```sh
ctest --test-dir build-native --output-on-failure \
  -R '^ovstorage_usd_resolver[.](c_api_.*|core_dependencies|core_ovstorage_exports|windows_core_exports_fixture|plugin_ovstorage_exports|json_subset|process_modules|build_info|build_info_writer)$'
python tools/release/test_native_package.py --build build-native \
  --usd-sdk "$USD_SDK" --provider-dir "$PROVIDER_DIR"
```

The native qualifier verifies the manifest digests, then builds
`tests/installed/c_app` against the relocated package. On Linux it checks the
built and installed executables load the staged core by default, even with
the original package later in the search path. It then checks that putting
the original package on `LD_LIBRARY_PATH` selects its core. The C99 app opens a
loopback HTTP layer, checks which resolver libraries were loaded, and tests
shutdown both after the open and with a live stage and an open asset, which
holds the lease (a stage releases its layers' assets once they are read). The
live-stage case verifies that shutdown drops the adopted stack before the
stage closes and that the core can then adopt a fresh stack.

In a consumer environment with the Kit wheel and matching ovstorage package
installed, put the host SDK on the loader path. Set `HOST_SHIM` to the full
path of the build's `libovstorage_usd_resolver_test_host_shim.so` (Windows:
`ovstorage_usd_resolver_test_host_shim.dll`) and point `PROVIDER_DIR` at the
matching provider bundle. The usd-core test creates a stage with PyPI's
OpenUSD, then attaches to the separately loaded Kit library reported by the
host shim, opens a remote layer and shuts down with zero live leases.

```sh
python -m pip install usd-core
python tests/python/test_core_usd_core.py --probe "$HOST_SHIM" \
  --provider-dir "$PROVIDER_DIR" --require-usd-core
```

## Unit Tests

On Linux only, `ovstorage_usd_resolver.exported_symbols_core`,
`ovstorage_usd_resolver.exported_symbols_openusd`, and
`ovstorage_usd_resolver.exported_symbols_python` use
[`tests/cmake/exported_symbols_test.cmake`](../tests/cmake/exported_symbols_test.cmake)
to check the shared libraries' dynamic symbol tables against
[`tests/exports/`](../tests/exports/). They reject GNU-unique symbols, require
all mandatory inventory patterns to match, and reject exports outside the
required or optional patterns. Each test is registered only when `CMAKE_NM`
and its library target are available. This checks the deliberate export
surface of this revision, not a stable C++ ABI.

The Linux-only `ovstorage_usd_resolver.exported_symbols_allowlist` test links a
fixture with the resolver version script and checks that unlisted functions,
members, RTTI, and vtables stay local even with explicit default visibility.
An inventoried annotated function must remain exported. The OpenUSD inventory
requires both `OpenUsdResolverContext` RTTI entries for cross-library contexts.

`ovstorage_usd_resolver.wheel_path_mapping` checks the remapped `__FILE__`
values for the source file and its generated header. The fixture builds
`tests/unit/wheel_path_mapping_tests.cpp` with `ovs_map_wheel_source_path` and
`ovs_map_wheel_pdb_path` from `cmake/WheelPathMapping.cmake`. CMake registers
`ovstorage_usd_resolver.wheel_path_mapping_binary` for every Linux or Windows
configuration with `OVS_USD_RESOLVER_BUILD_TESTS=ON`. The test runs
`tests/cmake/binary_path_scan.cmake` on the fixture binary to detect source and
build directory paths in debug information or the linker's PDB reference. It
checks UTF-8 (including ASCII) and UTF-16LE encodings and both slash forms on
Windows. The scan uses Python 3 to encode paths with characters outside
printable ASCII. Kit jobs run the scan before packaging Release builds on Linux
and Windows and Debug builds on Windows. Wheel packaging disables CTest in
`pyproject.toml`. CMake skips the binary scan on macOS, where ld64 records
absolute object paths in `N_OSO` entries and the project does not ship a native
package. During qualification, `kit_package.py qualify` also scans every
installed package file for `FORBIDDEN_PATTERNS`.

Identifier tests should cover:

- local absolute and relative paths;
- `file://` URLs;
- `http://` and `https://` URLs;
- `s3://` URLs;
- `hf://` URLs;
- a scheme outside the fixed remote profile to prove scheme-agnostic handling;
- hierarchical joins from URL-shaped anchors: path-relative, root-relative,
  authority-relative, query-only, fragment-only, query-plus-fragment, and empty
  references, plus independent references with their own scheme;
- scheme-generic anchors using a scheme from the fixed remote profile and a
  URL-shaped scheme outside it, plus IPv6 authorities and queries containing slashes;
- conservative local and opaque-scheme anchors, and nested package anchors
  that preserve package syntax for path joins but do not anchor
  authority/query/fragment references;
- dot-segment handling, percent-escape preservation, reference SDF arguments,
  and non-inheritance of anchor SDF arguments except for the empty-reference
  compatibility case;
- bare asset paths staying with OpenUSD's default resolver (the ovstorage
  resolver does not claim them);
- SDF format arguments;
- package identifiers;
- nested package identifiers;
- MDL module names, remote MDL paths, MDL-in-package paths, and relative MDL
  references from remote USD assets;
- invalid package syntax;
- extension extraction from package paths;
- canonicalization of known S3 HTTPS host forms.

Bridge tests should cover:

- capability reporting, including native, synthesized/full-read fallback, and
  unsupported range modes, empty roots, and multiple/heterogeneous roots;
- advisory aggregate range support versus per-identifier mode and consistent
  `supportsRangeRead` / `rangeReadMode` metadata on stat, read, and materialize;
- read success;
- whole-object and range-read requests;
- stat success;
- materialization success;
- missing object;
- auth failure;
- unsupported operation;
- timeout or provider failure;
- ABI/version mismatch;
- ovstorage unavailable.

Storage tests cover configured bridge-factory construction,
lease-based materialization (the resolver holds no byte cache; every `materialize`
call routes through the bridge and returns a `MaterializedAsset` whose
`LocalLeaseHandle` keeps the local file alive), trace emission, and clear
failure when the default storage has no ovstorage bridge.
They also cover the stat results of a cache scope (`statInScope`, #415). The
rules that hold for every kind of scoped stat are checked for each of the
three (`ScopedStat::Existence`, `ScopedStat::Metadata`,
`ScopedStat::ExistenceThenMetadata`), with existence
verification on and off: one bridge stat per provider object per scope, for
success, `NotFound` and other failures, with SDF format arguments and a
package's inner path sharing the outer object; a later scope stats again;
concurrent first calls share one stat; a committed or ambiguous write drops
the target from every live scope, both kinds of result included, and a
definite refusal does not; a stat in flight across a write answers its own
caller and is not joined or kept afterwards; a root change drops the
storage's results; one scope keeps two storages apart, survives a storage's
destruction, and a closed storage answers `Unavailable`; a throwing bridge
stat is kept as a failure; and a stat that ends in an exception leaves
nothing behind, so the next call stats again. A call reports whether the
scope already held its answer: not for the call that stats or for one that
waits for a stat in flight, only for a replay. A committed write whose first
invalidation trace event throws in the host's sink still drops the scope's
result and the existence entry. For an existence stat on a verifying
storage, the scope ignores an existence entry from before it began, reuses
one from a probe that started after, and waits out a probe already in flight
rather than taking its result.
With a bridge whose two stats report different metadata, the tests check
that the kinds stay apart (#422): an existence question is one existence-only
stat per object, kept by the scope for present and missing names alike with
a zero negative TTL, and makes no metadata stat; a metadata question is one
full stat per object and is never answered from the scope's existence
result, from an existence entry another thread's probe cached after the
scope began, or from such a probe still in flight, which it neither joins nor
waits for; and a metadata result does answer a later existence question,
when it settles one: with an `Unavailable`-style failure from the full stat,
an existence question still gets what the scope's existence stat found, or
asks the backend when the scope has no existence result. `Resolve`'s check
of a layer (`ScopedStat::ExistenceThenMetadata`) is covered with the other
two kinds in every shared rule, and on its own: with nothing in the scope it
is the full stat, which the metadata question that follows shares; with an
existence result that found the object it takes that answer with no stat;
and after an existence stat that failed it makes the full stat, not another
existence stat, which the metadata question that follows then shares.

The Resolve-existence cache's entries (`src/resolve_existence_cache.hpp`) have
a no-SDK unit test, `ovstorage_usd_resolver.resolve_existence_cache` (#414).
It passes its own time points, so expiry does not depend on the wall clock.
Filling the cache past its bound must evict the least recently used entry,
positive or negative, and the size must never exceed the bound. An entry at or
past its TTL must never be returned, a hit must not extend it, and an expired
entry must make room before a live one is evicted. While expired entries
remain, each insert must reclaim exactly two of them, a limit the test states
itself: more than the one entry the insert adds, and no more. Replacing,
erasing and clearing must leave the order of use intact, a zero TTL must keep
no result of that class, a TTL the clock cannot represent must be kept until
the clock's last time point, a TTL that just fits before that point must
expire at its deadline, and a TTL counted from a time before the clock's epoch
must keep its exact deadline without overflow. `lookup` must report the
probe start time `insert` was given, the replacement's after a replace and the
clock's first time point when none was given, without it affecting expiry
(#415). A fixed-seed run of 200,000
random operations must match, lookup for lookup and size for size, a reference
that walks its entries for every decision. The storage unit tests cover the
same cache through `ResolverStorage::resolveExistence`, counting provider
stats: past `resolveExistenceCacheMaxEntries` exactly the bound's worth of
identifiers, the most recently used, stay cached, and an expired negative
entry makes room before a live positive one is evicted. Under
`CachedAbsence::Reprobe`, `Resolve`'s policy (#435), a kept `NotFound` is
probed again every time while `CachedAbsence::Reuse` and the one-argument
call take it; an object created behind the storage's back is found at once
and its found answer then serves both policies; a probe in flight that
started before the call and finds nothing is waited for and not taken, while
one that finds the object is; Resolves that wait for such a probe share one
probe of their own and all take its missing answer, so they cost one stat
beyond the one in flight; and a storage that does not verify existence
probes on every call under either policy.

The same executable holds an insert-cost micro-benchmark that the default run
skips, because it reads the wall clock and required tests must be
deterministic. It runs only when
`OVS_USD_RESOLVER_RUN_EXISTENCE_CACHE_BENCHMARK` is exactly `1`:

```bash
OVS_USD_RESOLVER_RUN_EXISTENCE_CACHE_BENCHMARK=1 \
ctest --test-dir build -R resolve_existence_cache -V
```

Steady-state inserts into full caches of 1,000 and 64,000 entries must then
cost within a factor of 16 of each other. Each size's cost is the fastest of
many batches of 250 inserts, the two sizes interleaved, with up to three
attempts; an insert that walks the entries measures 165 or more and fails. Run
it when changing `src/resolve_existence_cache.hpp` or the insert path in
`src/storage.cpp`. `-V` shows its `insert cost:` line with the measured ratio;
without the variable, or with any other value, the case prints a `SKIP` line
instead and the other cases decide the result.

CLI parser tests run in every build and verify identical JSON error envelopes
with `--json` before and after invalid arguments in `doctor`, `materialize`,
`trace`, `put`, and `benchmark`.
They cover invalid numeric values, extra arguments, missing arguments/values,
conflicting flags, text-mode errors, and literal `--json` option values.
CLI tests also cover `doctor` setup JSON in all builds, a real ovstorage-backed
loopback HTTP URI probe when SDK artifacts are configured, and an explicit
unavailable diagnostic when a URI probe requires ovstorage bridge support.
They also cover `materialize` against that HTTP route and its explicit
unavailable diagnostic when no bridge is built. A structural no-SDK test
parses each JSON envelope and pins schema version, exact exit/code/category tuples, and one
identifying message fragment for unclaimed schemes, local writes, and missing
bridge support. The SDK-on HTTP doctor smoke
pins the claimed-but-unrouted operation as `unsupported` / `route` with exit
`1`, plus successful materialize and trace envelopes.

`resolve` parser-error tests run with and without the SDKs and check redacted
JSON and text errors for extra credential-bearing URI arguments, signed URL
fields, package paths, and SDF format arguments. They also cover missing input
and option values, and preserve exact functional identifiers on success.
No-SDK `resolve --base` tests cover root-relative and query-only joins,
asserting the normalized identifier and ovstorage ownership with the first
scheme in the fixed remote profile.

Configuration tests should cover:

- fixed remote profile (`s3;http;https;hf`);
- case-insensitive scheme lookup;
- rejection of `file` as a remote scheme;
- rejection of a storage option that adds a scheme outside the fixed profile (widening
  is not allowed; narrowing is);
- required storage bridge factory validation;
- default unavailable bridge factory behavior;
- host-provided bridge factory behavior;
- isolation key handling in `ResolverOptions`;
- trace sink defaults.

## Resolver Tests

Resolver tests should cover:

- plugin metadata shape before an OpenUSD SDK is required;
- plugin discovery through `plugInfo.json`;
- default local-file behavior;
- remote identifier resolution;
- context binding and unbinding;
- `OpenAsset`;
- the SDK-backed fake-bridge `open_asset_diagnostics` smoke: one calling-thread
  TF diagnostic on materialization failure, including without a trace sink,
  with the `toString(StorageErrorCode)` name, redacted identifier and redacted
  provider message; `NotFound` uses `TF_WARN` and other failure codes use
  `TF_RUNTIME_ERROR` (exercised with `PermissionDenied`), trace events remain
  unchanged, and successful opens remain silent. For unbound reads with no
  default, and for reads with a bound context that
  lacks storage, the smoke checks one no-storage error per cause and verifies
  that repeated reads within the rate limit post no further error;
- `Read`;
- `GetBuffer`;
- `GetFileUnsafe` through materialization;
- modification timestamp and asset-info behavior;
- the SDK-backed fake-bridge `openusd_stat_scope` smoke (#415), which logs
  each bridge stat per layer by method and field mask, with
  `resolveVerifiesExistence` on and off, for two routed schemes, one inside the fixed
  remote profile and one outside it. Its bridge's existence stat reports
  the size only, with no ETag, version or modification time, as a stat
  answered from a directory listing may, so a timestamp or asset info taken
  from one is invalid or empty and fails the test; every `stat.begin` trace
  event must be one logged stat. A root with a sublayer, a reference and a
  payload opened inside one `ArResolverScopedCache` costs exactly one bridge
  stat per layer, a full one, in both modes, and no other stat; inside the
  scope each layer's timestamp and asset info are a full
  stat's, with no further stat. A write through the resolver is reflected by
  the timestamp and the asset info, in the scope that held the earlier
  result and with no scope open. A root with two sublayers, a reference and
  a payload, opened and then reloaded with `UsdStage::Reload` in one scope:
  a layer opened on a thread that carries the scope costs nothing in the
  reload, and the reload re-reads no layer. The sublayers Pcp prefetches on a
  worker thread, which opens no scope, are pinned at today's counts: for the
  open, two metadata stats and one existence-only stat when the storage verifies
  existence; for the in-scope reload, one full stat. A change to that
  residual fails the test. A verifying storage runs the case a second time
  with a 100 ms positive TTL and waits 300 ms inside the scope before the
  reload, as Kit's reload comes long after the TTL: the counts are the same.
  The test holds the scope thread's own prefetch at
  `resolve.begin` until a worker has taken another, so a worker always opens
  at least one; with a single thread there is no worker and every sublayer
  must meet the scoped count. Layers changed on the backend right after the
  open are re-read by `UsdStage::Reload` in a new scope with no waiting
  period, at one stat per layer, although unexpired
  existence entries from before the change exist; only the two changed
  layers are re-read. With no scope open, each `GetModificationTimestamp`
  requests only modification time and asset info requests size and
  entity tag: the `Resolve` of a layer makes that stat and the `GetAssetInfo`
  that follows it makes none (#483), and every later `GetAssetInfo` makes
  one `statFields` call regardless of existence
  verification; `SdfLayer::Reload` picks up
  a change made right after a `Resolve`; asset info of a missing object is
  empty at one metadata stat per call, made by `Resolve` for the call that
  follows it; and asset info of an object another
  writer created is read from the backend, not from a cached `NotFound`.
  Inside one scope, on a verifying storage that keeps no existence answer,
  found or missing, the
  look-here-first check of six missing module names and one present one
  costs one existence-only stat each and no metadata stat, and repeating it
  in the scope costs nothing; resolving the module the check found costs
  nothing either, and resolving an object the scope knows nothing about
  costs one full stat, which its timestamp then shares. On a verifying
  storage that keeps missing answers far longer than the test, with no scope
  open (#435): a layer another writer creates right after `Resolve` found it
  missing opens at once, its `Resolve` costing one existence stat, as Kit's
  loader opens a new edit layer; the look-here-first check and the remote
  search-root walk each probe a missing name once and then reuse the missing
  answer, even after another writer created the object, until a `Resolve` of
  its identifier finds it, after which they take the found answer with no
  stat; and inside a scope `Resolve` still takes the scope's missing answer
  for an object created since, which a `Resolve` after the scope finds;
- the SDK-backed fake-bridge `openusd_layer_open_overlap` smoke (#483), whose
  bridge delays every stat by 50 ms and, while each stat is in flight, has a
  second thread take OpenUSD's layer-registry lock
  (`SdfLayer::GetLoadedLayers`): a stat made under that lock fails the test
  whatever the machine's speed. With `resolveVerifiesExistence` on and off,
  for a core scheme and a custom routed scheme: `UsdStage::Open` of a root that
  references 48 layers makes no stat under the lock and at least one per
  layer, and with two or more OpenUSD threads stats of different layers are
  in flight together (skipped, with a note, when OpenUSD has one thread);
  sixteen threads that each open one layer with no cache scope make no stat
  under the lock, the same number of stats per layer as before the change,
  one `asset_info.from_resolve` event each, and stats of different layers in
  flight together. Both cases report total open time for diagnostics only
  (#499). At least eight stats must overlap a stat of another layer. The
  unscoped case counts only non-existence stats, so concurrent existence
  probes cannot hide serialized metadata stats. The bridge holds an early
  stat for up to 10 seconds waiting for a companion. After a timeout it
  stops holding stats but still counts overlaps. Asset info
  reports the bridge's entity tag and size; after a backend change
  `Resolve` and `GetAssetInfo` report the new version, the timestamp changes
  and `SdfLayer::Reload` reads the new content and records the new version,
  and an unchanged layer is not re-read; and what `Resolve` kept is used
  once, by the same thread only, for the same object only, not after
  `OpenAssetForWrite`, not after a write the thread committed through the
  resolver since (a write made with `ResolverStorage::write` itself is the
  documented limit, and the test pins it), not after a `Resolve` of a local
  path, not after a `GetAssetInfo` that reported nothing, not through another storage
  even when one object owns both, not after the storage closed and not after
  five seconds, while a `Resolve` the trace sink makes inside `GetAssetInfo`
  does not replace it, and a texture `Resolve` makes no stat for it; a
  bridge whose stat throws leaves `Resolve` returning the identifier and the
  following `GetAssetInfo` empty with no second request; and a native path a
  route claims opens with no stat under the lock, with no scope and inside
  one, in the caller's lower-case drive spelling on Windows, where the path
  resolves with an upper-case drive, and through a `.` segment spelling on
  POSIX, with asset info answered from the stat `Resolve` made;
- write behavior for routes whose configured ovstorage backend advertises
  write support, and clear failure for routes that do not;
- SDF-decorated writes use one normalized provider target for capability
  lookup, Update materialization, PUT, trace events, and existence-cache
  invalidation;
- package-inner write identifiers are rejected before materialization or PUT
  and cannot create a bracket-bearing provider key or overwrite the outer USDZ;
- direct `OpenAssetForWrite` calls reject read-only routes without relying on
  the caller to invoke `CanWriteAssetToPath` first;
- `Update` range writes preserve untouched prefixes, gaps, and tails across
  disjoint and overlapping writes;
- `Update` creates a missing object with a create-only close on a route that
  advertises create-only writes, and refuses a concurrent creator with
  `Conflict`; on a route that refuses or silently ignores `no_overwrite` the
  open is refused with a diagnostic naming the route and capability (or
  saying create-only support could not be confirmed when the route could not
  be asked), nothing
  is written and the object stays absent, while `CanWriteAssetToPath` stays
  true, `SdfLayer::CreateNew` to a missing target succeeds through `Replace`,
  and a loaded USDC layer's `Save()` after the remote object was deleted
  fails at open with that diagnostic (and recreates the object create-only on
  a capable route);
- `Replace` remains whole-object replacement, while existing-target `Update`
  retains conditional-write conflict detection;
- producer-level OpenUSD coverage proves that existing USDC
  `SdfLayer::Save` selects conditional `Update`, preserves an opaque region
  outside its writes, and fails closed on a competing writer, while
  `UsdStage::Export` selects whole-object `Replace` for missing and existing
  destinations; a direct `OpenAssetForWrite(Update)` on a missing destination
  proves create-only close with `StorageWritePrecondition::Kind::Fail`, exact
  stored bytes, and fresh stage composition;
- parity between direct ovstorage routing and the resolver bridge for canonical
  URL spellings (including percent-encoded dot segments), with no resolver-side
  operational preflight;
- per-address write/ownership queries through ovstorage's authoritative route
  lookup, while root discovery remains aggregate and advisory.

The `openusd_primary_only_schemes` smoke selects `OvStorageUsdPrimaryResolver`
and verifies that the plugin registers only that type. With one fake storage
bound, it composes a stage with `s3://`, `https://`, `hf://`, and `omniverse://`
layers and checks the resolved paths and opened bytes. It edits and saves the
stage and checks the provider objects for all four schemes. Direct Replace
writes also verify the exact bytes at fresh identifiers. Controls cover unbound reads and writes
and a storage narrowed to `s3`.

The chained primary type has eight OpenUSD SDK smokes, each in its own process
because OpenUSD chooses its primary resolver once, and one SDK-backed smoke.
`ovstorage_usd_resolver.primary_chained_smoke` selects the type with
`ArSetPreferredResolver` before the first `ArGetResolver()` and requires a
local path to behave exactly as with `ArDefaultResolver`, the default
downstream. Identifiers, resolved paths, timestamps, asset info, the write
check and the default context must match a stock `ArDefaultResolver`. Opens
must return an `ArFilesystemAsset` with a file handle, writes an
`ArFilesystemWritableAsset`. A two-layer stage must compose, its saved file
must hold exactly the layer's content, and a repeated resolve within one cache
scope must reach the downstream once.
`ovstorage_usd_resolver.primary_chained_forwarding` chooses a recording fake
downstream through the host API (`setPrimaryDownstreamResolver` by `TfType`)
before the first `ArGetResolver()`. Every call D-0019's inventory forwards
must reach it with the caller's arguments, its results must come back
unchanged, and created contexts must merge both parts. A routed
remote identifier, called on the primary type directly, must be served by a
fake-bridge storage with no downstream call. The same identifier is forwarded
with no serving storage, and under a bound storage whose scheme is enabled but
whose bridge routes nothing, except that identifier creation keeps it
absolute; under a bridge routing one host, an identifier on another host is
forwarded. With a one-argument default registration and nothing bound,
both reads and writes of routed identifiers use that storage, never the
downstream. With no default, writes are forwarded too, except that the
new-asset identifier stays absolute. Bound read-only and null contexts do not
borrow the default's write capability. Default replacement and reentrant
calls must preserve each write's selected storage. A downstream that does
not declare scoped caches never receives them and sees a repeated resolve
once per scope.
For a routed path, the forwarding test checks that `Resolve` consults the
scope cache before classifying the path. The fake bridge counts route
queries on the first resolve, none on the repeat within the scope, and
more when the same path is resolved after the scope ends.
`ovstorage_usd_resolver.primary_chained_forwarding_scoped` chooses, by name, a
recording downstream whose plugInfo declares scoped caches: it must receive
each scope, with its scope data kept on reuse, and decide its own caching.
It must receive both unrouted resolves even with a routed path cached in the same
scope. Routed resolves still reach the storage once per scope, and a scope
with damaged scope data must still be ended for it.
`ovstorage_usd_resolver.primary_chained_not_selected` selects `ArDefaultResolver`.
Local files still open, but a remote object in bound storage neither resolves
nor opens. Dispatch verification reports `Unavailable` and tells the host
how to select the chained primary.
`ovstorage_usd_resolver.primary_chained_unadvertised` opens a remote root
using an unclaimed core scheme (`https` preferred) whose sublayer uses a
scheme outside the fixed list (`msc`, or `dss` or `ovs-unadvertised-N` if
another plugin or the fixed list already claims it) with a fake bridge
routing both. The stage must compose both layers without composition errors
and query the sublayer's route; the same layer must then open as the stage
root. No rebuild is involved (#442).
`ovstorage_usd_resolver.primary_chained_routing` covers D-0019 items 3 to 7
through Ar's dispatch over a real `ArDefaultResolver` downstream, with a fake
bridge whose routes can change while the storage is bound, for a scheme outside
the fixed remote profile. An identifier under a routed root, and under a root
added after startup, must resolve, open and compose through the storage, and a
new layer under the routed root must save through it. A local layer with a
`dasset://` sublayer, as in Kit's `test_resolve_paths`, must keep that path
unchanged when its sublayer paths are made absolute and saved, while
`ArDefaultResolver` alone would anchor it. `C:/x.usd` and `c:\x.usd` are local
forms: they must keep their form under any anchor and be asked of a route only
as their `file:` URL, never as a `C:` scheme. A relative path, with or without
SDF format arguments, must
be joined under a routed anchor, in the anchor's form for a path-absolute
`scheme:/` one, and left to `ArDefaultResolver` under a native local one, with
only the anchor's `file:` URL asked of a route, a USDZ
reference under a routed root must compose with the route asked only about
the outer package, and a bare relative path must be `ArDefaultResolver`'s.
`ovstorage_usd_resolver.primary_chained_routing_forwarded` chooses a recording
downstream through the host API and checks the same rules from its side:
exactly which calls reach it, verbatim and with which anchor. Drive letters
never reach it. The recording downstreams resolve to non-local forms
(`downstream:/...`), because the primary type opens and writes a native local
resolved path itself, whichever resolver returned it.
`ovstorage_usd_resolver.primary_chained_root_notice` covers D-0019 item 11
with a fake bridge whose roots change. An `omniverse://`-style identifier, and
a stage's asset-path value under it, must resolve empty until its root appears
and the host calls `refreshAddressRoots`, which must send exactly one
`ArNotice::ResolverChanged`, because the root covers the address asked while
it did not resolve; after it they must resolve with no reload, and
the stage holding the storage must resync its resolved asset paths. Removing
the root must send one more notice and make them resolve empty again. A
sublayer under the root that failed to open before it appeared must not be
retried by the notice, since its identifier is unchanged, and must compose
after `UsdStage::Reload()`, as `openusd_host.hpp` documents. No
notice may be sent with the roots unchanged, including after a rotation that
lists the same roots in another order. The notice must affect every context
holding the storage, relabelled or merged with `ArDefaultResolver`'s part, and
no context holding another storage, a null storage or no ovstorage object; a
stage under another storage must not resync. When the storage is the process
default (which serves all unbound calls, reads and writes alike), the notice
also affects contexts with no ovstorage object. A `ContextsOnly` registration
(deprecated, ignored) no longer scopes the notice away.
A root that covers no address the storage was asked about must be reported
as a change with no notice and no resync, added or removed; a lookup that
failed under it beforehand must make the next change to it notify; and after
a listing error the next change must notify even when it covers nothing
asked, since the comparison is incomplete (#409).
The storage unit tests cover the comparison itself: roots added and removed,
order and duplicates ignored, a listing error, a failed first listing, a
closed storage and a bridge that reports no roots, and the Resolve-existence
cache dropped only on a change. They also cover the asked-address record:
a failed lookup, a stat and a package member with SDF arguments recorded in
their routed form, roots that cover them or not, the limit past which every
change covers one, and a table of cover cases following ovstorage's router
(case, userinfo, ports, queries, dot segments, percent-escapes, whole
segments, `file:` hosts and drives).
With the SDK, `ovstorage_usd_resolver.primary_chained_live_root` builds a
one-root `file` stack: a `file:` layer under a second directory keeps its form
and resolves locally, to its native path, until the host adds that root to the
running stack with `ovstorage_add_connection`, after which it resolves to
itself, opens and composes through the stack with nothing rebuilt or rebound. The first layer, named in
the path-absolute `file:/` form, must also compose its relative sublayer.
One file's two spellings share one existence-cache key (#370): the miss
`Resolve` leaves for the `file:/` spelling must answer the storage's own
check of the `file:///` spelling with no stat, and a write through the
`file:///` spelling must clear it while the negative TTL would still keep it.
`refreshAddressRoots` must report no change before the connection is added,
then the added root with one notice affecting the bound context; after
`ovstorage_remove_connection` it must report the removed root with one more
notice, and the layer must stop resolving. Removing a connection and adding
one for the same root again, a rotation on a backend without
`ovstorage_replace_connection`, must report no change and send no notice.

The chained primary type's local identifiers (D-0019 items 8, 9 and 13) have
a no-SDK unit test and three OpenUSD SDK smokes, one process each because the
network-share setting is fixed with the primary type.
`ovstorage_usd_resolver.local_identifier` checks `src/local_identifier.hpp`
with POSIX and Windows rules on every host: the owned forms and their native
paths and `file:` URLs, what is not local (relative paths, `C:x`, `\x`, other
schemes), every UNC spelling D-0019 item 9 lists and the local-drive device
path exception, an exact percent-encoding round trip from a native path to its
URL, UDIM tags and tile names, and each of PR #271's rejections in its own
named test: NUL bytes raw and escaped, escapes that decode to package brackets
or SDF arguments, queries and fragments, invalid escapes, relative and
malformed-package URLs, and on Windows driveless and drive-relative URLs.
`ovstorage_usd_resolver.primary_local_local_forms` round-trips a layer through
each local form the host can spell (`/x`; `C:/x` on Windows; `file:/x`;
`file:///x`; a percent-encoded URL with a space, `%25` and a non-ASCII escape,
upper and lower case): identifier creation keeps the form, `Resolve` returns
the native path, the stage composes an absolute sublayer and reference in the
form plus a relative sublayer, and saving the edited layer and a moved layer
built from `ComputeAbsolutePath` keeps every absolute asset path in the form.
A recording bridge sees each native path only as its `file:` URL and gets no
other call while unrouted; when a route claims the URL, the storage serves it,
the bytes come from the storage, the caller keeps the native path, and a
relative sublayer is joined in that form, a backslash in a POSIX directory
name kept. A
`.usdc` opens as an `ArFilesystemAsset` with a file handle and a buffer, and
its timestamp is the file's. A save goes through `ArFilesystemWritableAsset`,
leaves the original untouched until `Close`, and fails without touching the
original in a directory the process cannot write (Windows denies writes with
`icacls`; skipped as root). The write check is true for a writable file and a
new file, even under missing directories, and false with `whyNot` for a
directory, a read-only file and a new file in a read-only directory (skipped
as root). #271's rejections, alone and as a package's outer path naming an
existing inner file, are refused at every entry point, joins under refused
anchors stay refused, an authority survives an authority-only anchor's join,
and a join under a URL rejected only for its query names the local file in
`file:` form. Under a valid `file:` anchor a relative path is joined in the
anchor's form, encoded, with look-here-first for `CreateIdentifier` and none
for new assets. Local UDIM patterns for each tag, raw and percent-encoded, as
native paths and `file:` URLs, resolve to themselves when a matching tile
exists and empty otherwise, with no storage and with existence verification on
and off. `ovstorage_usd_resolver.primary_local_shares_denied` sets nothing, so
network shares are denied: every UNC spelling, including `file:` URLs naming a
share and a share spelling of an existing local file (`//x` on Linux and
macOS, the drive's administrative share on Windows), is refused at every
entry point with nothing reaching a recording downstream and nothing written.
A relative path under a UNC anchor is joined without leaving the share's
leading separators and is never forwarded, a forwarded `Resolve` returning a
share is refused, metadata calls with a share resolved path never reach the
downstream, a local form never reaches it, a local-drive device path is not
refused as a share and a relative path under one is joined in its form with
backslashes and never forwarded, and a late setting is `Unavailable`. Share
spellings with a NUL byte and suffix, or an unmatched package bracket, are
refused at every entry point too, a local path with a NUL byte is refused, and
a local path with an unmatched bracket is one local file.
`ovstorage_usd_resolver.primary_local_shares_allowed` allows shares before the
first resolve. On Windows a layer on the drive's administrative share
round-trips in its UNC form (skipped when the share is unreachable); on Linux
and macOS every UNC spelling is still refused, including the NUL and
unmatched-bracket spellings of existing files, alone and through a composed
local layer, with `ArDefaultResolver` downstream. With the SDK and its provider
plugins, `ovstorage_usd_resolver.primary_local_alias` maps a remote-looking
root onto a local `file` root with a StackConfig `alias` layer: the alias and
the native path in that directory both resolve, open and compose through
ovstorage, the native path served as its `file:` URL and kept native, while a
local file outside the stack's roots opens as an `ArFilesystemAsset`.

`ovstorage_usd_resolver.primary_local_parity_keep_local` and `ovstorage_usd_resolver.primary_local_parity_routed` hold the local-path parity matrix. In a Kit-shaped process (a `file:///` route that answers stats from the disk is the process default, network shares allowed, existence verified on Resolve), each compares the chained primary type with a stock `ArDefaultResolver` cell by cell: `Resolve` and `ResolveForNewAsset` of a file, a folder, a folder with a trailing separator, a symlink to each, a non-ASCII file and folder, a missing path and a path under a missing folder, each as a native path, with the preferred separator, as a `file:` URL (against stock's answer for the native path) and on Windows as a UNC path through `\\localhost\<drive>$` when that share is reachable; `CreateIdentifier` and `CreateIdentifierForNewAsset` of `./`, `../` and search-path names under a native anchor, and `Resolve` of what they return; `./` and `../` paths against the working directory; and, for each native and `file:` form, `CanWriteAssetToPath`, `GetModificationTimestamp`, `GetAssetInfo`, whether `OpenAssetForWrite` opens (nothing is written), `GetExtension` and `IsContextDependentPath`. Under `routed` the route serves timestamps, asset info and writes for a path it claims (#370), so those rows run under `keep_local` only; the `CanWriteAssetToPath` rows run in both, under `routed` against the route's answer (the test's route says yes to every `file:///` path, as a writable file route does), and UNC rows, which no route claims, against the local check. D-0019 item 8's differences are the only exceptions, each asserted as its own row (permission rows under `keep_local`, POSIX folder rows skipped as root): a search-path name, an MDL module name included, skips a folder (#400) under a native or `file:` anchor whether a route claims the folder or not; a file, a folder without write permission and a POSIX folder without search permission are refused (#330); a UNC path keeps its spelling (item 9); and on Windows the drive letter is upper case (#394). The write probe runs only on existing targets and the permission rows use a folder of their own, so no row sees another's side effects; the run ends by checking the missing targets are still missing. UNC rows need `\\localhost\<drive>$`; skips are counted in the summary line, and with `OVS_REQUIRE_UNC_PARITY=1`, which the Windows jobs of `sdk-plugin.yml` and `kit-dev-package.yml` set, a skip fails the test. A new local form, call or recorded difference adds a row here, so a change that moves one answer away from `ArDefaultResolver` fails a named cell.

The host API for the downstream (`setPrimaryDownstreamResolver`, D-0019 item
2) has four more smokes, again one process each, which register the plugin
with `registerResolverPlugin`, choose the primary type and then run the
deferred `verifyResolverDispatch()`, as a host does.
`ovstorage_usd_resolver.host_api_primary_downstream_default` makes no choice:
the downstream must be `ArDefaultResolver`, and one `ArResolverContext`
holding the resolver's own context object and an `ArDefaultResolverContext`
search path, bound, must resolve a bare asset name through the search path
exactly as a stock `ArDefaultResolver` does, serve a remote identifier through
the storage, and report both objects from `GetCurrentContext`; a stage opened
with it must compose a search-path sublayer and a remote sublayer. With a
default storage registered, `CreateDefaultContext` and
`CreateDefaultContextForAsset` must carry the resolver's object and exactly
`ArDefaultResolver`'s part, and the latter, bound, must resolve a bare name
next to the asset. After the first resolve every choice, by `TfType` and by
name, must be `Unavailable` naming `ArDefaultResolver`, which must still
serve. `..._by_type` and `..._by_name` choose a recording downstream before
the first resolve: it must receive the forwarded calls and the bound context,
`CreateDefaultContext` must merge both parts, a late change must be refused
and the chosen downstream must still serve; by name, the last choice before
construction stands and a refused unknown name in between changes nothing.
`..._errors` requires `InvalidArgument` for an empty name, an unknown name, an
unknown `TfType`, a type that is not an `ArResolver` (by `TfType` and by
name), the primary type itself (both forms) and an `ArResolver` type no plugin
declares, and the downstream must stay `ArDefaultResolver`.

The storage unit tests cover `ResolverStorage::routesIdentifier`: no bridge
call for a disabled scheme, a local path, a drive letter or a relative path
with SDF arguments, a bridge query for schemes outside the fixed profile,
including `file:` and `name:`, the provider object passed to the bridge, the
capability fallback only for schemes in the fixed remote profile, a root
added after the storage was created, and closed storages; `address_root_discovery` checks the concrete bridge's answer
against live file roots. The `plug_info` unit test checks that the plugin declares only
the chained primary, with context and scoped-cache support. The
`removed_uri_schemes_option` test configures with the removed
`OVS_USD_RESOLVER_URI_SCHEMES` option and checks for the issue #467 warning, unchanged scheme metadata and removal
of the option from the CMake cache.

The OpenUSD SDK `ovstorage_usd_resolver.search_path` smoke uses a fake bridge
and local composed layers to prove host directory order, search-path changes at
runtime on the next resolution and fresh stage open, unchanged behavior when
unset, environment
preservation and clearing, and reach through default, explicit, scoped and bound
contexts plus direct `Resolve`. It checks exact prim and used-layer sets and
that local search-path lookups never reach the storage bridge. A stage held open across a change
must keep its composed layer's file while a fresh open sees the new list. A
relative entry must resolve against the working directory at call time, come
back verbatim from the getter, and follow a new working directory only when
reapplied. Empty entries, `file://` URLs and URI-shaped entries that are not
remote search roots (userinfo, query, fragment, package member, Sdf format
arguments, no authority) must return `InvalidArgument` without changing the
list or resolution; a remote root is accepted before any route serves it and is
covered by `search_path_remote_roots`, which also checks that a failed stat a
cache scope replays for a name under an unreachable root starts no backoff,
so the root is probed again for another name once it recovers (#415). A `ResolverChanged` listener must be able to call the getter and
the setter, and concurrent setters must not deadlock or leave the getter and
resolution disagreeing. Fixtures live in a per-process temporary directory.
This smoke requires the OpenUSD plugin build but no ovstorage SDK. Its
`search_path_routed_local` mode runs the chained primary type with a fake route
claiming every `file:` URL and local forms routed by an explicit `Route` call
(the library default is `KeepLocal`, #439). Stages opened by native path compose a bare-name sublayer
missing next to the routed layer from the host-set search directory, and a
sibling of that name, or one only the route serves there, wins. Under a routed
`file:` anchor the smoke calls `CreateIdentifier` directly: a missing name
stays bare (an escaped one normalized, then decoded), a present or served one
is joined in URL form, and a name with a raw `?` or `#`, or one that decodes to
no plain search-path name or to one with an escape left (`a%2520b.usda`), keeps
the URL join, compared with the exact joined identifier. Decoys next to the
layer catch a probe that decodes before removing dot segments
(`models%2Fv1/../shared.usda`) or counts an empty segment before `..`
(`sub//../shared.usda`); under a native anchor a name that normalizes to a URL
(`sub/../file:/library/shared.usda`) keeps its join. On POSIX, unclaimed
`look:v2.usda` and `sub/../look:v2.usda` both stay bare and resolve from the
search directory, with format arguments preserved, while normalized core and
route-claimed identifiers keep their exact native joins. A folder next to the layer
leaves the name bare even where the route serves its path; new assets, `./`
forms and UDIM patterns (a tag in any path component) stay joined, and an MDL
name missing there stays bare.

The OpenUSD SDK smoke selects the chained primary and proves
that an unbound `OpenAsset` with no default fails closed and posts one
diagnostic naming the remedy. With a context bound, it reads bytes through
the fake bridge-backed storage. A separate optional
ovstorage SDK smoke exercises the ovstorage bridge against the built-in
`file` backend: compose a file-only bridge; `stat`/`read`/`materialize`
through the real ovstorage `file` provider; accept `configPath` as the
stack-configuration seam (`OvStorageBridgeOptions::configPath`, exposed on
the CLI as `--stack-config <ovstorage.toml>`); and tolerate repeated bridge
creation/destruction on the calling thread. The deterministic
`openusd_ovstorage_bridge_http` smoke composes sublayer, reference, and payload
arcs across two HTTP authorities. It requires exact prim and remote-layer sets,
a successful resolver open for every layer, no failed trace events, and no
composition errors; a one-root negative control proves that a non-null partial
stage does not pass. The SDK-backed `host_s3_routed_stack` smoke constructs the
native-S3-plus-HTTPS graph without provider IO, proves that the core, HTTP, and
S3 plugins remain pinned after the registry/build scope ends, and verifies
authoritative route ownership through the surviving layer handle. Every
deterministic stage-opening smoke applies the same exact-signature contract,
including default-context, `hierarchical_reference`, and USDZ/package paths.
The fake-backed `hierarchical_reference` smoke composes root-relative and
query-only sublayers and a query-bearing relative reference. It checks exact
prim, used-layer, and successful-open sets, correlating provider requests with
completion traces to distinguish query values hidden by diagnostic redaction.
Public dispatcher assertions cover root-relative, authority-relative,
query-only, and fragment-only joins using the first scheme in the fixed remote profile.

The SDK-on `ovstorage_usd_resolver.bridge_contract` smoke pins configuration
validation (missing TOML, invalid or empty provider directories, conflicting
config choices, and absent or engaged-empty stacks), empty-stack capabilities,
range validation and exact range bytes, empty MatchEtag rejection, create-only
write bytes, object `NotFound` versus setup failures, and single-shot factory
behavior. Its materialize-fallback case forces `Unsupported` from native local
materialization and checks whole-object bytes, an owning temporary-file lease
outside the fixture root, and file removal when the lease is reset. Separate
cases inject `NotFound` and `PermissionDenied` for an otherwise readable object
and assert that neither error triggers a read or returns a path or lease.
These materialization cases require the compiled-in C runtime
(`OVS_OVSTORAGE_C_SOURCE_DIR AND NOT OVS_OVSTORAGE_LIBRARY`) for the passthrough
vtable data symbol; the remaining cases also run with a prebuilt C library.
A recording layer on the `file` stack checks the exact field mask for each
call, both when the route advertises listing and when it cannot list:

- `statExistence` requests no fields for either a present or a missing object.
- `stat` requests size, modification time and entity tag in one call.
- `statFields` requests modification time alone in one case and size plus
  entity tag in another.

A provider that returns modification time only when asked omits it from the
existence result. One metadata stat returns the time and size for a present
object, and one returns `NotFound` for a missing object. A separate case
exercises the `checkWriteAccess` fallback and records one permissions-only
stat. The smoke needs neither OpenUSD nor provider plugins.

The SDK-on `ovstorage_usd_resolver.existence_probe_listing` smoke runs
`metadata_cache` over `redirect_follower` and the S3 provider. Its loopback
S3-compatible server (`tests/support/local_s3_server.hpp`) answers and counts
ListObjectsV2, HeadObject and GetObject requests. The chained primary resolver
verifies existence with `resolveExistenceNegativeTtl` set to zero. The smoke
checks these cases:

- 100 `CreateIdentifier("OmniPBR.mdl", anchor)` calls and 100 `Resolve` calls
  of 50 present and 50 missing siblings, anchored in one directory, reach the
  server as one listing of that directory and no stat, both for a directory
  without the module, where every identifier is the bare name, and for one
  with it, where every identifier is the anchored one;
- 200 `Resolve` calls of bare MDL names under a remote default-search-path
  root reach the server as one listing of the root's directory;
- unscoped `GetAssetInfo` and `GetModificationTimestamp` for a listed object
  use the cached directory listing with no server request. Inside an
  `ArResolverScopedCache`, resolving a listed sibling and getting its asset
  info also costs no server request;
- through a stack without the metadata cache, `GetAssetInfo` sends one
  HeadObject for the same object and returns the same `ArAssetInfo.version`
  as the listing, the object's entity tag. A separate storage stat exposes
  the S3 version ID returned by HeadObject;
- a control stat on a fresh cache stack requests only
  `InfoFields::version`. It sends one HeadObject for the object and returns
  the S3 version ID;
- a scoped stage open composes the root and all 12 sibling sublayers. The
  server sees only listings of `stack/` and reads of those 13 layer keys,
  with no HeadObject. The test permits repeated listings and reads.

The server answers every directory in one untruncated page, so the request
counts hold for a directory that fits in one page; a paginated directory,
which costs one list request per page, is not covered.
It needs OpenUSD and the S3, cache and HTTP
provider plugins; it makes no request outside the loopback server. The unit
`storage` test covers the same split with a fake bridge: every existence
probe, with verification on and off and the negative TTL at zero, is one
`statExistence` and no `stat`.

Every test translation unit compiles at C++17, including the SDK-on bridge
and host-owned stack smokes. The host-owned stack smokes use `host.hpp` and
`openusd_host.hpp`. `ovstorage_usd_resolver.host_api_shared_library` runs the
installed consumer fixture in-tree. A host shared library builds a file-backed
stack with its own C runtime, exports the handle and creates a resolver context
using the plugin's `createStorageForSharedStack` entry point.
`host_api_stack` and `host_api_openusd` are built only
on Linux, in a build with the ovstorage C sources; `host_api_openusd` also
needs the provider plugin directory.
The `host_api_registration_*` scenarios run in every OpenUSD plugin build,
including Windows. `host_api_stack` adopts a same-copy stack and a stack
exported by a second, separately compiled copy of the ovstorage C runtime in a
hidden-visibility test library. A counting layer in the host's stack proves the
resolver's traffic reaches it, and each storage outlives the host's handle and
releases the stack exactly once. `host_api_stack` also explicitly closes a
storage while a stray storage reference survives, for both same-copy and
foreign-copy stacks. It checks live lease counts and exactly-once stack
release; the host destroys its handle (and shuts down the foreign copy) before
using and dropping the stray reference, whose storage calls fail closed without
reaching the stack. It also requires that a host-supplied bridge
factory is ignored and that null, undersized-vtable and ABI-mismatched exports
get ovstorage's documented disposal: an undersized vtable, like options that
fail validation, is `InvalidArgument` and leaves the export untouched, while
an ABI mismatch drops it once. `host_api_openusd` registers the plugin with
the dispatch check deferred, adopts a two-origin HTTP stack from the second
copy, captures the bound context on one thread and composes the exact stage
signature on a worker. It also keeps a stray context and stage across explicit
storage close and host release, verifies failed storage opens and reloads,
drops the stage, and shuts down the provider plugins while the stray context
is still alive. The stray context is destroyed last.
The `host_api_registration_*` scenarios each run in
their own process. `host_api_registration_diagnostics` requires `Unavailable`,
naming the selected and required primary types, when registration follows
the first `ArGetResolver()` and OpenUSD has already selected `ArDefaultResolver`. It also
requires `InvalidArgument`, never success, for a directory that does not hold
the registered plugin: an empty one, one holding a second copy that OpenUSD
ignores, and a path that is not valid UTF-8. `host_api_registration_competitor`
registers a competing plugin for `s3` and verifies that
`verifyResolverDispatch()` succeeds when the chained primary is selected.
`host_api_registration_unloadable` registers
the resolver's plugInfo with a missing library and requires `Unavailable`
from the dispatch check rather than a failure on the first resolve.
`host_api_registration_impostor` registers a directory whose plugin has the
resolver's name but declares no types, while another plugin declares the
resolver type, and requires `InvalidArgument`.

`ovstorage_usd_resolver.kit_shaped_primary_smoke` follows Kit's startup order
with the chained primary type, in one process, under the same build conditions
as `host_api_openusd`. The host registers the plugin with the dispatch check
deferred, builds its one HTTP stack over a loopback origin with the resolver's
copy of the C runtime, and adopts it with `createStorageForStack`. It then
prefers the primary type, runs the dispatch check, and binds one context
holding the resolver's context object and an `ArDefaultResolverContext` search
path around a capture shaped like `ovstage_create_instance`'s: the current
context merged with the default context. A worker binds the captured context
and opens a local stage with it. The stage references a routed remote layer, a
relative local layer and a bare search-path name, over a `dasset://` sublayer
that no resolver serves. The remote layer must be served by the storage and the
host's stack. The local layers must resolve exactly as a stock
`ArDefaultResolver` resolves them under the same binding. Identifier creation
must keep the unknown scheme absolute, and it must resolve empty through the
downstream, with exactly one composition error, for that sublayer. The stage must use exactly the other four layers, and every
trace event must name the remote layer. The worker then edits and saves the
root layer: the save must make no ovstorage call for it, and the saved file
must keep every asset path in the form it was written. The worker records
its checks and the main thread reports them after `join()`. Finally, the remote
layer, held after the stage and the captured context are released, must still
hold the storage, and releasing it must leave the host the only owner.

Every C++ sample in
[`primary-resolver-host-guide.md`](primary-resolver-host-guide.md) is
extracted at configure time (`cmake/DocSamples.cmake`) and compiled as its own
translation unit in every OpenUSD plugin test build
(`ovstorage_usd_resolver_doc_samples`). The samples that include `host.hpp`
compile only where the host library exists
(`ovstorage_usd_resolver_doc_host_samples`). Configure fails if the page has no
samples, and a compiler diagnostic names the page and line.

When `OVS_USD_RESOLVER_BUILD_EXAMPLES=ON`, `embed_example` launches the public
consumer binary as a subprocess against a loopback HTTP stage. It requires a
successful process exit, the logical remote root identifier, the expected prim
count, a nonzero resolver-open signal, and an observed request at the
ovstorage HTTP fixture.
Negative default-context controls use an identifier that was not populated in
OpenUSD's layer registry, so cached layer state cannot produce a false pass.
The `default_context` smoke covers one-argument registration for unbound
stage opens and writes through the chained primary, worker threads, and
bindings without an ovstorage context. A bound storage wins; bound
null/read-only storages do not fall back. Root-relative references under a
remote anchor keep the remote anchor and preserve local sentinel files when no
default is registered. Every legacy scope is accepted with the same behavior.
Explicit-scope calls warn once across concurrent setters and
diagnostic-delegate reentry; canonical registration and clearing remain quiet.
The warning names the replacement APIs and removal release. A Kit-shaped
explicit-scope call compiles with deprecation diagnostics promoted to errors,
because Kit builds with `-Werror` and `/WX` and still passes a scope. A read
held inside the default's bridge while the default is cleared keeps its storage
and completes, and registration changes race unbound reads with storages the
default slot alone owns.
`default_storage_writes` repeats open/edit/save and bound-storage precedence
over two real file-backed ovstorage stacks. `python_default_storage_writes`
drives the same behavior through the Python package and its native bootstrap,
including every legacy scope and the single native deprecation warning.
`python_bootstrap` checks one warning shared
between the deprecated native bootstrap entry and C++ setter, as well as the
quiet canonical path and retained storage ownership.
The fake-backed `openusd_reload` smoke changes a bound-context layer's bytes
through the bridge, not through the layer, and calls `SdfLayer::Reload()`.
After a write it requires the new content and exactly one
`SdfNotice::LayersDidChange` naming the layer. A restore to earlier bytes with
a newer mtime gets the same checks. An unchanged reload must be skipped without
an error, content change, re-read or notice. `GetRealPath()` must survive
`UpdateAssetInfo()` before and after a reload. The fake bridge reports an mtime
only after a test opts in with `stampWritesWithMtime`. Every value is an
explicit constant, never the wall clock. When the build has provider plugins, `openusd_reload_ovstorage` runs the write-and-reload
case on a `file`-root stack behind an `alias` layer. It rewrites the file on
disk and sets mtimes with `std::filesystem::last_write_time`. Before the
rewrite, ovstorage's stat must report an mtime and an unchanged reload must be
skipped. After the rewrite, the reported mtime must be newer.

The fake-bridge `openusd_write_message` smoke checks process default set/clear,
empty-message suppression, capture at asset open despite later default changes,
both Replace and Update (including their preconditions), and a two-layer
`UsdStage::Save`. Separate worker storages and bridges prove thread-scoped
isolation, nested restoration, and fallback to the process default.
Trace assertions check absent-message detail and UTF-8 byte length while
rejecting message text in every trace field.

With the Python bootstrap enabled, `python_write_message` drives the public
Python setters through ctypes and the real bootstrap into `SdfLayer::Save`.
A writable fake bridge checks exact UTF-8 text, clearing, and empty-string
clearing without an installed wheel or provider plugins. The separate
`python_api` suite remains SDK-free.

`python_front` checks ELF, PE and Mach-O identities, build selection, flavour discovery,
and the process-wide initialization and shutdown lifecycle. A stub core
exercises native error propagation and exported stack ownership. The
`wheel-build` workflow checks the built front wheel's tag and METADATA and
verifies module ownership across the front and Kit wheels.

`python_front_rc8_contract` adds actual ctypes calls into a test-only shared-library
fixture compiled against the frozen rc8 header, independent of the live header,
to keep newer 0.2 fronts compatible
with the oldest supported native client contract. It covers old flavour and
schema-1 receipt selection, API mismatch before export, UTF-8, both ownership
failure paths and shutdown with live leases. Separate C99/C++ compile-only
producer guards freeze the four signatures and status values. In the other
direction, the SDK-backed `c_api_*` tests use the frozen rc8 header to call
today's native producer, preserving the baseline semantics rather than moving
the client with the implementation. The SDK-free checks do not stand in for
native host/OpenUSD and ovstorage ABI qualification. Build
just `ovstorage_usd_resolver_rc8_core_fixture` and
`ovstorage_usd_resolver_wrong_api_core_fixture`, then run
`ctest --test-dir build -R 'python_front' --output-on-failure` for this boundary.

On Linux with ovstorage C sources and the OpenUSD plugin enabled,
`ovstorage_write_message` sends exact, absent, and empty messages through the
concrete bridge and real ovstorage stack. It verifies valid UTF-8 is preserved
and embedded NUL or malformed UTF-8 is dropped while object bytes are written.
A passthrough recording layer checks
the message at the provider write boundary. The `file` backend drops checkpoint
messages, so the recording layer, rather than persisted `x_ov_message`
metadata, is the oracle. With provider plugins available,
`openusd_write_message_ovstorage` additionally saves an `SdfLayer` through an
`alias` route to the `file` root, verifying the host message and its absence
after clearing. These deterministic tests do not qualify a versioning backend
or checkpoint history behavior.

The live HTTP/S3/Hugging Face, default-context, write-reopen, and two-storage
smokes load provider plugins from an explicitly trusted directory, pin them
for each bridge lifetime, and apply scene-signature floors. The Hugging Face
smoke fixes the public repository and immutable revision in source, requires
known composed layers, and checks that resolver-visible identifiers stay
`hf://`. The credentialed live-write smoke requires an explicitly selected
disposable S3 object, proves that the route advertises write support, performs
the provider PUT, and reopens the authored stage through OpenUSD. Multi-storage
stage opens pass their resolver context explicitly so dependency composition
remains attached to the intended storage.
The 0.1 native-S3 read/composition qualification runs against AWS S3. MinIO,
Cloudflare R2, Backblaze B2, and custom-endpoint runs are optional ovstorage
provider-compatibility investigations; a targeted write-path check does not
qualify a provider for complete stage composition. Endpoint, profile, and
credential configuration remains owned by the test host and ovstorage.
Checked-in CI keeps the fake bridge as its deterministic baseline. The internal
`release-candidate` workflow calls the `wheel-build` full-stack matrix at the
exact candidate source SHA on Linux x86_64, Linux aarch64, and Windows x86_64.
It builds against released ovstorage v0.3.0 (C API source at the released tag
plus the provider bundle from the released package) and each platform's pinned
Kit OpenUSD SDK. CTest runs with JUnit output; per-platform provider evidence
records the source and dependency SHAs, compiler identity, pinned SDK receipt,
provider inventory, and every test outcome. The original per-platform JUnit
reports are retained with the candidate artifacts and checked against those
records' hashes and parsed outcomes during manifest verification.
For candidate-mode dependencies, provider evidence also records
`ovstorage.provider_wheel_sha256`, read from pip's `direct_url.json` for the
installed ovstorage wheel. Both the recorder and the manifest tools compare
that hash with the platform's SHA-256 in the candidate checkout's
`tools/release/ovstage_pins.json`. A missing or mismatched hash never qualifies
the candidate.

All eight deterministic tests below must be present and passed on every
platform; skipped or not-run results count as missing passing evidence.
Each name has the `ovstorage_usd_resolver.` prefix:

- `openusd_plugin_registration`;
- `stack_config_bridge`;
- `huggingface_stack_config`;
- `host_s3_routed_stack`;
- `cli_stack_config_doctor`, covering CLI doctor, materialize, and trace;
- `embed_example`, covering the public embedding consumer;
- `openusd_ovstorage_bridge_http`;
- `openusd_ovstorage_bridge_usdz`.

Candidate dispatches enable `live_gates` in the called workflow: Linux x86_64
must pass `live_s3_stage` against the anonymous public AWS Robot fixture and
`live_hf_stage` against the pinned Hugging Face repository revision. These
selected read gates are not enabled on the other two platforms. The other live
smokes (`live_http_stage`, `live_default_context_stage`, and
`live_isolation_two_storages`) remain optional and are recorded as skipped
when unconfigured. The CI `live_write_stage` also remains unconfigured; its
separate release decision requires an operator-attested passing report for the
exact candidate and released dependency commits, or an explicit waiver request
with a reason and actor. The manual receipt includes its original JUnit, whose
hash and outcome are checked; this does not authenticate local execution.
Approval of a `release-finalize` run, its one `approve` job in the
`release-approval` environment, authorizes either decision before final
publication; the run's `candidate` job shows the decision to the approver. A
skipped smoke is never passing live evidence.

The `bind-evidence` job verifies the wheel/provider evidence and write-gate
decision, then binds the evidence by SHA-256 in the candidate manifest.
`publish-candidate` depends on that job and re-verifies the manifests before
publishing the private candidate. This does not authorize public resolver
wheel publication.

Materialization tests should cover (the resolver holds no byte cache, so
these exercise the lease-based `MaterializedAsset` contract against a
fake bridge):

- bridge-native materialization when the concrete bridge supports it;
- coherent bridge-native metadata from the same local delegate that owns the
  materialized bytes, with no post-materialization stat;
- whole-object read fallback when native materialization is unsupported
  (concrete ovstorage bridge falls back to a `TempFileLease` when the
  Layer surface reports `Unsupported` for `read_local_file`);
- lease lifetime — the returned local path stays valid until the
  `MaterializedAsset` drops, at which point the bridge-supplied
  deleter runs and the file goes away;
- concurrent-read-vs-write invariance — a held lease's bytes must
  survive a subsequent write to the same URL;
- concurrent same-URL materialize — parallel `materialize` calls
  return independent leases pointing at distinct temp paths, with no
  resolver-side global mutex;
- storage contract enforcement — a bridge that returns
  `status.ok() == true` with an empty local path or a null lease is
  converted to `BackendError`;
- storage error propagation.

Writable-update tests should also prove that an If-Match-capable route refuses
to open for `Update` when coherent materialization metadata has no ETag or an
empty ETag, while the same materialization remains valid for read-only callers.
A route without If-Match support uses overwrite even with an ETag, regardless of
aggregate bridge capabilities. The same per-route rule applies to a missing
target: only a route whose `canWriteNoOverwriteRoute` answers true admits the
`Update`, every other route is refused at open with no write, and the test
fake keeps the aggregate `canWriteNoOverwrite` bit advertised while the route
withdraws it. Refused conditional writes must not
retry as overwrite. The SDK-backed writable-asset smoke covers this
capability/validator matrix, untouched-byte preservation, and single-attempt
close behavior, and the SDK-backed `address_root_discovery` smoke checks the
per-route write, If-Match, and create-only answers on file, HTTP, unrouted,
and empty-root bridges.

The SDK-backed `address_root_discovery` smoke checks native range capability
and metadata on stat, full read, range read, and materialize, plus empty roots,
unrouted identifiers, and multiple file roots. Its optional HTTP leg checks
native range reporting when the provider plugin is available. Its source guard
also rejects provider-kind checks in the bridge.

The `range_read_strategy` smoke uses a plugin-ABI strategy-override passthrough
fixture around real file roots to report native, cached-read-through,
materialize-only, and unsupported strategies in one heterogeneous stack. It
also checks all-unsupported and all-materialize-only stacks: successful full
reads do not imply range support. The fixture changes reported metadata only;
the underlying file backend would still serve ranges, so the smoke also asserts
that the bridge refuses a range read on an `Unavailable` route with
`Unsupported` before dispatch. The no-SDK `storage_bridge` fake covers the
contract at the interface level. This smoke is gated on
`OVS_OVSTORAGE_C_SOURCE_DIR` with no `OVS_OVSTORAGE_LIBRARY`, since it uses the
passthrough vtable from the C runtime compiled into the bridge; it needs neither
OpenUSD nor provider plugins.

## Package and USDZ Tests

USDZ is in 0.1 scope. Tests include:

- a small synthetic USDZ fixture; covered by the generated OpenUSD package
  smoke;
- a package with an inner layer reference; covered by the generated OpenUSD
  package smoke;
- a package-internal layer with an absolute reference under a second routed
  scheme; covered by the deterministic `cross_scheme_usdz` smoke, which pins
  the exact composed prim, used-layer, and successful-open sets;
- a package with an internal non-layer asset such as a texture; covered by the
  generated OpenUSD package smoke;
- a package path with SDF format arguments;
- an error case for a missing inner asset; covered by the generated OpenUSD
  package smoke;
- a materialization cleanup check.

Public sample content stays optional in ordinary CI. Candidate qualification
requires only the selected live read fixtures described above.

## Integration Tests

Required integration tests should run without credentials:

- local composed USD through the normal resolver path;
- HTTP fixture through a local HTTP server;
- fake ovstorage-backed remote object fixture;
- real ovstorage `file://` bridge fixture when an ovstorage SDK/dist is
  available;
- real ovstorage `http://` OpenUSD fixture against two local loopback servers
  when both OpenUSD and ovstorage SDKs are available, including relative
  sublayer, cross-root reference and payload arcs, and a missing-route control;
- real ovstorage Hugging Face StackConfig construction and native `hf://`
  route ownership without provider IO when the plugin artifacts are available;
- cross-scheme USDZ composition through deterministic fixtures.

Outside candidate qualification, optional integration tests may cover:

- public S3 sample assets through
  `OVS_USD_RESOLVER_LIVE_HTTP_STAGE_URL`;
- live AWS S3 native `s3://` stage composition through
  `OVS_USD_RESOLVER_LIVE_S3_STAGE_URL`, with optional HTTPS dependency roots
  supplied through `OVS_USD_RESOLVER_LIVE_S3_HTTP_ROOTS`;
- non-AWS S3-compatible provider investigations using the same smoke harness,
  reported separately from the resolver 0.1 compatibility claim;
- pinned public NVIDIA Hugging Face USD composition through native `hf://`
  when `OVS_USD_RESOLVER_RUN_LIVE_HF=1`;
- additional configured providers when their ovstorage plugins are available;
- OpenUSD application integration.

## CI Matrix

The checked-in `.github/workflows/ci.yml` runs no-SDK Release builds and CTest
on Linux x86_64, Linux aarch64, Windows x86_64, and macOS arm64. Platform jobs have
stable explicit IDs; Windows uses MSVC with Ninja so plugin metadata and executable
paths use the same single-configuration layout as the other platforms.
On Windows the CLI and unit tests link against the core import library.
The `dumpbin` check compares the core DLL's complete export table with its
inventory. Builds with the ovstorage bridge also check the plugin's
`ovstorage_*` exports.

These jobs test the core, CLI and SDK-layout fixtures. They do not qualify the
concrete bridge, an OpenUSD binary ABI, providers, or a wheel on those platforms.
Maintainer source validation exports and audits the exact projected archive and
builds that projection both without SDKs and against the pinned OpenUSD SDK.
The maintainer `wheel-build` workflow builds the concrete combined stack and runs deterministic
provider-backed tests on all three binary targets, recording JUnit-derived
provider evidence on every run. It also installs the prepared
wheel with normal pip dependency resolution and tests outside the source tree.
The public ovstorage v0.3.0 tag and package are prerequisites; a skipped or
unavailable dependency is not qualification. A pre-release ovstorage pin
instead builds the C API and the provider wheel from one exact unreleased
commit. It runs the same tests, but installs the resolver wheel without
dependency resolution because its declared ovstorage range names releases
only. Such a run is provisional and never qualifies a release. Candidate calls additionally require
the selected live read gates on Linux x86_64 and bind their outcomes, all three
platform records, and the explicit write-gate decision to the candidate manifest.

The installed-wheel lifecycle tests in `tests/python/test_shared_stack.py`
qualify against `ovstorage==0.3.0`. Their bounded release check enters the
producer's extension through its private, unconditionally exported Python
probe `ovstorage.ovstorage._live_export_count()` before collecting garbage.
Entering that extension with the GIL held drains PyO3's deferred decref pool;
`gc.collect()` alone cannot release a build-delivery worker's queued reference.
The probe belongs to ovstorage, not the resolver's native export inventories.
An ovstorage upgrade must verify both the probe's availability and this PyO3
behavior. The gated build-delivery test asserts that the caller-loop gate ran;
the held-export control ensures the release check still detects a real leak.

`ci.yml` is the only resolver workflow included in the public source. The maintainer
`release-shape`, `sdk-plugin` and `wheel-build` workflows and their artifacts
are not shipped there. Consumers reproduce the applicable
[source/provider tests](building.md#build-and-test) locally; those three
workflow names are maintainer context, not public commands or evidence links.
The `sdk-plugin` fixtures alone do not qualify matched providers.

The maintainer `release-shape` workflow validates the source export. Wheel-build retains
useful package-content, runtime and installed-consumer tests. Its Kit-flavour
wheels are test artifacts and are not published. A final 0.2 release publishes
only the approved candidate's pure-Python front wheel to pypi.org and the
internal index, unchanged. Candidates also publish a separate `X.Y.ZrcN`
index copy. Release-tool tests enforce the metadata-only delta and ovstorage
RC requirement, and use a loopback simple index to install the latest eligible
front and its dependency with pip and uv, without `--pre`. Before
publication, the release tooling verifies the wheel's digest, checks that member
names are safe and unique, matches `RECORD` against every member and checks the
`METADATA` requirements for the release line.
Wheel-build's `front` job builds the front wheel twice with
`SOURCE_DATE_EPOCH` set to the commit's time and fails unless the two files
are byte-identical, then runs that check on the wheel and prints its digest.
A final is refused if the candidate lists a flavour wheel or the front wheel
declares any extra. The release tooling's unit tests cover wheel validation with a
tampered member, a tampered `RECORD`, wrong `METADATA` requirements and a
`runtime_files` digest mismatch; they drive the candidate read-back against a
local HTTP stub, asserting the destination paths and that a digest mismatch
fails; and they assert that the publication workflow runs only from `main` on
an explicit candidate run and uploads nothing in its listing and dry-run
modes. Local native installation requires its own consumer and
runtime-closure evidence.

## Shipping criteria

Do not consider the resolver ready to ship until:

- a clean checkout builds the plugin;
- the projected public source builds against the pinned OpenUSD SDK and the
  exact selected ovstorage release;
- a clean checkout runs required tests without private infrastructure;
- an agent can run the same tests from `AGENTS.md`;
- an agent can run `doctor` and get actionable setup output;
- local USD behavior is proven to work without ovstorage;
- remote USD behavior is proven to require and use ovstorage;
- package/USDZ behavior is covered;
- the native AWS S3 and pinned native Hugging Face composition gates pass;
- the exported tree passes its public-content audit;
- failures are clear enough to route to the right component owner.

The no-SDK `platform` test exercises exclusive temporary-file creation, binary
bytes, Unicode parent paths, collision preservation, concurrent leases and
cleanup, plus native provider filename recognition. POSIX additionally checks
owner-only permissions and rejection of pre-existing symlinks. These helper
tests do not replace SDK-backed materialization or provider-load tests.

The `sdk-plugin` workflow builds and tests the pinned Kit USD plugin on Linux
x86_64, Linux aarch64, and Windows x86_64 with the fixed remote profile. This suite
exercises OpenUSD against deterministic bridge fixtures. Concrete ovstorage provider qualification needs
the additional SDK-backed bridge tests and a matching provider bundle.
Windows uses CMake 3.22+ for test DLL search paths and the SDK's separate `bin`
and `lib` directories. Only Release SDK binaries are pinned.

The Linux ARM SDK also names the X11/SM/ICE/Xext development linker interfaces;
install `libsm-dev libice-dev libx11-dev libxext-dev` alongside OpenGL on Ubuntu.
The `support_platform` no-SDK test launches a child with spaces, quotes, empty
arguments and shell metacharacters, verifies its exit status and captured output,
and sends a real request to the loopback HTTP fixture. SDK-backed CLI/example
smokes use the same direct subprocess helper; no shell quoting is involved.

The `ovstorage_usd_resolver.fake_lease` no-SDK test launches concurrent child
processes through the real subprocess helper to create leases through the shared
fake lease helper. It checks that lease paths are distinct across processes,
preserve their format-dispatch suffix, never disturb a lease held by another
process, and leave no files behind. Fakes create leases exclusively through the
same `detail::TemporaryFile` helper as the concrete bridge.

Windows concrete-provider fixtures create symbolic links, including a dangling
non-provider library entry. Local Windows runs require Developer Mode or the
Create symbolic links privilege (hosted CI supplies it). The POSIX subprocess
helper relies on the enclosing CTest timeout; invoke these smokes through CTest
when a child may hang. The Windows helper also terminates a child after 60 s.
