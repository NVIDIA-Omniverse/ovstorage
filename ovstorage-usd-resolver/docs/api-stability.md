# API Stability

Version 0.2 is a source-consumed preview: the native resolver is built from
source, and the final release publishes only the pure-Python front wheel
([Python wheels](python-wheels.md)). It gives applications a supported way to
build and evaluate the resolver, but it does not freeze the C++ source or
binary interface before the project has real downstream integration history.

## Compatibility Commitments

| Surface | Version 0.2 commitment |
| --- | --- |
| Public C++ headers | Preview. Declarations, types, and ownership shapes may change in a later 0.x release. Source compatibility is not guaranteed unless a later release says otherwise. |
| C++ binary ABI | Not supported. Consumers compile the resolver against an ovstorage library of at least 0.4.0 (this revision is built and qualified against the 0.5 line) and the exact OpenUSD SDK used by their host, within the current [Kit 25.11 nopy monolithic SDK restrictions](building.md#select-the-host-sdk). |
| OpenUSD plugin binary | Bound to the OpenUSD distribution used to build it. `PXR_VERSION` equality alone does not establish ABI compatibility. |
| Installed package | Build locally from source. The opt-in native CMake install/export surface is preview and exact-version-only; see [native installation](native-package.md). No native resolver wheels are distributed; the pure-Python front wheel is described in [Python wheels](python-wheels.md). Local packaging does not establish a native archive or Conan publication commitment. |
| CLI JSON | `schema_version: "1"`, required envelope fields, documented error codes/categories, and exit-code meanings are unchanged from 0.1 and stable within the `0.2.x` line. Compatible fields may be added. |
| Human-readable CLI text | Diagnostic preview output. Do not parse it as a stable interface. |
| Resolver trace vocabulary | Diagnostic preview data. Event names and payload detail are not stable unless a later policy explicitly promotes an event family. Trace identifiers and URI-shaped message tokens are credential-redacted before callbacks. |
| Resolver registration | The plugin registers only `OvStorageUsdPrimaryResolver`. The URI scheme build option and the former URI resolver type-name constant were removed. Hosts select `kPrimaryResolverTypeName`. `verifyResolverDispatch()` returns `Unavailable` if OpenUSD selected another primary. `registerResolverPlugin` and `verifyResolverDispatch` no longer return `Conflict`. |

An incompatible CLI JSON change does not land silently in `0.2.x`. It requires
a later minor release and either a new schema version or a documented
transition that lets existing consumers continue to distinguish the old
shape. The complete version-1 error contract is in
[the CLI reference](cli-reference.md#stable-error-contract).

The preview C++ posture does not make behavior changes invisible. Changes to
public declarations or ownership rules are called out in `CHANGELOG.md`, and
source consumers should review those notes before moving between revisions.

## Python front/native contract

The `ovstorage-usd-resolver` pure-Python front is not the flavour-specific Kit
Python bootstrap. Front versions `>=0.2.0rc8,<0.3` retain compatibility with
resolver native builds from `0.2.0-rc.8` through the 0.2 line, independently of
which is newer. Their client boundary is the four original public C functions in
`ovstorage_usd_resolver.h`, API version 1, schema-1 build selection by
`openusd.build_id`, and the two-method flavour protocol documented in
[Python wheels](python-wheels.md#frontnative-compatibility).

Within this line, preserve function signatures, status values, handle
ownership, initialization/shutdown semantics, the runtime layout and the
baseline flavour/receipt fields. Do not add a mandatory native entry point or
field to a newer front without an optional fallback for the baseline. The SDK-free `python_front_rc8_contract` regression calls the front against a
test-only shared-library fixture (`tests/capi/rc8_core_fixture.cpp`) compiled
against the frozen rc8 header (`tests/capi/rc8.h`), not a published rc8 or rc9
native binary, and separate C99/C++ producer compile checks guard the current
declarations directly against that same frozen header. SDK-backed `c_api_*` tests use the frozen rc8 header to
exercise today's producer's initialization, failure ownership and shutdown
semantics. This commitment does not freeze C++ interfaces, make OpenUSD builds
interchangeable, or waive the exported ovstorage stack's ABI check. Keep each
native core/plugin pair together. A breaking front-client change requires a
new minor line and an updated consumer requirement.

## Public Header Inventory

Every header under `include/ovstorage_usd_resolver/` is part of the preview
source API. The inventory describes the current source revision, including
`host.hpp` and `openusd_host.hpp`, which `CHANGELOG.md` lists under 0.1.0.
See `CHANGELOG.md` for additions and changes since the 0.1.0 preview candidate.

| Header | Consumer role |
| --- | --- |
| [`ovstorage_usd_resolver.h`](../include/ovstorage_usd_resolver/ovstorage_usd_resolver.h) | Attach an exported stack from C99. `OVSTORAGE_USD_RESOLVER_API_VERSION` (also `OVS_USD_RESOLVER_API_VERSION`) versions the C ABI (currently 1). The 1.x API grows only by appending. |
| [`export.hpp`](../include/ovstorage_usd_resolver/export.hpp) | Define explicit core/plugin export and import annotations and ELF/Mach-O type visibility. |
| `configuration.hpp` | Configure a resolver storage, provide a storage-bridge factory, receive diagnostic trace events, and install the process-wide `setBlockingWaitHook` that runs around blocking waits. |
| `identifier.hpp` | Apply the same URI, package, SDF-argument, normalization, provider-target, and diagnostic-redaction rules as the resolver. |
| `materialization_cache.hpp` | Own `MaterializedAsset` and `MaterializationResult` lease values returned by the storage. The resolver exposes no materialized-byte cache despite the filename. |
| `storage.hpp` | Create and call a context-local `ResolverStorage` for stat (including `ResolverStorage::stat(identifier, fields)` with a `StorageStatFields` mask), stat within a cache scope (`createStatScope`, `statInScope`), existence checks (`resolveExistence`, with `CachedAbsence` choosing whether a kept missing answer may answer), materialize, write, capability (including per-route range-read mode), address-root refresh, and trace operations, and explicit `close()`. |
| `storage_bridge.hpp` | Implement or consume the resolver-facing storage abstraction, status vocabulary (including `StorageErrorCode::Cancelled`), cancellation through `StorageBridge::cancelPending()`, metadata (including range-read mode), field selection through `StorageBridge::statFields` and the `StorageStatFields` mask, per-route range-read queries, address-root listing, leases, and whole-object writes, including `StorageWriteRequest::message` for an optional checkpoint message. |
| `ovstorage_stack_bridge.hpp` | Construct the optional concrete ovstorage adapter from an `ovstorage_cxx17::Stack` or ovstorage StackConfig in a source build. The SDK-on shape depends on `ovstorage_cxx17.hpp`. |
| `openusd_context.hpp` | Bind a storage into OpenUSD resolver contexts; `setDefaultSearchPath` and `getDefaultSearchPath` manage host-supplied, runtime-updatable search directories for bare asset names (local directories, and remote search roots that the chained primary type searches through the serving storage), preserving `PXR_AR_DEFAULT_SEARCH_PATH`. `setDefaultWriteMessage` / `clearDefaultWriteMessage` manage the process default checkpoint message; `ScopedWriteMessage` overrides it on the current thread, with capture when each asset opens for write. It is available only in an OpenUSD plugin build and inherits that SDK's ABI constraint. |
| `host.hpp` | Adopt a host's exported `OvStoragePlugin_LayerHandle` through `createStorageForSharedStack` in `ovstorage::usd_resolver_openusd`. The host needs C++17 and the `ovstorage.h` matching its C sources. Only a source build linking the static host target can pass a same-copy `ovstorage_layer_handle_t*` to `createStorageForStack`. |
| `openusd_host.hpp` | Register the resolver plugin before first OpenUSD use and verify that OpenUSD selected the chained primary, make a storage's `ArResolverContext`, choose the chained primary type's downstream, handle expected misses with `resolveForExistenceCheck` or `ExpectedMissScope`, and tell OpenUSD when a storage's address roots changed (`refreshAddressRoots`). Available only in an OpenUSD plugin build. |

No header in this inventory is classified as implementation-only. Some types
are primarily adapter or extension seams rather than the shortest consumer
path, but source hosts and test doubles legitimately use them. Their presence
in the table is not a promise that their current signatures survive future
0.x releases.

`ResolverStorage::close()` is idempotent and thread-safe. The first caller
marks the storage closed and calls `StorageBridge::cancelPending()`. The
concrete ovstorage bridge cancels calls still waiting on the stack, which
end with `StorageErrorCode::Cancelled`. The default hook does nothing.
All callers return once in-flight bridge calls have ended and the storage
has released the bridge and retained factory captures, even when
`OpenUsdResolverContext` copies retain the storage. Later storage operations
return `Unavailable` / `storage closed`, and capability queries report none.
`isClosed()` reports closure. Close returns the number of live
`MaterializedAsset` leases without waiting for them; release stages and leases
before unloading provider plugins or the exporting C-runtime copy. Do not call
close from this storage's trace sink or inside its bridge calls. A storage that
is never closed retains the existing lifetime behavior.

Close retains `ResolverOptions::traceSink`; failed operations through surviving
contexts still invoke it, and it and its captures are destroyed with the last
storage reference. Hosts must keep the sink's code, captured resources, and any
module needed to invoke or destroy it alive until then. Closing a process
default retires it lazily: the slot retains the storage and trace sink until
the next `getDefaultResolverStorage()` lookup, explicit replacement/clearing,
or process exit. Releasing the stack does not release these callbacks.

The concrete bridge uses the header-only `ovstorage_cxx17.hpp` wrapper from
the ovstorage library 0.4.0 development SDK. Library versions differ from
public repository tags; see [SDK availability](compatibility-matrix.md#ovstorage-version-and-api-floor).
`OvStorageBridgeOptions::layerHandle` is now
`std::optional<ovstorage_cxx17::Stack>`, a preview source API change from
`ovstorage::LayerHandle`. Hosts pass a Stack obtained from `StackBuilder::build()`,
`Stack::build()`, `Stack::adopt()` or `Stack::retain()`. An engaged optional
containing an empty Stack still returns `InvalidArgument`; an unset optional
selects the StackConfig path. `ovStorageBridgeFactory` remains single-shot.

## Native export surface

All resolver targets build with hidden ELF/Mach-O visibility and hidden inlines.
GCC C++ builds also use `-fno-gnu-unique`. Explicit annotations in
[`export.hpp`](../include/ovstorage_usd_resolver/export.hpp) select the native
entry points; Linux version scripts
[`src/resolver_exports.map`](../src/resolver_exports.map) and
[`src/python/bootstrap.map`](../src/python/bootstrap.map) localize remaining
implementation symbols. On Linux, the core/plugin script lists individual
entry points and type metadata, so an annotation alone cannot export an
unlisted name. Windows import libraries contain only annotated exports, with
no `WINDOWS_EXPORT_ALL_SYMBOLS` blanket export.

- The core exports `ovstorage_usd_resolver_initialize`, `ovstorage_usd_resolver_shutdown`,
  `ovstorage_usd_resolver_get_api_version` and `ovstorage_usd_resolver_get_last_error`.
  The original queries `ovstorage_usd_resolver_api_version` and
  `ovstorage_usd_resolver_last_error` remain exported for API 1 clients.
  The `OVSTORAGE_USD_RESOLVER_*` status names alias the original
  `OVS_USD_RESOLVER_*` values. The core also exports the non-inline C++ entry points of
  `identifier.hpp`, `storage_bridge.hpp`, `materialization_cache.hpp`,
  `configuration.hpp`, and `storage.hpp`, plus the bridge type visibility
  needed for cross-library RTTI and vtables.
- The OpenUSD plugin exports both `setDefaultResolverStorage` overloads,
  `getDefaultResolverStorage`, `getDefaultResolverStorageScope`,
  `setDefaultSearchPath`, `getDefaultSearchPath`, `setDefaultWriteMessage`,
  `clearDefaultWriteMessage`, and the `ScopedWriteMessage` constructor and
  destructor from `openusd_context.hpp`, plus both `setPrimaryDownstreamResolver`
  overloads, `setPrimaryNetworkShareAccess`, `setPrimaryLocalFormRouting`,
  `refreshAddressRoots`, `resolveForExistenceCheck`, and the
  `ExpectedMissScope` constructor and destructor from
  `openusd_host.hpp` (the rest of that header is inline). When built with the
  ovstorage bridge, the plugin also exports `createStorageForSharedStack`
  from `host.hpp`. It gives
  `OpenUsdResolverContext` RTTI default visibility. The exported
  `OvstorageWritableAsset` methods and type metadata support existing smoke
  tests; these hooks in `src/openusd/writable_asset.hpp` remain
  implementation-only, not public consumer API.
- The Python bootstrap exports the private `ovs_python_*` ABI, versioned as a
  unit with the Python package. In builds with the ovstorage bridge, the OpenUSD
  plugin exports `ovstorage_usd_resolver_openusd_entry`. Its internal versioned
  table supplies installation and shutdown to the core and gives the same-build
  bootstrap access to bridge construction and stack adoption.
- Source builds also provide two static targets. `ovstorage::usd_resolver_ovstorage_bridge`
  supplies both `createOvStorageBridge` overloads and `ovStorageBridgeFactory`.
  `ovstorage::usd_resolver_host` supplies `createStorageForSharedStack` and is
  the only target that provides `createStorageForStack` for same-copy adoption.
  Neither static target ships in any resolver package.

On Linux, CTest tests `ovstorage_usd_resolver.exported_symbols_core`,
`ovstorage_usd_resolver.exported_symbols_openusd`, and
`ovstorage_usd_resolver.exported_symbols_python` compare each available shared
library's dynamic symbol table against its inventory in
[`tests/exports/`](../tests/exports/), and reject GNU-unique symbols. They are
registered when `CMAKE_NM` and the corresponding targets are available. The
inventories include optional RTTI/vtable patterns where emission varies;
the plugin's `OpenUsdResolverContext` RTTI entries are required.

On Windows x64, `core_ovstorage_exports` compares every core DLL export
reported by `dumpbin` against the C and C++ names in the
[Windows core inventory](../tests/exports/ovstorage_usd_resolver_core_windows.txt).

Exporting a symbol does not promote its stability: public exports remain
preview API with no C++ ABI guarantee in 0.1, and private exports remain
implementation details. macOS remains a source portability target, without a
qualified binary SDK; hidden visibility does not expand that scope.

## Internal Surface

Files outside the public include directory are not C++ API merely because they
are present in the source archive. In particular:

- `src/file_root.hpp` and `src/openusd/writable_asset.hpp` are implementation
  headers;
- the configured `ovstorage_usd_resolver/build_config.hpp` is generated for
  this build and is not a consumer contract;
- test-support headers, examples, CMake internals, and plugin metadata
  templates are validation or integration material, not library API.

Consumers should include only headers from the inventory above. The optional local Python package does not establish a stable native C++ package ABI.

## Review Rule

Any pull request that changes a public header, a documented build contract, or
an agent-facing CLI contract must:

1. describe the consumer-visible effect in `CHANGELOG.md`;
2. update this document when the compatibility posture or public inventory
   changes;
3. update focused tests and the relevant reference documentation; and
4. verify the prospective public source projection rather than only the
   internal repository tree.

Release review compares the public headers and CLI contract against the
selected candidate commit. A release can still be rejected when a
preview API change is undocumented or when the public documentation implies a
stronger source, ABI, or packaging guarantee than this policy provides.

The Python `Storage`, scoped binding, registration, and CLI locator are preview
0.1 APIs. `Storage.from_stack`, `set_default_storage`,
`clear_default_storage`, `set_write_message`, `clear_write_message`, and
`Storage.release_stack()` are preview APIs added
after 0.1.0.
`from_stack` adopts the application's exported ovstorage stack
without building a second stack. Unless explicitly released as described below,
keep the interpreter, exported stack, and any
`OwnedLoop` alive until the storage and all capturing bindings, contexts, leases,
and process defaults are released. The Python host pins loaded provider plugins
for the process lifetime, so unlike the C runtime there is no application-held
plugin handle. Python `Storage.close()` cancels pending ovstorage operations,
drains in-flight bridge calls and releases the stack before releasing the Python
owner. Later opens through surviving contexts fail closed. If the storage is
the process default, the next lookup retires it. `Storage.release_stack()`
performs the same native shutdown while keeping the owner. It returns the
number of still-live materialization leases. Neither method waits for bindings,
contexts or leases. Once that count is zero, the host may tear down its stack
and `OwnedLoop` even if captured contexts survive. Clearing the default alone
does not revoke captured contexts. Synchronize default
changes with OpenUSD work. `set_default_storage(storage)` installs the
process default and serves all unbound calls — reads and writes — with no
scope argument; the scope overload and the `DefaultStorageScope` enum are
deprecated (the argument is ignored, legacy values 0/1/2 are equivalent).
A bound `Storage.bind()` always wins. The C++ one-argument
`setDefaultResolverStorage(storage)` has the same single serving behavior.

### Default-storage compatibility

`DefaultStorageScope`, the explicit-scope C++ setter and Python
`set_default_storage(storage, scope=...)` (positional scope included), and the
bootstrap's scope parameter are deprecated for removal in **2.0.0**. Scope
values are accepted but ignored. Explicit-scope registration emits one native
OpenUSD `TF_WARN` per process, shared across C++, Python and direct bootstrap
calls. Omitting the scope and clearing the default do not emit that warning.
Python does not emit a second `warnings.warn` notification. The C++ scope
declarations carry no `[[deprecated]]` attribute, so hosts that compile with
warnings as errors (Kit) keep building while they still pass a scope; the
run-time warning is the deprecation notice.

The deprecated C++ `getDefaultResolverStorageScope()` also remains until
2.0.0. It reports `ContextsAndUnboundCalls` with a live default and
`ContextsOnly` with none, not the last supplied value. Use
`getDefaultResolverStorage()` to query presence. A bound context, even null
or read-only, still wins. Hosts requiring explicit binding for remote work
leave the process default unset instead of choosing a scope.

The ctypes C entrypoints are private implementation details at **ABI 10**,
versioned as a unit with the Python package. ABI 10 adds
`ovs_python_set_default_storage_unscoped` for canonical registration/clearing;
the old `ovs_python_set_default_storage` entry point is retained as the
ignored-scope compatibility path. The bootstrap exports only `ovs_python_*`
symbols. See [Python configuration](python-wheels.md#python-configuration)
for adoption and process-default examples. The checked `createOvStorageBridge(options,
status)` overload exposes eager setup diagnostics without changing the existing
factory overload or its deferred-error behavior.

The optional locally built wheel distribution name is flavour-specific (`ovstorage-usd-resolver-kit-25-11`).
`Storage` accepts `usd_sdk_root` for early exact-SDK validation and registration;
reusing the same selected SDK is permitted, replacing a loaded SDK is not.
