# Changelog

All notable changes to `ovstorage-usd-resolver` are documented in this
file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project intends to adhere to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) once a
first tagged release ships.

## [Unreleased]

## [0.2.0] - 2026-12-17

Second preview release, built and qualified against ovstorage 0.5 (plugin
ABI 30). The main changes since 0.1.0:

- One resolver type, `OvStorageUsdPrimaryResolver`, is now OpenUSD's primary
  resolver. It serves identifiers of any scheme that a live ovstorage route
  claims, handles local paths as `ArDefaultResolver` does and passes
  everything else to a downstream resolver the host can choose. The 0.1
  scheme-registered `OvStorageUsdResolver` type is removed.
- Hosts attach the resolver to their own ovstorage stack with one call, from
  C (`ovstorage_usd_resolver_initialize`) or Python
  (`ovstorage_usd_resolver.initialize(stack)`), before the first stage opens.
- The host-facing "runtime" object is renamed "storage" in C++ and Python,
  with no aliases.
- The release ships prebuilt native packages for NVIDIA Omniverse Kit's OpenUSD
  and the monolithic `ov` OpenUSD build, plus the `ovstorage-usd-resolver`
  Python front wheel. ovstage-usd 1.0 bundles the resolver build for its OpenUSD
  and registers the `ovstage` flavour.

### Upgrading from 0.1

- Rename the runtime API to storage (see the table under Changed). The
  rename breaks source and binary compatibility; there are no aliases.
- Select the primary resolver before OpenUSD's first `ArGetResolver()`:
  call `ovstorage_usd_resolver_initialize` or Python `initialize(stack)`, or
  register the plugin and call
  `ArSetPreferredResolver(kPrimaryResolverTypeName)`. A host that relied on
  the `s3`, `http`, `https` and `hf` URI-scheme registration gets no
  resolver for those schemes until it does. To keep an existing host
  resolver, select it as the downstream with
  `setPrimaryDownstreamResolver`.
- `kResolverTypeName` and the `OVS_USD_RESOLVER_URI_SCHEMES` CMake option are
  removed; use `kPrimaryResolverTypeName`.
- The process default storage now serves every call made with no ovstorage
  context bound, reads and writes alike. 0.1's one-argument default served
  bound contexts only.
- Rebuild `StorageBridge` implementations: the class gains virtual methods
  and makes no C++ ABI promise.
- Build against ovstorage 0.5. The bridge needs the C++17
  `ovstorage_cxx17.hpp` wrapper and the plugin ABI 30 field requests;
  `OvStorageBridgeOptions::layerHandle` now takes an
  `ovstorage_cxx17::Stack`.
- `ArAssetInfo.version` is the object's entity tag on every route, not the
  backend version ID.
- Native consumers link the shared libraries; packages ship no static
  libraries (see Removed).

### Added

#### Primary resolver

- `OvStorageUsdPrimaryResolver` serves an identifier of any scheme when a
  live route of the serving storage claims the identifier or its outer
  package path. Routes added after startup take effect at once. Relative
  paths join to routed anchors by RFC 3986; package members keep their inner
  identifiers byte for byte.
- Local paths (`/x`, `C:/x`, UNC paths and `file:` URLs) are handled by the
  primary resolver itself and keep the caller's spelling in identifiers and
  saved layers. Unrouted, they resolve to their native path and open and
  save through OpenUSD's filesystem assets, so `.usdc` stays memory-mapped
  and saves stay atomic. Resolution matches `ArDefaultResolver` for every
  local path form: folders, `./` and `../` names, search-path names,
  `CanWriteAssetToPath`, timestamps and asset info. On Windows an unrouted
  local path resolves with an upper-case drive letter, so `c:\x` and `C:\x`
  name one layer.
- `setPrimaryLocalFormRouting` (Python `set_local_form_routing`) chooses
  whether a route may claim local paths. The default, `KeepLocal`, keeps them
  on the local filesystem even when the stack has a `file:///` route;
  `Route` sends a claimed local path through ovstorage. A local `file:` URL
  that a route claims resolves to its native path, as the same file named
  by its native path does.
- `setPrimaryDownstreamResolver`, by `TfType` or registered type name,
  chooses the resolver that receives identifiers the primary does not serve.
  The default is `ArDefaultResolver`.
- `setPrimaryNetworkShareAccess` allows UNC paths on Windows. The default
  denies them at every entry point without touching the filesystem, because
  opening a share lets untrusted USD make Windows authenticate to the server
  it names. Linux and macOS always refuse them.
- Primary-resolver settings must be made before the first `ArGetResolver()`;
  a later call returns `Unavailable` and changes nothing.
- An unrouted `scheme://` anchor joins relative paths as a URL, never into
  the working directory. With `ArDefaultResolver` downstream, an unrouted
  remote URL is never opened or written: an `s3`, `http`, `https` or `hf` URL
  resolves to its normalized identifier, so the failed open reports the
  missing storage or route, while one whose scheme the storage disables,
  or one of any other remote scheme, resolves to nothing. An unrouted
  `file:` URL keeps the local-path rules above.
- Sdf variable-expression asset paths pass through identifier creation
  unchanged under every anchor.
- `docs/primary-resolver-host-guide.md` covers selection order, the
  downstream choice and the context-binding contract.

#### Host integration

- The C API adds `ovstorage_usd_resolver_get_api_version()` and
  `ovstorage_usd_resolver_get_last_error()`, plus `OVSTORAGE_USD_RESOLVER_*`
  aliases for the version and all ten status values. All original API 1
  exports and `OVS_USD_RESOLVER_*` names remain available.
- C99 `ovstorage_usd_resolver.h` in the OpenUSD-free core library:
  `ovstorage_usd_resolver_initialize` adopts an exported stack and makes the
  resolver OpenUSD's primary resolver before the first renderer or stage is
  created. It refuses a mismatched, duplicated or late OpenUSD with a
  distinct status and installs nothing unless every check passes. The header
  also declares the API version, shutdown (which reports live leases) and
  thread-local diagnostics.
- The Python front package `ovstorage_usd_resolver` exposes
  `initialize(stack)`, which selects the native flavour build matching the
  process's OpenUSD and binds the application's stack, plus `shutdown()`,
  `build_identity(path)` and `select_build(builds, openusd_library)`.
- `Storage.from_stack(stack, ...)` in Python and `createStorageForSharedStack`
  in C++ adopt the application's built stack without composing a second
  stack or loading providers. ABI mismatch errors name both versions.
- `setDefaultSearchPath` and `getDefaultSearchPath` (Python
  `set_default_search_path`) set ordered search directories for bare asset
  names at startup or at run time, alongside `PXR_AR_DEFAULT_SEARCH_PATH`.
  The setter may run while other threads resolve. An entry may also be a
  remote `scheme://authority/path` directory, searched in list order through
  the serving storage's routes; an unreachable root is skipped for five
  seconds.
- Under a local anchor (a native path or a `file:` URL, whether or not a
  route claims it) with `ArDefaultResolver` downstream, bare names
  (`@shared.usda@`, `@textures/a.png@`, `OmniPBR.mdl`) follow
  `ArDefaultResolver`'s look-here-first rule: joined when the asset exists
  next to the layer, otherwise left bare for the search path. Under a remote
  anchor names are joined to the anchor, so a remote layer's missing sublayer
  or texture keeps its remote identifier. The exception is an MDL module:
  under a routed remote anchor it follows the rule when the storage verifies
  existence (`resolveVerifiesExistence`), and under an unrouted remote anchor
  it stays bare, with no existence probe. Only `NotFound` counts as missing,
  so an outage keeps the join.
- Local UDIM tile-set patterns (`<UDIM>`, `<UVTILE0>`, `<UVTILE1>`, raw or
  percent-encoded) resolve when a tile from 1001 to 9999 exists.
- `refreshAddressRoots(storage)` re-lists a storage's address roots after
  the host changes its connections and sends `ArNotice::ResolverChanged` only
  when an added or removed root covers an address the storage was already
  asked about.
- `ResolverStorage::close()` and `isClosed()` release the storage's stack
  reference from any thread and return the live lease count. Python
  `Storage.release_stack()` exposes the same.
- `setDefaultWriteMessage`, `clearDefaultWriteMessage` and
  `ScopedWriteMessage` (Python `set_write_message`, `clear_write_message`)
  carry checkpoint messages to ovstorage writes. Each asset captures its
  message when it opens for write.
- `setBlockingWaitHook` runs host code around blocking storage waits. The
  Python package uses it to release the GIL, so a stack exported from Python
  can serve OpenUSD work on another thread.
- Python `Storage(..., trace_sink=callback)` delivers redacted trace events,
  including the cause of a failed open.
- `resolveForExistenceCheck` and `ExpectedMissScope` let a host look for an
  object it expects may be missing without a warning.

#### Storage and bridge

- `StorageBridge::checkWriteAccess` and `ResolverStorage::checkWriteAccess`
  report per-address write permission. `CanWriteAssetToPath` returns false
  with the denying address and reason when the route denies the write.
- `StorageRangeReadMode` and `rangeReadModeForRoute` report whether a route
  serves byte ranges natively, by synthesis or not at all. `doctor --uri`
  adds a `range_read` field.
- `StorageStatFields` and `ResolverStorage::stat(identifier, fields)` request
  only the metadata a caller reads, so a listing-backed `metadata_cache` in
  the host's stack can answer the stats behind a stage open.
- `routesIdentifier`, `listAddressRoots` and `statExistence` on
  `StorageBridge` and `ResolverStorage`.
- Inside an `ArResolverScopedCache`, `Resolve`, `GetAssetInfo` and
  `GetModificationTimestamp` share one stat per object, so opening and
  reloading a stage in one scope costs one stat per layer.
- A missing-target OpenUSD `Update` uses a create-only write when the route
  supports it and is refused at open, naming the route, when it does not.

#### Diagnostics

- A failed remote open posts one redacted OpenUSD diagnostic naming the
  error code, even without a trace sink. A remote object that existence
  verification finds missing posts a redacted `TF_WARN`.
- An identifier no storage serves reports why: no storage bound, no
  matching route, or a disabled scheme.

#### Packages

- Candidate front wheels are published to the internal package index as
  PEP 440 `X.Y.ZrcN` versions, with an explicit ovstorage RC requirement when
  qualified against a candidate dependency (installing from that index also
  requires the matching `ovstorage` package to be published there). Finals go
  to that index too; public PyPI still receives the approved candidate's
  original bytes.
- The pure Python front's 0.2 line retains the public C API-1 client contract
  of native resolver `0.2.0-rc.8` and later 0.2 builds. Frozen-boundary tests
  guard newer-front/older-native use; exact host OpenUSD and exported-stack
  ABI matching remain required. See [front/native compatibility](docs/python-wheels.md#frontnative-compatibility).
- The native install component (`OVS_USD_RESOLVER_INSTALL_NATIVE=ON`)
  installs the shared core library and OpenUSD plugin, public headers, the
  diagnostic CLI, `build-info.json` (OpenUSD identity and SHA-256 digests of
  the runtime files) and `cmake/ovstorage_usd_resolver.cmake` to link the
  core library and stage the runtime.
- Prebuilt native packages of that install for Linux x86_64 and aarch64
  (release) and Windows x86_64 (release and debug), each built against one
  exact OpenUSD build: NVIDIA Omniverse Kit's stock OpenUSD 25.11 with
  Python 3.12, using Kit's toolchain, and the monolithic `ov` OpenUSD 25.11
  build for standalone hosts. `PACKAGE-INFO.yaml` records the Kit commit, the
  OpenUSD, oneTBB and Imath packages, the MSVC toolset on Windows, and the
  ovstorage platform archive the package was built from (`ovstorage Archive`,
  `ovstorage Version`, `ovstorage Archive SHA256`, `ovstorage Commit`).
- The `ovstorage-usd-resolver` front wheel is the only Python wheel this
  release publishes. Install `ovstage-usd` 1.0 for the resolver build matching
  its OpenUSD and the registered `ovstage` flavour. There is no separate ovstage
  flavour wheel or `ovstage` extra.
- The OpenUSD build is matched by build identity (ELF build-id, PE CodeView
  record or Authenticode image hash, Mach-O UUID) rather than by file hash,
  so a signed or stripped copy of the same build is accepted and a different
  build is refused.

### Changed

- The Linux CMake staging helper no longer requires `patchelf`. With the
  usual `RUNPATH`, applications load the staged core by default and honor
  `LD_LIBRARY_PATH` overrides.
- The resolver and its tests use ovstorage's verb-first C names and compile
  with `OVSTORAGE_NO_ORIGINAL_NAMES`. The SDK API floor requires
  `OVSTORAGE_HAS_VERB_FIRST_NAMES` (ovstorage v0.5.0-rc11 or later).
  `createStorageForStack` takes `const ovstorage_layer_handle_t*`, the same
  type as `OvStorage_LayerHandle`, so hosts build with either name set.
- `ResolverStorage::close()` now cancels operations still waiting on the
  ovstorage stack. They end with the new `StorageErrorCode::Cancelled`, and
  `close()` returns once all in-flight calls have ended. Rebuild
  `StorageBridge` implementations for the new virtual method
  `StorageBridge::cancelPending()`. The concrete bridge now reports
  ovstorage's `Cancelled` as `cancelled` instead of `backend_error`.
- Python `Storage.close()` now cancels pending operations and releases the
  native stack before dropping the Python handle, even when a binding or
  stage still holds the storage. Use `release_stack()` to obtain the live
  lease count before closing the owner.
- The host-facing "runtime" is renamed "storage". The CLI JSON contract is
  unchanged.

  | 0.1 | 0.2 |
  | --- | --- |
  | `runtime.hpp` | `storage.hpp` |
  | `ResolverRuntime` | `ResolverStorage` |
  | `ResolverRuntimeCreateResult` (member `runtime`) | `ResolverStorageCreateResult` (member `storage`) |
  | `createResolverRuntime` | `createResolverStorage` |
  | `createRuntimeForStack` | `createStorageForStack` |
  | `createRuntimeForSharedStack` | `createStorageForSharedStack` |
  | `setDefaultResolverRuntime` | `setDefaultResolverStorage` |
  | `getDefaultResolverRuntime` | `getDefaultResolverStorage` |
  | `OpenUsdResolverContext::runtime()` | `OpenUsdResolverContext::storage()` |
  | Python `Runtime` | Python `Storage` |
  | Python `set_default_runtime`, `clear_default_runtime` | Python `set_default_storage`, `clear_default_storage` |

  Messages changed with the names: `runtime closed` is now
  `storage closed`, "identifier scheme is disabled for this resolver
  runtime" ends "this resolver storage", Python's "runtime is closed" is
  "storage is closed", and the context debug string is
  `ovstorage-usd-resolver:storage`.
- The process default (`setDefaultResolverStorage(storage)`, Python
  `set_default_storage(storage)`) serves every call with no ovstorage context
  bound, including the root layer of a plain `UsdStage::Open(url)` and
  writes from code that binds nothing. A bound context still wins, even one
  holding no storage. A save uses the context bound when it runs, not the
  storage its stage was opened with.
- `ArAssetInfo.version` is the object's entity tag on every route and is
  empty when the provider supplies none. 0.1 reported the backend version ID
  when one existed (S3 version IDs, Nucleus transaction IDs, Hugging Face
  commit IDs).
- `ArAssetInfo::repoPath` is empty for every asset the resolver serves, as
  with `ArDefaultResolver`. Use `SdfLayer::GetRealPath()` or
  `GetResolvedPath()`.
- The bridge and every resolver translation unit build at C++17 on
  ovstorage's header-only `ovstorage_cxx17.hpp`.
  `OvStorageBridgeOptions::layerHandle` is
  `std::optional<ovstorage_cxx17::Stack>`.
- Compiler floors: GCC 11+, Clang 17+, Apple Clang 16+, MSVC 19.38+.
- ovstorage 0.5 is required: configuration checks for the plugin ABI 30
  field requests, the write-access API and `WriteOptions::checkpoint_message`.
  The Python packages require `ovstorage>=0.5.0,<0.6.0`, and a wheel build
  stops when the ovstorage SDK's version is outside that range.
- OpenUSD SDK discovery reads the layout (monolithic or split), library
  names, namespace and `PXR_VERSION` from the SDK's own CMake files and
  `pxr.h`. OpenUSD 25.11 is qualified in both layouts; other versions build
  only with `OVS_USD_ALLOW_UNQUALIFIED_SDK=ON`.
- `Resolve` of a layer makes the stat that its asset info needs, outside
  OpenUSD's layer-registry lock, so a stage's layers open in parallel.
- Existence probes ask the stack for existence only, so a `metadata_cache`
  above a listing route answers them from one directory listing. With no
  cache scope open, a `Resolve` with existence verification never reuses a
  cached `NotFound`, so an object another client creates resolves as soon as
  the stack reports it; a `metadata_cache` listing taken before the create
  can delay that until it expires or is invalidated. Inside an
  `ArResolverScopedCache` it takes the scope's answer, missing or found. The
  existence cache does constant work per lookup.
- `canReadRange` on the concrete bridge is an advisory summary across roots
  and may be false for a nonempty stack; per-result `supportsRangeRead`
  follows the route's range mode.
- `joinIdentifier` and the CLI `--base` option anchor references per
  RFC 3986 section 5. `/assets/root.usda` authored in a remotely anchored
  layer now names a remote root-relative asset, not a local file; author
  local dependencies in a local layer.
- Native libraries export only their declared API (`export.hpp`), with
  hidden visibility and Linux version scripts. The embedded ovstorage C
  runtime is hidden.
- On Linux a build against Kit's OpenUSD finds OpenGL as the legacy `libGL`
  that those OpenUSD libraries themselves need, and the OpenUSD plugin is
  linked with `--as-needed`, so the plugin does not require GLVND's
  `libOpenGL.so.0` and `libGLX.so.0`, which it does not use.
- The Python package and its native bootstrap must come from the same build;
  the private bootstrap ABI is 10.
- The locally built `ovstorage-usd-resolver-kit-25-11` wheel imports as
  `ovstorage_usd_resolver_kit_25_11`.

### Deprecated

- `DefaultStorageScope`, the scope-taking `setDefaultResolverStorage(storage,
  scope)` and Python `set_default_storage(storage, scope=...)`, and
  `getDefaultResolverStorageScope()`. They are accepted for compatibility and
  ignored: the default always serves unbound reads and writes. Passing a
  scope emits one OpenUSD warning per process. Removal is scheduled for
  2.0.0; omit the scope argument.

### Removed

- The `OvStorageUsdResolver` type, its `plugInfo.json` `uriSchemes`
  declaration and `kResolverTypeName`. The plugin registers only
  `OvStorageUsdPrimaryResolver`.
- The `OVS_USD_RESOLVER_URI_SCHEMES` CMake option; CMake ignores a passed
  value with a warning. The core scheme list is `s3`, `http`, `https` and
  `hf`, and a storage can narrow it.
- The duplicate-scheme `Conflict` and missing-`uriSchemes` results of
  `registerResolverPlugin` and `verifyResolverDispatch`.
  `verifyResolverDispatch` returns `Unavailable` when OpenUSD selected
  another primary resolver.
- Static libraries from the native package, Kit packages and wheels,
  including the CMake targets `ovstorage::usd_resolver_capi`,
  `ovstorage::usd_resolver_ovstorage_bridge` and
  `ovstorage::usd_resolver_host` and the `ovstorage_stack_bridge.hpp`
  header. C++ hosts export their stack with `ovstorage_export_handle` and
  link `ovstorage::usd_resolver_openusd` to call
  `createStorageForSharedStack`. See
  [native package consumption](docs/native-package.md#consumers-of-the-removed-static-targets).

### Fixed

- CMake now compiles the C++17 StackConfig loaders and `Stack::build` call.
  A change to the underlying C function name no longer rejects a compatible SDK.
- Kit packages for both stock and Rendering OpenUSD now include separate
  Linux x86_64 and aarch64 Debug builds linked against the matching Debug SDK
  (#412). Linux Kit lock entries use `release` and `debug`, not `any`;
  `PACKAGE-INFO.yaml` and the C/CMake consumers retain exact OpenUSD build
  identity checks. Public-release verification still accepts intact older
  four-target RCs when their recorded package set and dependency receipts match.
- CMake selects Kit TBB and Imath variants from the resolved OpenUSD SDK
  configuration (or, when a host already imported USD, the SDK export matching
  the linked USD library) rather than from the resolver build type. Multi-config
  generators select the dependency files and mode separately for each consumer
  configuration, including the host's imported mappings. Distinct `usd` and
  `usd_m` imports of a split SDK may name one build with different configuration
  labels. They must still select the same library or build identity; otherwise,
  configuration fails with a diagnostic. The USD entry point (`usd_m`) carries
  an explicit `TBB_USE_DEBUG` matching the oneTBB binary actually linked:
  `1` for debug oneTBB on Linux and Windows, and `0` for
  release oneTBB on Windows, including Debug builds. A host's pre-imported
  `TBB::tbb` decides the mode from the file it links in each configuration
  (multi-config generators included); failing that, from the `TBB_USE_DEBUG`
  declarations on it or on the targets it links, copied with the declaring
  target's configuration mapping and forwarded without other macros; failing
  that (including when a platform, compiler or language predicate evaluates to
  empty at generation time), from the oneTBB file or bare library name (such as
  `tbb` or `-ltbb`) an `INTERFACE` wrapper links in that configuration. A
  bare name linked from another directory is resolved in that directory's
  scope. If a directory-local import may be hidden from the module, or the
  import or non-global alias visible to the module is outside the link edge's
  directory ancestry, configuration fails with a diagnostic unless a constant
  `TBB_USE_DEBUG` declaration decides. This prevents an including child's local
  import or alias from replacing a parent's bare library link. CMP0079
  cross-directory edges have opaque directory ids, so the conservative check
  can be triggered by any same-named local import in the processed project,
  even in an unrelated sibling. On CMake before
  3.21, which cannot list directory imports, it also applies to any oneTBB name
  or shadowed local import linked from a non-ancestor directory.
  Both CMP0199 branches must resolve, even when the including directory sets
  `NEW`: an `OLD`/unset consumer also matches unselected mapped configurations,
  and a hidden import reached only on that branch still fails configuration.
  Use an import visible at the edge and to the module (for example, `GLOBAL`),
  an explicit file path or `-l<name>`, or a constant wrapper mode declaration to
  make such links unambiguous.
  Configuration matching respects unsuffixed locations and ignores listed
  configurations with no location. A located Linux release
  oneTBB also retains an explicit host mode instead of dropping it. The mode goes
  on the target behind `usd_m`, including a host's own `usd_m` import beside a
  split SDK, and the host's TBB target is never modified.
- On CMake 4.2+, the native package's existing-`usd_m` build check and the
  library CMake publishes for a host USD target follow the CMP0200 setting
  recorded on that imported target, not the policy in effect at the
  `find_package` call. If only one setting supplies a file, the check uses that
  file rather than rejecting a valid host. This assumes the target is linkable:
  if it recorded the other setting, CMake diagnoses the missing file when the
  target is used.
  The host `TBB_USE_DEBUG` split now branches on any target whose CMP0200 setting
  changes the mode or the active links, however deep the wrapper is.
- With `resolveVerifiesExistence`, a write that ends ambiguously (`Timeout`,
  `BackendError`) invalidates the cached existence answer, and a probe that
  started before the write cannot repopulate it. Probes always complete and
  release their waiters, even when completion throws.
- A remote write removes its private staging directory when `Close()` exits
  by exception.
- A local file without write permission is not writable through the
  resolver for a superuser either.
- Windows debug binaries record only the PDB file name, not the build
  machine's paths.

### Security

- UNC network paths are refused by default (see `setPrimaryNetworkShareAccess`
  above).
- Checkpoint messages with embedded NUL bytes or invalid UTF-8 are dropped,
  and trace events report only their length.

## [0.1.0] - 2026-10-15

The heading retains the original 2026-10-15 candidate snapshot date. Later
notes, including the Apple Clang compiler-floor fix, were curated into this
section on 2026-10-20; that is a notes-update date, not a new release date.

Preview release, published in the public `NVIDIA-Omniverse/ovstorage`
repository at tag `v0.4.0`, which ships the ovstorage 0.3.0 library and this
resolver under `ovstorage-usd-resolver/`. The resolver is consumed from source:
no resolver wheels are published to PyPI or elsewhere for this release. Entries
about wheels and native archives describe build and validation tooling, not
published artifacts.

### Security

- `resolve` parser errors redact credential-bearing URI arguments and use the
  JSON error envelope when requested. Successful output retains exact identifiers.

### Added

- Add a host-owned stack API for hosts that build the process's one ovstorage
  stack. `host.hpp` adopts a stack built by the same copy of ovstorage's C
  runtime (`createRuntimeForStack`) or exported by another copy
  (`createRuntimeForSharedStack`), without reading configuration or building a
  second stack. The header is C++17; its library,
  `ovstorage::usd_resolver_host`, contains the concrete bridge. This release
  used the earlier C++20 coroutine wrapper with compiler floors GCC 13+,
  Clang 17+, Apple Clang 16+, or MSVC 19.40+. The 0.2.0 entry above
  records the replacement wrapper and lowered compiler floors.
  Header-only `openusd_host.hpp` registers the plugin with late-registration
  (`Unavailable`) and duplicate-scheme (`Conflict`) diagnostics, and rejects a
  directory that is not the registered plugin's (`InvalidArgument`). It
  verifies dispatch, rechecking scheme ownership and that the plugin library
  loads, and makes the runtime's `ArResolverContext`. The native package
  exports `ovstorage::usd_resolver_host`, built position-independent so a host
  that is itself a shared library can link it. On Linux such a host must keep
  `ovstorage_*` symbols out of its exports itself: `-Wl,--exclude-libs,ALL`
  covers the bundled C runtime, which is linked from a static archive, and a
  copy compiled into the host from ovstorage's C sources needs hidden
  visibility or a version script.
  `createRuntimeForSharedStack` takes ownership of the exported handle unless
  it returns `InvalidArgument`, which means the handle was not touched.

- Add an opt-in relocatable native CMake package with embedding targets,
  headers, plugin metadata, CLI, notices, exact host-USD checks, and native
  installed-consumer qualification. Conan publication remains separate.

- Archive the verified native package per platform as a deterministic
  `tar.gz` or `zip` named by resolver version, exact host USD package version
  and platform, with sha256 sidecars and a combined `SHA256SUMS`, uploaded as
  `wheel-build` workflow artifacts.

- Scan wheel metadata and native string literals for forbidden publication
  references, and remap compiled source/SDK paths to relative diagnostics.

- Tooling for auditing local manylinux_2_35 wheels with explicit external Kit
  SDK metadata. The earlier PyPI publication plan is superseded; no resolver
  wheels are published for this release. Native archive/Conan delivery is a
  separate decision.

- Internal candidate wheel tooling and installed-consumer tests against public
  ovstorage v0.3.0. Private test artifacts are not public release deliverables.
- Optional locally built, flavour-named Python packages with explicit StackConfig construction,
  optional constructor-level exact-SDK verification,
  thread-scoped bindings, eager setup errors, and a relocatable diagnostic CLI.
- Installed-consumer tests using the host Kit USD runtime and exact matching
  ovstorage providers; local wheel validation does not imply publication.

- Native socket and subprocess fixture checks in the no-SDK suite.

- SHA-256-pinned acquisition of the selected Kit OpenUSD SDK on Linux aarch64
  and Windows x86_64, with native extraction/provenance CI.

- No-SDK Release/CTest CI for Linux aarch64, Windows x86_64, and macOS arm64,
  each with default and az-only URI schemes. This covers the core and CLI;
  SDK-backed plugin and wheel qualification remain separate checks.

- A public API stability policy that inventories every exported header and
  distinguishes preview C++/trace surfaces from the stable `0.1.x` CLI JSON
  contract.
- A source-release process with continuous public-tree validation, manually
  cut release-candidate tags, a disposable filtered-source preview branch,
  and explicit promotion of one verified candidate to the final tag.
- A pinned public acquisition helper and exported-source CI proof for the exact
  NVIDIA Kit OpenUSD `25.11.kit.4-gl.21081` SDK used by the 0.1 source build.
- An explicit ovstorage 0.3.x release dependency, with the exact tag recorded
  for final verification; pre-release candidates record their tested source
  revision while the dependency release is pending.
- OpenUSD builds discover the required system OpenGL linker interface, with the
  corresponding development-package prerequisite documented for consumers.
- A root `VERSION` file as the release-version source of truth for CMake and
  release automation.
- OSS standard files: `SECURITY.md`, `CODE_OF_CONDUCT.md`,
  `CHANGELOG.md`.
- Opt-in legacy-compatible `Resolve()` existence verification with a bounded,
  per-runtime positive/`NotFound` cache, concurrent probe coalescing, TTLs, and
  successful-write invalidation. The generic default remains off; Kit/ovstage
  replacement profiles enable it explicitly.
- Default `hf://` registration with the read-only ovstorage Hugging Face provider, with
  offline StackConfig routing coverage and an opt-in live OpenUSD composition
  smoke pinned to a public NVIDIA Hugging Face dataset revision.
- Deterministic remote USDZ coverage for an absolute layer reference that
  leaves the package and resolves through a second advertised scheme.
- A runnable source-consumer example that builds an ovstorage stack, hands its
  `LayerHandle` to the resolver, binds an OpenUSD context, and opens a remote
  stage, plus a deterministic subprocess smoke for the complete path.

### Changed

- Bind candidate provider-backed evidence for all three full-stack platforms
  and released ovstorage v0.3.0 to the candidate manifest by hash. Private
  candidate publication requires the Linux x86_64 AWS S3 and pinned Hugging
  Face live read gates plus an operator-attested exact-candidate write report
  or an explicit, attributed waiver request, authorized by protected environment
  approval. Retain and check the supporting JUnit reports with the evidence.

- Document source consumption for this release: no resolver wheels are
  published to PyPI or elsewhere. This supersedes the PyPI wheel publication
  plan noted under Added; local build and bootstrap tooling remain available.
- Clarify host SDK build restrictions, component working directories and
  scheme registration versus ovstorage provider capabilities. Public agent
  guides no longer direct consumers to excluded maintainer release scripts.

- Build the exported `ovstorage::usd_resolver_ovstorage_bridge` target
  position-independent in every configuration, not only with the Python
  bootstrap, so a direct bridge consumer can link it into a shared library.
  On Linux that library must keep the bundled C runtime's `ovstorage_*`
  symbols out of its exports, with `-Wl,--exclude-libs,ALL` or a version
  script.

- Public release guidance now distinguishes automated source/OpenUSD checks
  from candidate-bound provider evidence, configure-time compiler floors
  from the Ubuntu 22.04/GCC 13 qualified baseline, and process runtime
  registration from thread-local OpenUSD context binding. Custom-scheme
  guidance now names both build advertisement and runtime routing.
- Native-S3 compatibility claims now distinguish resolver read/composition
  evidence against AWS S3 from non-AWS endpoint profiles inherited from
  ovstorage.
  MinIO, Cloudflare R2, Backblaze B2, and custom S3-compatible deployments are
  not resolver-qualified platforms in 0.1.
- Documentation reorganized.

- Public headers and CLI help use product terminology; docstrings describe
  what the API does rather than which delivery cycle produced it.
- Documentation repo-name references normalized to the public name
  `ovstorage-usd-resolver`.
- Bridge construction is ovstorage's responsibility. The resolver
  accepts either a pre-built `LayerHandle` on
  `OvStorageBridgeOptions::layerHandle` or a stack-configuration file
  path on `OvStorageBridgeOptions::configPath`; the standalone CLI
  takes the config-file path via `--stack-config <ovstorage.toml>`.
  The prior resolver-side topology block (per-backend flags and
  registry) was removed.
- `MaterializationCache` removed; every materialize call routes
  through the storage bridge and returns an opaque
  `LocalLeaseHandle` lease over the local file. The resolver holds
  no on-disk cache: no `maxCacheBytes`, no LRU, no `release()` verb.

### Fixed

- Classify Apple Clang separately from upstream Clang in the concrete bridge
  compiler check, accepting Apple Clang 16+ (Xcode 16) instead of incorrectly
  applying the upstream Clang 17 floor. This configure-time acceptance fix
  applies to the concrete bridge with user-supplied ovstorage sources or an SDK.
  macOS CI covers no-SDK core/CLI builds and does not exercise that bridge
  configuration. No Kit SDK, provider bundle, OpenUSD plugin, wheel, or
  prebuilt artifact is qualified on macOS.

- With `resolveVerifiesExistence`, a UDIM tile-set identifier (`<UDIM>`,
  `<UVTILE0>`, `<UVTILE1>`; each delimiter raw or percent-encoded, escape hex
  digits in either case) resolves to itself without an existence probe,
  instead of empty: no object is ever called `...<UDIM>.png`, so the probe
  always reported `NotFound` and the texture set was dropped. Only a tag in the
  path of the object that would be probed counts; SDF format arguments, a
  package's inner path and the URI's authority, query and fragment do not, and
  concrete tiles keep the check. A pattern resolves whether or not any tile
  exists (D-0010). (#268)

- Choose existing-object Update preconditions from the selected route's If-Match
  capability. Unsupported routes use overwrite even when they return an ETag;
  capable routes reject missing or empty coherent validators before staging edits.

- Preserve an explicitly bound runtime when OpenUSD captures a stage context,
  so sublayers and later reloads retain the same storage configuration.

- Use Winsock and direct native subprocesses for SDK-backed HTTP/CLI fixtures;
  derive provider filenames and file URLs for each host platform.

- Import Windows Kit USD runtime DLLs and import libraries from their native
  SDK locations, and add those directories to the SDK-backed test environment.

- Require C++17 explicitly for the plugin metadata test, including compilers
  whose default language mode predates C++17.
- Create bridge materialization files exclusively on Windows and POSIX,
  preserving binary bytes and format suffixes until lease destruction.
- Discover provider libraries using the native platform filename convention
  and pass configuration/plugin paths to ovstorage as UTF-8.

- Export core runtime symbols on Windows so the separate CLI and test
  executables can link against the shared library.

- CLI parser errors honor `--json` before or after invalid arguments.

- Concrete ovstorage errors retain stable object-absence identity. Missing
  configuration, unknown identity, and stack/plugin setup failures cannot
  become negative-cached missing USD objects. The bridge requires the
  `Error::code_name()` C++ API and preserves actionable error categories.
- Remote OpenUSD writes now use an exclusively created target inside a private
  staging directory, preserving file-format suffixes without a temporary-path
  race and removing any OpenUSD sibling file after close failures.
- Trace callbacks and passive CLI diagnostics now remove URI userinfo and hide
  query, fragment, and SDF-format-argument values before storing or formatting
  identifiers and URI-shaped provider messages. Exact `resolve` output remains
  an explicitly documented functional exception.
- Provider-backed CLI commands now reject local or unadvertised identifiers
  with `scheme_not_owned` before checking optional ovstorage bridge
  availability, and structural no-SDK tests pin the versioned JSON error and
  exit-code contract across default and non-default scheme builds.
- Routed native-S3 test stacks now load and retain ovstorage's core router
  plugin alongside the HTTP and S3 plugins. Live S3 smokes also attach the
  selected AWS credential bundle instead of silently constructing an
  anonymous connection.
- Remote writes now strip SDF format arguments before capability checks,
  Update materialization, PUT, tracing, and existence-cache invalidation.
  Package-inner identifiers are rejected instead of creating a literal
  bracket-bearing storage key or overwriting the outer package.
- Successful `trace --json` output now uses the same stable top-level
  `checks`, `operations`, and `errors` envelope as every other command.

### Release Scope

- Default URI-resolver registration for `http`, `https`, native `s3://`, and
  `hf://`, with write behavior determined by the configured provider;
  local paths continue through OpenUSD's default filesystem resolver.
- Concrete ovstorage bridge (file / HTTP / native S3 / read-only Hugging Face
  backends), with native-S3 read/composition qualification against AWS S3,
  routed alongside the fake bridge used for deterministic unit
  tests.
- Lease-based materialization: the ovstorage runtime owns the
  local-disk bytes; the resolver holds only a lease.
- Diagnostic CLI (`doctor`, `resolve`, `materialize`, `trace`,
  `put`, `benchmark`) with schema-versioned JSON output and a
  categorized error taxonomy for agents.
- Live AWS S3 stage composition smoke gated on
  `OVS_USD_RESOLVER_LIVE_S3_STAGE_URL`; non-AWS S3-compatible endpoint
  profiles remain inherited, unqualified ovstorage capabilities in 0.1.
- Live Hugging Face stage composition smoke gated on
  `OVS_USD_RESOLVER_RUN_LIVE_HF`, with repository and revision fixed in the
  test fixture.
- Pinned Kit OpenUSD `25.11.kit.4-gl.21081` acquisition and native SDK fixture
  CI on Linux x86_64, Linux aarch64, and Windows x86_64.
- Resolver source consumption; no resolver wheels are published to PyPI or
  elsewhere for this release. Optional local installations require their own
  consumer validation. Native archive/Conan delivery remains a separate
  decision; no stable C++ or cross-USD binary ABI promise.
- macOS arm64 is a source portability target, without a qualified binary SDK.

<!--
Resolver releases ship inside tags of the combined public
NVIDIA-Omniverse/ovstorage repository, so [Unreleased] has no compare link.
-->

[0.1.0]: https://github.com/NVIDIA-Omniverse/ovstorage/releases/tag/v0.4.0
