# Compatibility Matrix

The resolver core is portable where practical, but each compiled OpenUSD plugin
is tied to the SDK used to build it. Resolver 0.2 publishes the pure Python
front separately from native builds; see the
[front/native compatibility table](python-wheels.md#frontnative-compatibility).
See the [source build guide](building.md) for the current SDK layout restrictions. The
[API stability policy](api-stability.md) defines which source and diagnostic
contracts are preview or stable within the `0.2.x` line.

## 0.2 Kit binary packages

Resolver 0.2.0 ships with ovstorage 0.5 in the EA3 bundle. The Kit binary
packages are built from the toolchain inputs of one Kit revision, currently
Kit commit `692e1ac1d1b81ccfaf2860381277c6241795d81a` (Kit `main` on
2026-11-16). The release tooling copies, verbatim, the entries of that commit's
`rendering/bazel/packman.lock.json` the packages use, including each archive's
SHA-256, and each package's `PACKAGE-INFO.yaml` records the Kit commit.

| Platform | Configuration | Kit stock OpenUSD | oneTBB | Imath |
| --- | --- | --- | --- | --- |
| linux-x86_64 | release | `openusd@0.25.11-20-manylinux_2_35_x86_64-dynamic-release-py312.imaging` | `2021.13.0-5` | `3.1.12-5` |
| linux-x86_64 | debug | `openusd@0.25.11-20-manylinux_2_35_x86_64-dynamic-debug-py312.imaging` | `2021.13.0-5` | `3.1.12-5` |
| linux-aarch64 | release | `openusd@0.25.11-20-manylinux_2_35_aarch64-dynamic-release-py312.imaging` | `2021.13.0-5` | `3.1.12-5` |
| linux-aarch64 | debug | `openusd@0.25.11-20-manylinux_2_35_aarch64-dynamic-debug-py312.imaging` | `2021.13.0-5` | `3.1.12-5` |
| windows-x86_64 | release | `openusd@0.25.11-20-windows_v143_x86_64-dynamic-release-py312.imaging` | `2021.13.0-5` | `3.1.12-5` |
| windows-x86_64 | debug | `openusd@0.25.11-20-windows_v143_x86_64-dynamic-debug-py312.imaging` | `2021.13.0-5` | `3.1.12-5` |

This is Kit's revision-20 stock OpenUSD (kit#4346): Python 3.12, split USD
libraries, `PXR_VERSION 2511`. It ships no CMake package and leaves oneTBB and
Imath to Kit's standalone packages, so the release tooling merges the
target's oneTBB and Imath into the SDK root and generates
`pxrConfig.cmake` and `cmake/pxrTargets*.cmake` from the package's
`conan_package_info.json` for the libraries the resolver links. It replaces the
`usd.py312.<abi>.stock.<config>@0.25.11.kit.5-gl.21397` packages that resolver
0.2.0-rc1 was built against.

Linux packages build with GCC 11 on Ubuntu 22.04 for both architectures.
Windows packages build with Kit's own Packman toolchain from the same Kit
revision: MSVC `2022-17.8.23-2` (VCTools 14.38.33130, `cl` 19.38) and Windows
SDK 10.0.20348.0. Kit links the packages' C++ shared libraries and must match
their compiler and runtime. Windows package qualification enforces the MSVC pin.
Each configuration uses its matching SDK; Linux and Windows debug packages are
separate builds compiled against Kit's debug OpenUSD, not release binaries
relabeled as debug, and both platforms use per-configuration `release` and
`debug` Kit lock entries (`ovstorage_usd_resolver_<platform>_<config>`).
Qualification requires the native
build's CTest results and relocated-consumer tests of the extracted archive,
with exact SDK, Kit commit, toolchain and provider provenance. A Kit that pins
a different OpenUSD or MSVC than the recorded Kit commit needs packages rebuilt
from its pins. These pins describe the delivery targets, not proof that any
particular candidate has passed CI. No macOS binary target is added.

### Rendering OpenUSD flavour

Kit's lock also pins Rendering's OpenUSD, which OVRTX and OVStage link: one
monolithic `ov_25.11usd_ms` library in namespace `ov`, no Python. Standalone
OVRTX and OVStage hosts load the resolver against it, so each candidate also
builds a second package, `ovstorage-usd-resolver-openusd-ov-25.11`, from the
same source and the same ovstorage platform archive (#406). Its Kit lock ids are
`ovstorage_usd_resolver_ov_<platform>_<config>` for both Linux and Windows.

| Platform | Configuration | Rendering OpenUSD | oneTBB | Imath | Alembic | MaterialX | OpenSubdiv |
| --- | --- | --- | --- | --- | --- | --- | --- |
| linux-x86_64 | release | `openusd@0.25.11-ov-20-manylinux_2_35_x86_64-dynamic-release-full_monolithic.nopy` | `2021.13.0-5` | `3.1.12-5` | `1.8.5-5` | `1.39.3` (rev 15) | `3.6.1-5` |
| linux-x86_64 | debug | `openusd@0.25.11-ov-20-manylinux_2_35_x86_64-dynamic-debug-full_monolithic.nopy` | `2021.13.0-5` | `3.1.12-5` | `1.8.5-5` | `1.39.3` (rev 15) | `3.6.1-5` |
| linux-aarch64 | release | `openusd@0.25.11-ov-20-manylinux_2_35_aarch64-dynamic-release-full_monolithic.nopy` | `2021.13.0-5` | `3.1.12-5` | `1.8.5-5` | `1.39.3` (rev 15) | `3.6.1-5` |
| linux-aarch64 | debug | `openusd@0.25.11-ov-20-manylinux_2_35_aarch64-dynamic-debug-full_monolithic.nopy` | `2021.13.0-5` | `3.1.12-5` | `1.8.5-5` | `1.39.3` (rev 15) | `3.6.1-5` |
| windows-x86_64 | release | `openusd@0.25.11-ov-20-windows_v143_x86_64-dynamic-release-full_monolithic.nopy` | `2021.13.0-5` | `3.1.12-5` | `1.8.5-5` | `1.39.3` (rev 15) | `3.6.1-5` (static) |
| windows-x86_64 | debug | `openusd@0.25.11-ov-20-windows_v143_x86_64-dynamic-debug-full_monolithic.nopy` | `2021.13.0-5` | `3.1.12-5` | `1.8.5-5` | `1.39.3` (rev 15) | `3.6.1-5` (static) |

This archive also ships no CMake package. The release tooling merges the five
standalone dependencies into the SDK root and generates a `usd_m` export from
the package's `conan_package_info.json`, and refuses an archive whose
conaninfo is not monolithic, shared, namespace `ov`, prefix `ov_25.11` and
without Python. Kit's Windows OpenSubdiv is static and already inside
`ov_25.11usd_ms.dll`. The toolchains, qualification and provenance rules are
the stock flavour's. The two packages carry the same library and plugin file
names; a process loads exactly one of them, the one matching its OpenUSD.

The nopy monolithic `0.25.11.kit.4-gl.21081` pin remains the public source-build
target. Its acquisition helper and source-build evidence remain separate from
the stock Kit binary path. Matching `PXR_VERSION 2511` is insufficient to mix
these flavors. The separate 0.2 front wheel publishes candidates only to the
internal index; finals also go to public PyPI. It contains no OpenUSD binaries.

An ovstorage candidate pin binds a tagged dependency RC and its exact commit;
it qualifies a resolver candidate only. Final packages require release-mode
dependency evidence. The binary path also requires the ovstorage platform archives
published for that pin, whose embedded `release-manifest.json` names the
pinned commit; a source tag alone is insufficient.

## 0.1 Target Matrix

| Area | 0.1 target | Status | Release note |
| --- | --- | --- | --- |
| OpenUSD flavor | NVIDIA Kit OpenUSD nopy monolithic `0.25.11.kit.4-gl.21081`, with the platform packages listed below | supported | The repository helper acquires the public package by pinned SHA-256. `PXR_VERSION 2511` alone does not identify this package or imply ABI compatibility with another 25.11 build. |
| OpenUSD ABI | Build against the consuming host's exact compatible SDK | source-supported for monolithic and split layouts at `PXR_VERSION 2511` | CMake derives the layout, library names, namespace and version from the SDK's own files and rejects other pairs by name; `OVS_USD_ALLOW_UNQUALIFIED_SDK=ON` permits an unqualified source port. SDKs that rely on separately installed TBB/OpenSubdiv/Imath packages are not handled. Matching `PXR_VERSION` alone is insufficient. See the [source build guide](building.md#select-the-host-sdk). |
| ovstorage | ovstorage 0.5 with the required C++17 wrapper API and matching providers (plugin ABI 30) | required by this revision; resolver candidates are built and qualified by the `release-candidate` workflow against the 0.5.0 candidate pinned in `.github/ovstorage-pin.json`, `v0.5.0-rc11` (`4e1707643235d1ca1097645082b69c05083c4f23`) | The wheel requires `>=0.5.0,<0.6.0`. A candidate pin qualifies a resolver candidate only; final promotion requires verification against the released ovstorage 0.5.0. See [ovstorage version and API floor](#ovstorage-version-and-api-floor). |
| Concrete bridge compiler check | GCC 11+, Clang 17+, Apple Clang 16+ (Xcode 16), or MSVC 19.38+ for the ovstorage header-only C++17 wrapper | accepted configure floors | Every resolver translation unit builds at C++17. `ovs_check_ovstorage_compiler_floor` fails configuration under `OVS_OVSTORAGE_REQUIRED=ON` below these floors. The check applies only to concrete-bridge configuration with user-supplied ovstorage sources or an SDK. macOS CI covers no-SDK core/CLI builds and does not exercise that bridge configuration. No Kit SDK, provider bundle, OpenUSD plugin, wheel, or prebuilt artifact is qualified on macOS. GCC 11.4 and GCC 13 are exercised locally against the 0.4.0 development drop; GCC 13 on Ubuntu 22.04 remains the full-stack baseline. The prior Clang and MSVC floors are retained pending native minimum-version validation of the C++17 bridge; this port supplies no new test evidence for those compilers. For maintainer context only, the internal `wheel-build` workflow uses Clang 18 with GCC 11 headers on Ubuntu 22.04 for both Linux architectures and MSVC on Windows; it is not public evidence (see the [platform evidence boundary](#platform-evidence-boundary)). SDK-backed support claims require native full-stack evidence; local package tests remain separate from publication. |
| Resolver registration | One chained primary, `OvStorageUsdPrimaryResolver`, delegates identifiers claimed by storage routes to its internal routed engine | supported; native `s3://` read/composition qualified against AWS S3; `hf://` gated on its pinned live smoke | Deterministic smokes prove plugin discovery, primary-only registration, resolver construction, file and loopback-HTTP IO, native-S3 route construction, offline Hugging Face routing, and strict multi-root composition. Live AWS S3 and pinned Hugging Face composition smokes provide the provider-backed release gates. |
| Existing-asset `Resolve()` semantics | No existence probe for routed identifiers by default; opt-in legacy-compatible provider existence verification | supported | `ResolverOptions::resolveVerifiesExistence` is off for the generic low-latency API and enabled by hosts that require `Resolve()` to prove existence. Per-storage bounded positive/`NotFound` caching, TTL expiry, coalescing, write invalidation, package/SDF outer-key handling, and unknown-error preservation are deterministic-test covered. `_ResolveForNewAsset()` never probes, and neither does a UDIM tile-set pattern, which resolves whether or not any tile exists (D-0010). With the option on or off, `Resolve()` of a layer identifier makes the stat asset info reads, so layer opens do not wait for it under OpenUSD's layer-registry lock; the stat does not change the result (`openusd_layer_open_overlap`). |
| Packaging | Source build and optional local installation | no published resolver wheels | ovstorage packages remain separately available. Local wheel/native installation tooling does not imply a resolver publication channel. |
| Ubuntu 22.04 Linux x86_64 | Required | supported and release-tested | First-release full-stack source-build evidence uses GCC 13 on this baseline. Other Linux x86_64 environments may work but are not independently qualified for 0.1. |
| Linux aarch64 | Pinned Kit SDK target | core/CLI and Kit-plugin fixture CI | Matched concrete-provider composition remains a separate qualification gate. Maintainer `sdk-plugin` fixture checks do not provide it; see the evidence boundary below. No published resolver wheel. |
| Windows x86_64 | Pinned Kit SDK target | core/CLI and Kit-plugin fixture CI | Matched concrete-provider composition remains a separate qualification gate. Maintainer `sdk-plugin` fixture checks do not provide it; see the evidence boundary below. No published resolver wheel. |
| macOS arm64 | Source portability target | no-SDK core and CLI CI | Not a supported prebuilt release platform. No matched Kit OpenUSD package or full-stack qualification is established. |

### Platform evidence boundary

The maintainer `sdk-plugin` workflow runs Kit-plugin fixtures, while
`wheel-build` separately exercises the concrete bridge, released providers and
local installed consumers. These workflows and their run artifacts are not
included in the public source checkout. Their existence is not proof that a
particular revision or host passed them. Public consumers can reproduce the
[source build and provider-backed checks](building.md#build-and-test); retain
the actual SDK, provider and test evidence for the combination being used.
Live-provider qualification remains separate from deterministic fixtures.

The Update/If-Match decision matrix is tested through real OpenUSD with a
controlled storage bridge. Live S3 and Hugging Face read/composition evidence
does not qualify native-provider conditional writes; no such qualification is
claimed for 0.1. Failed writes retain their status in `write.end` trace events.

`CanWriteAssetToPath` retains every existing gate, including the route's write
capability, then makes one uncached `checkWriteAccess` call for the address.
The concrete bridge prefers `supports_access_check` / `check_access(write)`,
otherwise uses stat `effective_permissions.write` when
`populates_effective_permissions_on_stat` is advertised, and otherwise returns
`Unreported` (also used when stat supplies no effective permissions). Missing
objects walk parent prefixes nearest first, at most eight parent levels and
never above the routed root. `Denied` returns false with the denying address
and backend reason in `whyNot`; `Allowed` and `Unreported` return true.
Transient and other errors preserve true with their status in `can_write.end`
and `write_access.end` traces, following D-0010's non-NotFound rule.
`_OpenAssetForWrite` does not run this check; `Close()` remains authoritative.
The concrete bridge calls blocking `StackRef::check_access()` and reads stat
permissions through `InfoView::effective_permissions()` in the C++17 wrapper.
The configure-time API floor requires both wrapper members.
`openusd_can_write_access` covers resolver dispatch with a
fake bridge; `ovstorage_write_access` probes an SDK-backed file root directly
and skips as root. On Windows, where a directory's read-only attribute does not
restrict its entries, it expects a new file in such a directory to be allowed. These fixtures do not qualify native-provider writes.

This write-access evidence is provisional: the current maintainer pin in `.github/ovstorage-pin.json` uses `candidate` at ovstorage `v0.5.0-rc11` (`4e1707643235d1ca1097645082b69c05083c4f23`), which supplies the write-access API, `WriteOptions::checkpoint_message` and the plugin ABI 30 field requests; its platform archives and wheels are published under `0.5.0-rc.11`. A candidate pin qualifies a resolver candidate only. Release qualification requires verification against a compatible released ovstorage dependency.

### Pinned SDK acquisition targets

The helper pins the same NVIDIA Kit nopy monolithic version,
`0.25.11.kit.4-gl.21081`, for these packages:

| Target | Package platform | Archive SHA-256 |
| --- | --- | --- |
| Linux x86_64 | `manylinux_2_35_x86_64` | `e89a24d8c7f9c315115204c40dbe0925e9689c8e3f330df12d44a05f6ee7745d` |
| Linux aarch64 | `manylinux_2_35_aarch64` | `b808bca4f7202dd0dc38ead625c170d8da4ed3f0addb3f65f84c1e9ce0d36f58` |
| Windows x86_64 | `windows-x86_64` | `4413994b5324eb3f830f8735a909aac2441ac1c4f8f84d87d5fb8f5e010d3bdb` |

Package names are `usd.nopy.<platform>.ov-full-monolithic.release`.
The acquisition workflow verifies extraction, required layout, and provenance
on each native host. Acquisition is not a plugin build or runtime proof.
The helper defaults to the native host. `--target` can acquire another
platform's package for inspection, but does not select a cross compiler.
There is no pinned macOS package; an unsupported native host fails explicitly.

## ovstorage version and API floor

Resolver 0.2 ships with ovstorage **0.5**. Library versions and combined
repository tags are distinct: public repository tag `v0.4.0` bundles library
0.3.0 and has no `ovstorage_cxx17.hpp`; public repository tag `v0.5.0` bundles library 0.5.0 and resolver 0.2.0. CI qualifies against the ovstorage candidate `v0.5.0-rc11` (published under `0.5.0-rc.11`, plugin ABI 30) named by the pin; ovstorage 0.5.0 was released from that same commit. The public release metadata (`pyproject.toml`, `combined-source.json`) requires the 0.5 line, `>=0.5.0,<0.6.0`, and `combined-source.json` pairs the combined source with the candidate `v0.5.0-rc11` (`4e1707643235d1ca1097645082b69c05083c4f23`), the commit the pin selects, so wheel qualification and the combined source use one storage commit.

The resolver uses the header-only
`ovstorage_cxx17.hpp` wrapper and its `StackConfig::from_toml_path()` /
`StackConfig::from_default_path()` loaders and `Stack::build()` over the C ABI,
plus the wrapper members and earlier C ABI additions the resolver depends on
for stat, write, route-discovery, and range-read behavior:

- `OVSTORAGE_HAS_VERB_FIRST_NAMES`, defined by headers that declare the
  verb-first C names (first supplied by candidate `v0.5.0-rc11`). The
  resolver compiles with `OVSTORAGE_NO_ORIGINAL_NAMES`, so the configure-time
  API floor rejects an SDK without it, including RC10.
- `StatOptions::fields` accepts an `InfoFields` mask (plugin ABI 30).
  The concrete bridge uses it to request size, entity tag, modification time
  or permissions as needed, or an empty mask for existence alone.

- `StackRef::check_access()` and `InfoView::effective_permissions()` in
  `ovstorage_cxx17.hpp` — both required by the configure-time API floor.
  The bridge uses the blocking write-access check when the route advertises
  `supports_access_check`; otherwise it reads the optional stat permissions
  when the route advertises `populates_effective_permissions_on_stat`.
- `if_match_etag` on `ovstorage_write_options_t` — required for Update-mode
  conditional writes (closes the lost-update window inside our writable
  asset path).
- Six write/delete availability flags on `ovstorage_capabilities_t`
  (`supports_write`, `supports_write_stream`, `supports_write_redirect`,
  `supports_delete`, `supports_create_directory`,
  `supports_delete_directory`) — required for `canWriteRoute` and
  `capabilities()` to be derived from what the backend advertises
  rather than from resolver-side configuration flags.
- `RootInfo.owning_target` — required to construct valid `authenticate`
  / `update_credentials` / `remove` calls against composite plugins
  whose internal backend differs from the outer root name.
- `RootInfo.range_read_strategy` — drives aggregate `canReadRange`, the
  per-identifier `rangeReadModeForRoute` query, and per-result
  `supportsRangeRead` / `rangeReadMode` metadata. Native, synthesized, and
  unavailable range modes follow the selected root's strategy; this does not
  change OpenUSD's materialization path.
- Public `ReadOptions` overload on `read_bytes`, `read_stream`, and
  `read_local_file` — removes the resolver-side workaround that
  previously reached into `::ovstorage::detail::` machinery to submit
  range-aware reads.
- `LocalDelegate::info()` in the C++17 wrapper — exposes the metadata already
  paired with the materialized local file on the C ABI, avoiding a racy
  follow-up stat.
- `Status::code_name` in the C++17 wrapper retains the C API's stable
  error identity, so missing configuration is not negative-cached as object
  absence. Coarse `NotFound` without an explicit object identity fails closed.
- The `huggingface` provider plugin and its `hf://{models|datasets|spaces}/...`
  address contract — required for the default Hub route and its read-only
  release smoke.

The public resolver 0.1.0 release required ovstorage `v0.3.0`, released at commit
`8a8689c0f497ae9755052cce9ceb4cbb13378234`, with its released providers
(plugin ABI 19). This revision requires ovstorage 0.5 with the field-request
API and matching plugin ABI 30 providers. A resolver release candidate
requires a candidate pin at a tagged ovstorage RC carrying that API. Final
promotion requires fresh verification against the released dependency.

Maintainer qualification reads its ovstorage dependency from one pin. In
release mode the pin names the public tag, and providers come from the matching
released package. In candidate mode the pin names an ovstorage RC tag and its
exact commit; the C API source and providers come from that commit, and the
evidence qualifies a resolver candidate only, never a final. A change that
needs ovstorage API newer than the latest release may switch the pin to
pre-release mode until the release carrying that API ships. One exact
unreleased development commit then supplies both the C API source and the
provider wheel built from it, and the evidence records the mode and commit.
Pre-release evidence is provisional: it never qualifies a release, and release
candidates and release verification refuse a pre-release pin or pre-release
evidence. See [`.agents/ovstorage-prerelease.md`](../.agents/ovstorage-prerelease.md)
for switching modes.

CMake does not infer a semantic version from arbitrary source checkouts; it
enforces the bridge's required C++ wrapper surface at configure time. The
detected facade must expose `StackRef::root_info_for()`, `Status::code_name`,
`LocalDelegate::info() const`, `StackRef::check_access()`,
`InfoView::effective_permissions()`, the `StackConfig` loader/build API,
`WriteOptions::checkpoint_message` and `StatOptions::fields`. With `OVS_OVSTORAGE_REQUIRED=ON`, a missing
surface (including `ovstorage_cxx17.hpp`) is a fatal error naming what is
unavailable; otherwise the concrete bridge is disabled with a warning.

## Compatibility Proofs

The 0.1 verification baseline is source-tree based. Release-candidate
preparation exports the exact public tree, acquires the pinned OpenUSD SDK, and
builds and tests the plugin from that exported source. The internal candidate
workflow for 0.1.0 records the combined product proof for the exact candidate SHA on
Linux x86_64, Linux aarch64, and Windows x86_64 against released ovstorage
v0.3.0 source and providers and the pinned Kit SDK, then binds the per-platform
evidence by hash to the candidate manifest. These maintainer workflows are not
public evidence; the platform evidence boundary above still applies. The
maintainer `wheel-build` pin is in `candidate` mode (see [Platform evidence boundary](#platform-evidence-boundary)): RC tag `v0.5.0-rc11` and its exact commit supply the C API source and providers, which qualifies a resolver candidate only. The `combined-source-check` storage pin (`combined-source.json`) selects the same candidate. Final promotion still requires the public ovstorage 0.5.0 release and a return to release mode. See [ovstorage version and API floor](#ovstorage-version-and-api-floor). See
[local-verification.md](local-verification.md) for the SDK-backed
proof commands and expected outputs.

## OpenUSD Build Proof

Acquire the exact 0.1 SDK and build the plugin from source:

Install the platform OpenGL development linker interface first. On Debian or
Ubuntu Linux this is provided by `libgl1-mesa-dev`; use the equivalent package
on another Linux x86_64 environment you are evaluating.

```bash
python3 tools/dependencies/acquire_openusd_sdk.py \
  --output .deps/openusd/25.11.kit.4-gl.21081
cmake -S . -B build-openusd \
  -DOVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN=ON \
  -DOVS_USD_SDK_ROOT=.deps/openusd/25.11.kit.4-gl.21081
cmake --build build-openusd
ctest --test-dir build-openusd --output-on-failure
```

The smoke proves:

- the C++ plugin compiles and links against `PXR_VERSION 2511`;
- OpenUSD can discover the resolver through `plugInfo.json`;
- the plugin registers only the chained primary, whose routed engine serves
  `s3://`, `https://`, `hf://`, and `omniverse://` layers in one fake-backed stage;
- a remote USDZ package can compose an absolute layer reference through
  a second scheme routed by the same storage;
- `hierarchical_reference` composes root-relative and query-only sublayers
  plus a query-bearing relative reference through a fake bridge, requiring
  exact prim, used-layer, and successful-open sets. Public `CreateIdentifier`
  assertions also cover authority-relative and fragment-only references.
  These cases exercise the scheme-generic
  [hierarchical reference contract](architecture.md#hierarchical-reference-anchoring);
  this fixture does not qualify a provider;
- a resolver instance can be constructed through OpenUSD's type registry;
- the resolver resolves normalized remote identifiers on configured routes and
  does not claim local paths.

The SDK-independent `identifier` unit tests separately cover the contract's
empty-reference compatibility exception and package-anchor behavior. Those
cases are not exercised by the `hierarchical_reference` stage fixture.

## SDK-Backed Bridge Proof

The repository also has opt-in concrete bridge checks when both a Kit OpenUSD
SDK and a usable ovstorage SDK layout are available. See
[local-verification.md](local-verification.md) for the expected SDK shape and
commands.

This path proves:

- the concrete bridge accepts a host-provided
  `OvStorageBridgeOptions::layerHandle`
  (`std::optional<ovstorage_cxx17::Stack>`) and derives its capabilities
  from the built layer's address roots;
- the `configPath` bridge-construction path builds through ovstorage's
  `StackConfig` loaders / `Stack::build()` API;
- built-in `file` backend `stat`/`read`/`materialize` succeeds through
  ovstorage;
- the `http` layer, loaded generically from an explicitly trusted plugin
  directory and pinned by the bridge, `stat`/`read`s a loopback HTTP server
  fixture;
- combined file + HTTP routing serves both backends under one bridge;
- CLI `materialize` copies one loopback HTTP asset to `--out` through
  StackConfig and verifies the resulting bytes;
- repeated bridge creation and destruction on the calling thread is safe;
- OpenUSD `_OpenAsset` composed HTTP stage loading through the ovstorage
  bridge.

Native `s3://` support ships: the ovstorage stack configuration
describes the `s3` layer (bucket, region, endpoint, compatibility
profile, requester-pays) and supplies credentials through the connection's
secret bundle; the bridge adopts
the built `ovstorage_cxx17::Stack` — either handed in programmatically or loaded
from a stack config file via `--stack-config <ovstorage.toml>`. The chained primary serves native
`s3://` identifiers through this stack route. Live-S3 stage composition is
gated by `OVS_USD_RESOLVER_LIVE_S3_STAGE_URL` (with optional
`_REGION`, `_ENDPOINT`, `_PROFILE`, `_COMPAT`, `_REQUESTER_PAYS` env
vars). It requires complete composition and can route mixed HTTPS dependencies
through the semicolon-separated `OVS_USD_RESOLVER_LIVE_S3_HTTP_ROOTS` list.

### Native S3 evidence boundary

The resolver stays agnostic to S3 vendors: bucket, region, endpoint,
compatibility profile, requester-pays behavior, and credentials are ovstorage
connection concerns. Version 0.1 makes narrower claims than the pinned
ovstorage provider can configure:

| Target | Resolver 0.1 status | Evidence boundary |
| --- | --- | --- |
| AWS S3 read and composition | release-qualified | The public Robot fixture opens through native `s3://`, composes its real HTTPS dependencies, and checks 264 prims, 7 used layers, 6 successful resolver opens, zero failed trace events, and zero composition errors. |
| Native-S3 write plumbing | preview behavior with targeted evidence | A credentialed loopback MinIO PUT/reopen check exercises capability discovery, secret attachment, export, and reopen. It is not an AWS-hosted write test or broad MinIO qualification. |
| MinIO, Cloudflare R2, Backblaze B2, and custom S3-compatible deployments | inherited ovstorage configuration capability; not resolver-release-tested | The S3 provider exposes these compatibility profiles and the live-smoke harness accepts their settings, but version 0.1 records no full resolver qualification for these platforms. |

Selecting a non-AWS profile does not add endpoint-specific code to the
resolver, and it does not make generic `https://` routes writable. The shipped
ovstorage HTTP provider remains read-only; S3 writes use a native `s3://`
route whose configured ovstorage backend advertises write capability.

The default ovstorage Hugging Face provider is read-only. The chained primary serves
`hf://` identifiers through a configured route. ovstorage's Hugging Face provider owns repository connections, optional
authentication, revision selection, and Hub/CDN redirect handling. The
deterministic `huggingface_stack_config` smoke builds a connection through the
generic StackConfig/plugin-directory path and verifies native route ownership
without network IO. The opt-in `live_hf_stage` smoke opens
`nvidia/Spark-AnomalyGen-USD` at revision
`0bbac7b7322afcfa0d58c837c17fddaee84d9b76`, requires known composed USD
layers and a minimum scene signature, and rejects resolver-visible HTTP
rewrites. It runs only when `OVS_USD_RESOLVER_RUN_LIVE_HF=1`.

That proof covers USD composition, not rendering. MDL files and textures in a
Hub repository are consumed by renderer/application subsystems outside this
resolver and need their own storage integration.

Bound-context retention through plain `UsdStage::Open` and `Reload` is tested
on the pinned Kit SDK above. Chained-primary default-context dispatch must be
requalified for every additional USD flavour; a shared version number alone
does not establish that behavior.

Windows materialization relies on a private per-user temporary-directory DACL;
see [configuration](configuration.md#materialization-directory-permissions).
Exclusive creation and lease cleanup do not imply owner-only Windows ACLs.
