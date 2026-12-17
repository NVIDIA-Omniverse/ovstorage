# Test Resolver

Start with:

1. [`docs/test-strategy.md`](../docs/test-strategy.md)
2. [`docs/local-verification.md`](../docs/local-verification.md)
3. [`docs/cli-reference.md`](../docs/cli-reference.md)

Required tests should not need GPUs, private endpoints, deployed services, or
cloud credentials.

Priority coverage:

- identifier parsing and normalization;
- OpenUSD `plugInfo.json` metadata guardrails;
- range-read modes (native, synthesized, unavailable), empty and heterogeneous
  roots, advisory aggregate versus live per-route queries, and consistent
  stat/read/materialize range metadata; use `address_root_discovery` and the
  C-source-gated `range_read_strategy` smoke for SDK-backed coverage;
- per-address write permission: `openusd_can_write_access` uses a fake bridge
  and the OpenUSD plugin to cover permission outcomes, parent order, traces,
  existing gates, and denial without a write; `ovstorage_write_access` checks
  the concrete bridge directly against an SDK-backed file root and skips as
  root. It exercises storage permissions directly. The OpenUSD smoke checks
  `CanWriteAssetToPath` dispatch;
- `openusd_primary_only_schemes` checks primary-only registration and opens
  layers across four schemes routed by a fake storage bridge;
- storage bridge capabilities, error mapping, stat, read, range-read, and
  materialization behavior;
- bridge-provided `MaterializedAsset` / `LocalLeaseHandle` behavior: local
  path safety, lease lifetime governs on-disk lifetime, dropping the
  `MaterializedAsset` releases the bridge-owned file, move-only semantics
  hold, and there is no `release()` path-detach verb — see
  `tests/unit/materialized_asset_tests.cpp` for the shape;
- resolver-side no-cache assertions: `ResolverStorage::materialize` calls
  go through the bridge every time (no resolver-owned byte cache short-circuits
  a repeat open of the same identifier). Separately test the opt-in,
  metadata-only Resolve-existence cache for status classification, TTLs,
  bounded eviction, concurrent coalescing, per-storage isolation, provider
  outer keys, and successful-write invalidation. Its entries, in
  `src/resolve_existence_cache.hpp`, have their own unit test for the bound,
  least-recently-used eviction and expiry
  (`tests/unit/resolve_existence_cache_tests.cpp`). When changing that header
  or the insert path in `src/storage.cpp`, also run its opt-in insert-cost
  micro-benchmark, which the default run skips because it reads the wall
  clock: `OVS_USD_RESOLVER_RUN_EXISTENCE_CACHE_BENCHMARK=1 ctest --test-dir
  build -R resolve_existence_cache -V`;
- resolver option defaults, validation, context-local scheme gates across
  resolve/open/stat/write (including no bridge call when disabled), bridge
  factory behavior, isolation-key label plumbing (host-facing label, never a
  cache partition selector), and trace sink behavior;
- remote relative joins;
- SDF format arguments;
- package and USDZ identifiers, including an absolute dependency that leaves a
  package through a second routed scheme;
- MDL module names and remote MDL file paths;
- local file fallback without ovstorage;
- SDK-backed `ovstorage_usd_resolver.search_path` smoke: host directory order,
  runtime changes on the next resolution and fresh open, retention in a stage
  held open across a change, relative entries, unchanged unset baseline,
  `PXR_AR_DEFAULT_SEARCH_PATH` preservation and clearing, default, explicit
  and bound context reach, empty/URI entry validation (including custom schemes) with
  `InvalidArgument` and no state change, and listener re-entry and concurrent
  setters; its `search_path_routed_local` mode routes every `file:` URL with
  local forms routed and composes a bare-name sublayer from the search path
  under a routed local anchor, a sibling of that name winning (#417);
- SDK-backed `ovstorage_usd_resolver.openusd_stat_scope` smoke (#415): bridge
  stats per layer open and reload inside and outside an
  `ArResolverScopedCache`, recorded by method and field mask, with
  `resolveVerifiesExistence` on and off, for a fixed remote scheme and an additional routed
  scheme; its bridge's existence stat reports the size only, so a metadata
  call answered from one fails; the counts for sublayers Pcp prefetches
  outside the scope are pinned, so update them deliberately;
- SDK-backed `ovstorage_usd_resolver.openusd_layer_open_overlap` smoke (#483):
  a bridge whose stat takes 50 ms proves, by taking OpenUSD's layer-registry
  lock from a second thread during every stat, that a stage open and unscoped
  layer opens make no stat under it, that the opens overlap (shown by holding
  the first layer stats until another layer's stat is in flight, not by a
  wall-clock bound, #499), and that a changed object is still detected and
  reloaded; it also covers a throwing
  bridge stat and a routed native path whose resolved spelling differs from
  the caller's (drive case on Windows); it takes about seven
  seconds, five of them one wait for a kept stat to expire;
- resolver registration and coexistence with the default filesystem resolver
  and legacy Omni USD resolver scheme ownership;
- the chained primary type: local parity with `ArDefaultResolver`
  (`primary_chained_smoke`, and cell by cell over every local path form under
  `KeepLocal` and `Route` in `primary_local_parity`; a new local form or a new
  recorded difference adds a row there), a recording fake downstream chosen through the
  host API for every forwarded call and unrouted identifier
  (`primary_chained_forwarding`), one that declares scoped caches
  (`primary_chained_forwarding_scoped`), remote calls when another primary is selected
  (`primary_chained_not_selected`), stage opens with a routed `msc://` layer
  outside the core list as a sublayer and as the root
  (`primary_chained_unadvertised`), strict routing of provider schemes,
  unknown schemes, drive letters, anchors and packages, with
  `ArDefaultResolver` and with a recording downstream
  (`primary_chained_routing`, `primary_chained_routing_forwarded`), and,
  SDK-backed, a root connected to a running `file` stack
  (`primary_chained_live_root`);
- the chained primary type's local identifiers (D-0019 items 8, 9 and 13):
  the no-SDK `local_identifier` unit test (local forms, UNC grammar, URL
  round trip, UDIM tile names, one named test per #271 rejection); per-form
  round trips, exact percent-encoding, the `file:` URL used only for routes,
  memory-mapped `.usdc`, atomic and failed saves, local write checks, #271's
  rejections at every entry point and local UDIM (`primary_local_local_forms`);
  network shares denied by default and refused late
  (`primary_local_shares_denied`) and allowed (`primary_local_shares_allowed`,
  a UNC round trip on Windows); and, SDK-backed, an alias onto a local root
  (`primary_local_alias`);
- the host API for the chained type's downstream
  (`host_api_primary_downstream_{default,by_type,by_name,errors}`): the
  `ArDefaultResolver` default with an `ArDefaultResolverContext` search path
  bound through the merged context, a choice by `TfType`, a choice by name,
  the refused late calls and the `InvalidArgument` cases;
- Kit's startup order with the chained primary type
  (`kit_shaped_primary_smoke`, ovstorage SDK and provider plugins): a host
  stack and storage, the merged context bound around an
  `ovstage_create_instance`-shaped capture, a stage over routed remote, local
  and unknown-scheme layers resolved through the right resolver, and a save
  that keeps every asset path's form. The C++ samples in
  `docs/primary-resolver-host-guide.md` compile in the OpenUSD test build
  (`ovstorage_usd_resolver_doc_samples`, plus `..._doc_host_samples` with the
  SDK); keep them complete translation units;
- fake ovstorage bridge reads, stats, errors, and ABI mismatch;
- direct-LayerHandle versus concrete-bridge canonical routing parity and
  authoritative per-address capability lookup;
- producer-level USDC `SdfLayer::Save` Update behavior and
  `UsdStage::Export` Replace behavior, including untouched-byte preservation
  and conditional-write conflict handling;
- writable staging ownership: private-directory permissions, exclusive target
  creation, suffix preservation, abandonment cleanup, and removal of OpenUSD
  sibling files after a real rename failure;
- optional real ovstorage `file://` bridge smoke with `OVS_OVSTORAGE_SDK_ROOT`;
- optional combined OpenUSD plus real ovstorage smoke when both SDKs are
  available (strict two-root loopback HTTP composition with exact scene
  signature and a missing-route negative control);
- deterministic Hugging Face StackConfig construction and native `hf://`
  route ownership with no network call when the ovstorage plugin artifacts are
  available;
- deterministic native-S3-plus-HTTPS host graph construction, including the
  core router, HTTP, and S3 plugin closure retained beyond registry teardown;
- verify each bridge stat names exactly the fields its caller reads
  (`bridge_contract`), including an empty mask for existence probes and
  permissions alone for the write-access fallback. In `existence_probe_listing`,
  check that listed and directly probed objects report the same entity tag as
  `ArAssetInfo.version`, and that a scoped stage open sends only listings and
  reads to the loopback server. This smoke needs the S3, cache and HTTP
  provider plugins;
- strict stage acceptance for every deterministic stage smoke: exact prim,
  used-layer, and successful-open sets plus zero failed traces and zero
  composition errors; live variants use configurable minimum signatures;
- two-storage live composition with an explicit stage context for each storage,
  in addition to binder-scoped trace isolation;
- CLI `doctor` setup JSON in all builds, plus loopback HTTP URI probe success
  through the real ovstorage bridge when the ovstorage SDK is available;
- CLI `materialize` success through the real ovstorage HTTP backend when
  the ovstorage SDK is available, plus a clear unavailable diagnostic
  otherwise;
- diagnostic CLI JSON and exact exit/code/category tuples, including the
  no-SDK fixed remote scheme gate (exit 4 `scheme_not_owned` for other
  schemes) plus the SDK-on unrouted doctor probe and successful trace envelope;
- credential redaction at the trace-callback boundary and in passive CLI text
  and JSON, using fake userinfo, generic and signed-URL-shaped query values,
  fragments, percent escapes, packages, SDF arguments, and provider messages.

Optional live smokes must be clearly marked as optional and manually triggered.

No-SDK CI runs on Linux x86_64/aarch64, Windows x86_64 and macOS arm64.
On Windows, run the commands below from an
MSVC developer environment and add `-G Ninja -DCMAKE_BUILD_TYPE=Release` to
configuration. No-SDK success does not qualify the SDK-backed plugin or wheels.

Current local test command:

```bash
cmake -S . -B build -DOVS_USD_RESOLVER_BUILD_TESTS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

To test additional schemes, select `OvStorageUsdPrimaryResolver` and
configure the stack to route the test identifiers. With an OpenUSD test build,
run `ctest --test-dir build-openusd -R openusd_primary_only_schemes --output-on-failure`
for deterministic fake-bridge coverage. Test a production route separately
with its provider and stack configuration.

Optional real ovstorage bridge command (ovstorage 0.3.x required, compiler
floor GCC 13+ / Clang 17+ / MSVC 19.40+):

Those are configure-time acceptance floors. The 0.1 qualified full-stack
baseline is GCC 13 on Ubuntu 22.04 Linux x86_64.

```bash
CXX=g++-13 CC=gcc-13 cmake -S . -B build-ovstorage \
  -DOVS_OVSTORAGE_REQUIRED=ON \
  -DOVS_OVSTORAGE_SDK_ROOT=/path/to/ovstorage/main-checkout
cmake --build build-ovstorage
ctest --test-dir build-ovstorage --output-on-failure
```

Optional combined OpenUSD plus ovstorage command:

```bash
python3 tools/dependencies/acquire_openusd_sdk.py \
  --output .deps/openusd/25.11.kit.4-gl.21081

CXX=g++-13 CC=gcc-13 cmake -S . -B build-openusd-ovstorage \
  -DOVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN=ON \
  -DOVS_OVSTORAGE_REQUIRED=ON \
  -DOVS_USD_SDK_ROOT=.deps/openusd/25.11.kit.4-gl.21081 \
  -DOVS_OVSTORAGE_SDK_ROOT=/path/to/ovstorage/main-checkout
cmake --build build-openusd-ovstorage
ctest --test-dir build-openusd-ovstorage --output-on-failure
```

Optional live/public HTTP stage command:

```bash
OVS_USD_RESOLVER_LIVE_HTTP_STAGE_URL=https://bucket.s3.region.amazonaws.com/path/root.usd \
ctest --test-dir build-openusd-ovstorage -R live_http_stage --output-on-failure
```

Leave the variable unset for normal deterministic checks; the test is skipped
by CTest when no live URL is configured.

Live scene smokes require complete composition: no composition errors, no
failed resolver traces, and configurable minimum prim/layer/open counts. Use
semicolon-separated `..._REQUIRED_PRIMS` for stable scene landmarks. HTTP can
add route spellings with `OVS_USD_RESOLVER_LIVE_HTTP_ROOTS`; native S3 can add
mixed HTTPS dependency roots with `OVS_USD_RESOLVER_LIVE_S3_HTTP_ROOTS`.
Credentialed S3 checks must attach credentials to the connection request;
setting a profile as ordinary layer config is not authentication. Treat CTest
status `Skipped` for an unset live URL as unavailable evidence, not a pass.
The 0.1 release qualification uses AWS S3. A run against MinIO, Cloudflare R2,
Backblaze B2, or a custom endpoint is optional provider-compatibility evidence
and does not broaden the release claim unless its scope and results are
recorded explicitly.

Optional pinned Hugging Face stage command:

```bash
OVS_USD_RESOLVER_RUN_LIVE_HF=1 \
ctest --test-dir build-openusd-ovstorage -R live_hf_stage --output-on-failure
```

The repository, immutable revision, expected composed layers, and minimum
scene signature are fixed in `tests/openusd/support/huggingface_fixture.hpp`.
Do not replace this with an `hf://` to HTTP rewrite or make the test depend on
renderer-side MDL/texture loading.

Windows SDK-backed tests require CMake 3.24+: 3.22 prepends the Kit DLL directories
to the child-process search path, and 3.24 reads the Kit release DLLs'
Authenticode image hash (their build identity). Use Ninja with a Release MSVC environment.
SDK acquisition tests (no network):

```bash
python3 -m unittest discover -s tools/dependencies/tests -v
```

`sdk-acquisition.yml` also extracts and verifies the pinned package on Linux
x86_64, Linux aarch64 and Windows x86_64. This does not qualify a plugin build.

The ordinary no-SDK CTest suite also runs `gil_release` and
`gil_release_daemon_exit`. These test the production GIL hook's shutdown gate
and a real PyDLL daemon-thread wait at interpreter exit. Use
`ctest --test-dir build -R 'gil_release' --output-on-failure` for the focused
check; no Python headers or providers are needed. Installed-wheel
`test_shared_stack.py` additionally checks that removing the hook makes the
GIL-held Python-layer open hit its subprocess watchdog.

The Python API ownership and error-path tests need only Python 3.10+; no SDK,
installed wheel, ovstorage package, or pytest is required. CMake registers them
as `ovstorage_usd_resolver.python_api` when it finds a compatible interpreter.
To run them directly:

```bash
python3 -m unittest discover -s tests/python -p test_api.py -v
```

`ovstorage_usd_resolver.python_front` needs only Python 3.10+ and runs

```bash
python3 -m unittest discover -s tests/python/front -p 'test_*.py' -v
```

`ovstorage_usd_resolver.python_front_rc8_contract` protects the separate
[0.2 front/native compatibility contract](../docs/python-wheels.md#frontnative-compatibility)
with real ctypes calls to an independent frozen API-1 fixture. No SDK or
installed ovstorage package is needed. After the normal test configure, run:

```bash
cmake --build build --target ovstorage_usd_resolver_rc8_core_fixture ovstorage_usd_resolver_wrong_api_core_fixture
ctest --test-dir build -R 'python_front' --output-on-failure
```

Standalone unittest discovery skips this fixture test without the CMake-provided
library paths; CTest supplies both. The fixture target also builds the live
C99/C++ declaration guards. It is not an installed OpenUSD/ovstorage integration
test. The SDK-backed `c_api_*` tests described below use the frozen rc8 header
against the current native core to check the producer side of the contract.

To check a built front wheel, run
`python tests/python/front/test_wheel.py --front-wheel dist/front/*.whl`.
Add `--kit-wheel dist/wheels/*.whl` to check module ownership across the set.

Optional local Python package validation builds `ovstorage_usd_resolver_python_test_host` with
`OVS_USD_RESOLVER_BUILD_PYTHON_BOOTSTRAP=ON`. Install the wheel in a fresh Python
environment, then run `tests/python/test_installed.py` with `--probe`, `--usd-sdk`
and `--provider-dir`. The test host links only USD. Document when `--no-deps`
and provisional source-built providers were used instead of released ovstorage.

With the Python bootstrap and tests enabled, `python_write_message` exercises
the public Python setters through real ctypes calls and `SdfLayer::Save` against
a writable fake bridge. It checks exact UTF-8 text, explicit clearing and empty
text clearing without an installed wheel or provider plugins. Run it with
`ctest --test-dir build-openusd-ovstorage -R '^ovstorage_usd_resolver.python_write_message$' --output-on-failure`.
With the SDK-backed provider directory also present, `python_default_storage_writes`
builds two `Storage` objects from TOML over different file roots, drives
`set_default_storage` and `with storage.bind()` through the real bootstrap, and
has a C++ probe (the nopy SDK has no `pxr` Python) open, edit and save stages
with nothing bound. One-argument registration and all deprecated scope
values must open and save through the default, and a bound storage must win.
`python_bootstrap` checks that deprecated C++ and bootstrap calls share one
process-wide warning while the canonical path stays quiet. Run them with
`ctest --test-dir build-openusd-ovstorage -R '^ovstorage_usd_resolver\.(python_default_storage_writes|python_bootstrap)$' --output-on-failure`.
The separate `python_api` test remains SDK-free.
Run `ctest --test-dir build-openusd-ovstorage -R '^ovstorage_usd_resolver\.python_close$' --output-on-failure`
to check public Python `Storage.close()` with a stat and materialization held
on the native stack and a binding still active.

## Verify the C entry point

From the repository root, use a native build with tests, OpenUSD and the
ovstorage SDK enabled. Run the `c_api_*` startup, refusal and shutdown tests
alongside the dependency, export, module and manifest checks.
`c_api_split-ar-build-mismatch` keeps the primary USD identity intact and
changes only the expected Ar identity. With a monolithic SDK it uses the
loaded host shim as the separate library.

```sh
ctest --test-dir build-native --output-on-failure \
  -R '^ovstorage_usd_resolver[.](c_api_.*|core_dependencies|core_ovstorage_exports|windows_core_exports_fixture|plugin_ovstorage_exports|json_subset|process_modules|build_info|build_info_writer)$'
```

From the maintainer checkout, qualify the staged C app in `tests/installed/c_app` with the matching host SDK
and an ovstorage provider directory containing the HTTP provider. This command
installs and relocates the native package and checks its manifest digests.
Linux qualification checks that the built and installed consumers load the
staged core by default and honor an explicit `LD_LIBRARY_PATH` override.

```sh
python tools/release/test_native_package.py --build build-native \
  --usd-sdk "$USD_SDK" --provider-dir "$PROVIDER_DIR"
```

For the installed Kit wheel's usd-core coexistence test, use the wheel consumer
environment with the host SDK on the loader path. Set `HOST_SHIM` to the built
host shim library and `PROVIDER_DIR` to the matching ovstorage provider directory.
The required-mode flag fails the test if usd-core is missing.

```sh
python -m pip install usd-core
python tests/python/test_core_usd_core.py --probe "$HOST_SHIM" \
  --provider-dir "$PROVIDER_DIR" --require-usd-core
```

See the [C application test matrix](../docs/test-strategy.md#c-application-initialization).
