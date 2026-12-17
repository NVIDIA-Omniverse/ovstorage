# Build the resolver for your USD host

No native resolver wheels are published; the release publishes only the
pure-Python [front wheel](python-wheels.md) to PyPI. Build the native resolver from source for the application that owns OpenUSD. The ovstorage
library publishes its own packages; installing `ovstorage` alone does not
install this resolver.

Run the commands here from the **resolver component root**, the directory
containing its `CMakeLists.txt` and README. In a combined checkout, first run
`cd ovstorage-usd-resolver`. The sibling `../ovstorage` is the storage component
root; it contains `ovstorage-c-source/`.

## Select the host SDK

Point the build at the host's installed OpenUSD SDK with `-DOVS_USD_SDK_ROOT=<sdk>`. `cmake/DetectUsdSdk.cmake` describes the SDK from its own files (`pxrConfig.cmake`, `cmake/pxrTargets*.cmake`, `include/pxr/pxr.h` and the optional `.ovs-openusd-sdk.json` receipt); nothing about the library name, namespace or version is assumed. Configuration accepts a layout and `PXR_VERSION` pair only when it has release evidence:

| Layout | Exported primary target | `PXR_VERSION` | Evidence |
| --- | --- | --- | --- |
| monolithic: one `<prefix>usd_ms` library, e.g. NVIDIA Kit `ov` (`libov_25.11usd_ms.so`, namespace `ov`) | `usd_m` | `2511` | public source-build pin `0.25.11.kit.4-gl.21081`; see [the compatibility matrix](compatibility-matrix.md) |
| split: one library per module, e.g. stock `pxr` (`libusd_usd.so`, `libusd_sdf.so`, ..., namespace `pxr`) | `usd` (also linkable as `usd_m`) | `2511` | Kit binary packages built against Kit's revision-20 stock OpenUSD `0.25.11-20`; see [the compatibility matrix](compatibility-matrix.md) |

Configuration fails with a message naming the SDK's flavour when the SDK exports neither `usd_m` nor `usd`, exports them as static libraries (the plugin must share the host's USD runtime), names a library that is missing, disagrees with its own receipt, or reports different `PXR_VERSION` values in `pxrConfig.cmake` and `pxr.h`. A recognized layout at another `PXR_VERSION` is also rejected; `-DOVS_USD_ALLOW_UNQUALIFIED_SDK=ON` builds against it with a warning, as an unqualified source port that needs the validation in [local verification](local-verification.md) before anyone ships it.

The configure log prints the result (`-- OpenUSD SDK: monolithic OpenUSD PXR_VERSION 2511 (namespace 'ov', lib/libov_25.11usd_ms.so) [qualified, ...]`) and records it in these cache variables, which the native package and wheel install rules consume:

| Variable | Meaning |
| --- | --- |
| `OVS_USD_SDK_LAYOUT` | `monolithic` or `split` |
| `OVS_USD_SDK_PRIMARY_TARGET` | `usd_m` or `usd`; resolver targets link `usd_m`, an alias of `usd` for split SDKs |
| `OVS_USD_SDK_PRIMARY_LIBRARY` | the primary runtime library CMake imports, relative to `OVS_USD_SDK_ROOT` |
| `OVS_USD_SDK_LIBRARIES` | every USD library whose build identity the native package records, relative to `OVS_USD_SDK_ROOT` |
| `OVS_USD_SDK_PXR_VERSION` | `PXR_VERSION`, e.g. `2511` |
| `OVS_USD_SDK_PXR_NS`, `OVS_USD_SDK_PXR_INTERNAL_NS` | the SDK's C++ namespace and the versioned internal namespace that tags every USD symbol |
| `OVS_USD_SDK_QUALIFIED` | `TRUE` for a qualified pair, `FALSE` under the opt-in |

The libraries named are those CMake links for the build type, chosen by CMake's imported-configuration rule, `CMAKE_MAP_IMPORTED_CONFIG_<CONFIG>` included. When the host has already imported the USD targets, from this SDK or through another path to it, each library they link must be the SDK's own file or carry the same build identity (falling back to the file SHA-256 for a library that records none); configuration fails otherwise.

NVIDIA Kit SDKs ship TBB, OpenSubdiv, Alembic, draco and Imath as bare libraries without CMake packages. `cmake/NvidiaKitUsd.cmake` imports each of those that the SDK's exported targets reference, from the SDK's own `lib/` and `bin/` directories. An SDK that relies on separately installed dependency packages is not handled yet.

A qualified flavour is a build-system statement, not ABI compatibility with a particular host. Build against the host's exact SDK: matching headers, library build, architecture, build configuration, compiler ABI and C++ runtime. Do not load a second incompatible USD runtime. The optional Python wheel additionally accepts only the nopy monolithic `0.25.11.kit.4-gl.21081` receipt ([Python wheels](python-wheels.md)).

The acquisition helper downloads the pinned package for the native host:

```sh
python3 tools/dependencies/acquire_openusd_sdk.py --output .deps/openusd/25.11.kit.4-gl.21081
```

The helper is a thin wrapper over `tools/dependencies/packman_archive.py`, which holds no pins. It fetches a Packman archive by name, version and SHA-256, refuses any other bytes, restores the Windows symlink reparse records that a Windows-packed archive leaves as placeholder files on Linux, checks a caller-supplied layout and writes a caller-named provenance marker. Use it for another archive that needs the same handling, from Python or from the command line:

```sh
python3 tools/dependencies/packman_archive.py --name <package> --version <version> \
  --sha256 <hex> --base-url <remote> --output <dir> [--marker <file>] [--require <relative-path> ...]
```

Marker names starting with `.ovs-` belong to this repository's pinned acquisition tools, and the command line refuses them. CMake reports an SDK carrying `.ovs-openusd-sdk.json` as having the repository acquisition receipt, and only `acquire_openusd_sdk.py` writes that receipt for the release-validated SDK. The SHA-256 is the only trust check: extraction follows symlink members inside the archive, so pin only an archive you would trust as code.

There is no pinned macOS SDK. macOS core/CLI portability tests do not establish
support for a macOS OpenUSD plugin. See [local verification](local-verification.md)
for acquisition details, SDK layout and diagnostic checks.

## Build and test

Install CMake 3.22+ for native builds (3.24+ on Windows, to read the Authenticode image hash that recognizes a signed copy of a USD DLL without a CodeView record; with older CMake a native consumer accepts only the DLL's exact build-time bytes; the Python wheel build requires CMake 3.24+ on every platform), Python 3.10+ and a compiler accepted by the ovstorage bridge:
GCC 11+, Clang 17+, Apple Clang 16+ (Xcode 16), or MSVC 19.38+. These are
configure-time floors for the concrete bridge with user-supplied ovstorage
sources or an SDK. macOS CI covers no-SDK core/CLI builds and does not exercise
that bridge configuration. No Kit SDK, provider bundle, OpenUSD plugin, wheel,
or prebuilt artifact is qualified on macOS. Compiler acceptance is not a guarantee
that its runtime matches the host. Linux also needs the SDK's OpenGL/X11 link
dependencies; on Ubuntu these include `libgl1-mesa-dev`, `libsm-dev`,
`libice-dev`, `libx11-dev` and `libxext-dev`.

Clang and MSVC retain their prior floors pending native minimum-version
validation of the C++17 bridge. The port's local compiler evidence covers
GCC 11.4 and GCC 13; accepting other compilers does not establish test evidence.

Use an ovstorage **library** SDK that contains `ovstorage_cxx17.hpp`. CMake
checks the API surface, not a version: its floor is library 0.4.0, and this
revision is built and qualified against the 0.5 line, which the release
metadata (`pyproject.toml`, `combined-source.json`) requires as
`>=0.5.0,<0.6.0`. CI qualifies against the ovstorage 0.5.0 candidate named by
`.github/ovstorage-pin.json` until ovstorage 0.5.0 is released. Take the C API
sources and the providers from the same ovstorage commit: providers from the
0.5 line do not load into a bridge built from 0.4 sources. The public combined
repository tag `v0.4.0` still bundles library 0.3.0 and lacks this header, so
its bundled sources cannot configure this revision's required bridge. See the
[library version and API floor](compatibility-matrix.md#ovstorage-version-and-api-floor).
The commands below require compatible library sources and providers staged in
the storage component root. Every resolver translation unit uses C++17,
including the bridge through the header-only wrapper.
The resolver compiles the C API; provider plugins remain external and
must match its plugin ABI. Obtain providers from the corresponding storage
build or published ovstorage package, not an arbitrary newer version. The
Python library exposes its provider directory as `ovstorage.bundled_plugins_dir()`.
CMake registers provider-backed CTests only when it finds a provider directory
at configure time. It uses `<OVS_OVSTORAGE_SDK_ROOT>/plugins` when that
directory exists and falls back to `<OVS_OVSTORAGE_SDK_ROOT>/dist/plugins` only
when it does not. Pointing a storage at the Python package's provider directory
alone does not register those tests. Stage the matching providers into
`plugins/` first, then configure (or reconfigure) CMake. Do not rely on the
`dist/plugins` fallback for a source-built storage distribution: it also holds
test-only conformance plugins.

Use one of the following, run from the resolver component root. For a
source-built storage distribution, build it with its own prerequisites, then
copy only its runtime providers into a fresh `plugins/`:

```sh
make -C ../ovstorage dist
python3 tools/dependencies/stage_ovstorage_providers.py --ovstorage-root ../ovstorage
```

The prebuilt-provider alternative requires a package built from the same
ovstorage revision as the C API sources: select by commit. In a combined
checkout or archive, that is the commit the root `SOURCE_PROVENANCE.json`
records as `components.ovstorage.source_sha`. In a standalone checkout
reproducing wheel qualification, it is the 0.5.0 candidate
`.github/ovstorage-pin.json` names. Until ovstorage 0.5.0 is published, use the
source build above or a wheel built from that commit. An RC distribution wheel
is versioned `0.5.0` whichever candidate it was built from, so its filename
does not identify the commit; the provider wheel CI builds from the pinned
commit is versioned `0.5.0.devN+<sha>`. Install the exact wheel you chose, in a
Python environment:

```sh
python3 -m pip install /path/to/wheels/<chosen-ovstorage-wheel>.whl
python3 -c "import ovstorage, shutil; shutil.copytree(ovstorage.bundled_plugins_dir(), '../ovstorage/plugins')"
```

The `make` route assumes a POSIX shell with GNU Make; an MSVC developer shell
does not provide `make`. On Windows, use the prebuilt-provider route, or build
the storage distribution with the storage component's own instructions and then
run the same staging helper. Run the Python commands with `python` where
`python3` is unavailable.

Both methods stop with an error if `plugins/` already exists, so they cannot
silently mix provider versions. To restage or switch between them, delete
`../ovstorage/plugins` first, stage again, and reconfigure CMake. For a
standalone checkout, replace `../ovstorage` with the matching storage component
root. See [SDK layouts](local-verification.md#ovstorage-sdk-layout) for fixture
discovery and [configuration](configuration.md) for trusted runtime providers.

From the resolver component root in the combined checkout, on Linux:

```sh
CC=gcc-13 CXX=g++-13 cmake -S . -B build-host -DCMAKE_BUILD_TYPE=Release \
  -DOVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN=ON \
  -DOVS_USD_RESOLVER_BUILD_TESTS=ON \
  -DOVS_USD_RESOLVER_BUILD_EXAMPLES=ON \
  -DOVS_OVSTORAGE_REQUIRED=ON \
  -DOVS_USD_SDK_ROOT="$PWD/.deps/openusd/25.11.kit.4-gl.21081" \
  -DOVS_OVSTORAGE_SDK_ROOT="$PWD/../ovstorage"
cmake --build build-host --parallel
ctest --test-dir build-host --output-on-failure
```

In a standalone checkout, replace the storage path with the matching storage
component root. On Windows, use a developer shell for the matching MSVC
toolchain, a single-configuration generator such as Ninja, and absolute SDK
paths with the same CMake options; omit the Unix compiler assignments.

Tests depend on available SDKs/providers, and the core suite alone does not
prove provider-backed composition. List the registered tests with
`ctest --test-dir build-host -N`. With providers staged and the default schemes,
the list includes `ovstorage_usd_resolver.embed_example`,
`ovstorage_usd_resolver.cli_stack_config_doctor` and
`ovstorage_usd_resolver.host_api_openusd`; if they are missing, CMake did not
find a provider directory. In the test output, `live_*` tests without their
opt-in configuration report as skipped, not passed. Use the
[local verification guide](local-verification.md) to exercise loopback HTTP
composition and the embedding example with matching providers. Live-provider
tests are separate opt-in checks with their own configuration and evidence.

## Remote scheme routing

The build fixes the core remote scheme list at `s3`, `http`, `https` and
`hf`. A storage can narrow that list with `ResolverOptions::remoteUriSchemes`.
CMake ignores the removed `OVS_USD_RESOLVER_URI_SCHEMES` option and issues
a warning referring to #467.

Select `OvStorageUsdPrimaryResolver` as OpenUSD's primary resolver. It serves
enabled remote schemes through matching ovstorage routes. For another scheme,
such as `az` or `omniverse`, configure a provider and a route that claims the
identifier. The primary can use that route without rebuilding the plugin.
Available operations depend on the route's capabilities. If another OpenUSD
plugin registers a URI resolver for the scheme, OpenUSD dispatches it there.

## Install and integrate

For a relocatable local CMake installation, enable
`OVS_USD_RESOLVER_INSTALL_NATIVE=ON` in a separate build and follow
[native installation](native-package.md). This does not publish a package.
The [optional local Python package](python-wheels.md) provides a ctypes
bootstrap and has stricter pinned-SDK receipt requirements.

Register the built plugin metadata before the host's first OpenUSD resolver
use. For standalone processes, set `PXR_PLUGINPATH_NAME` to the built plugin's
`plugInfo.json` as shown in [Standalone Usage](configuration.md#standalone-usage). Supply the matching USD runtime loader paths, construct a resolver storage
with a storage bridge, and bind its context on threads performing USD work. Keep
the storage and provider lifetimes valid for the stages using them. Follow
[the embedding example](../examples/embed_resolver/) and
[OpenUSD integration guide](../.agents/integrate-openusd.md); verify remote
composition in the actual host before claiming integration.
