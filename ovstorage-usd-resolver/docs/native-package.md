# Native CMake package

The preview native install surface targets Linux x86_64/aarch64 and Windows
x86_64. Its only resolver libraries are the shared core and OpenUSD plugin.
The package also installs public headers, plugin metadata, the diagnostic CLI,
CMake integration files and notices. Windows includes import libraries for
the two DLLs. Resolver packages ship no static libraries.
The USD SDK and ovstorage provider libraries remain external. Python bootstrap
and wheels use a separate build and install component.

The 0.2 Kit Packman package contains this `native` install component plus
`PACKAGE-INFO.yaml` at the archive root. Each flavour uses Kit's exact stock or
Rendering OpenUSD SDK for each platform and configuration: Linux x86_64,
Linux aarch64 and Windows x86_64, each with separate release and debug packages.
The 7z contains the install tree directly, without an extra enclosing directory. USD and ovstorage provider libraries remain external;
the package metadata records the SDK and dependency identity. See the
[0.2 compatibility matrix](compatibility-matrix.md#02-kit-binary-packages).
The public source-build example below retains the nopy SDK target.

The prefix's `licenses/` directory contains `LICENSE`, `NOTICE`,
`THIRD_PARTY_NOTICES.md`, and `tomlc17-LICENSE` for the parser compiled into
the plugin library's private copy of the ovstorage C runtime. Installed
ovstorage headers retain their upstream notices.

Run from the resolver component root with the prerequisites in the
[source build guide](building.md). Use a single-configuration Release generator
and a supported compiler. Use an ovstorage **library** source SDK containing
the header-only `ovstorage_cxx17.hpp` wrapper: the floor is library 0.4.0, and
this revision is built and qualified against the 0.5 line.
The public repository tag `v0.4.0` bundles library 0.3.0 and lacks this header;
see [SDK availability](compatibility-matrix.md#ovstorage-version-and-api-floor).

```sh
cmake -S . -B build-native -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DOVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN=ON \
  -DOVS_USD_RESOLVER_BUILD_TESTS=ON \
  -DOVS_USD_RESOLVER_BUILD_EXAMPLES=ON \
  -DOVS_OVSTORAGE_REQUIRED=ON \
  -DOVS_USD_RESOLVER_INSTALL_NATIVE=ON \
  -DOVS_USD_SDK_ROOT=/path/to/exact/kit-sdk \
  -DOVS_OVSTORAGE_SDK_ROOT=/path/to/ovstorage-library-0.5-sdk
cmake --build build-native
cmake --install build-native --prefix /path/to/resolver-sdk --component native
```

The ovstorage C API must be built from sources. A prebuilt C API library is
rejected to avoid an untracked runtime dependency. Native and wheel install
options must not be enabled in the same build directory. The default build
continues to provide the original build-tree CLI and tests; installation uses
a separate CLI with relative plugin discovery.

## C applications

A C99 application can attach its existing ovstorage stack through the core
library. The application compiles ovstorage's `src/*.c` into its own binary
with hidden visibility and uses the matching `include/` from the same source
tree: the ovstorage SDK package's `c-source/src` and `c-source/include`. Follow
“Embedding ovstorage in a library” in `ovstorage-c-source/README.md` of an
ovstorage source checkout.
The resolver package supplies neither those C sources nor a linkable ovstorage
C runtime. Building the application requires no OpenUSD headers or SDK. At
run time the host supplies the matching OpenUSD library and the stack's providers.
The package also installs the ovstorage headers it was built with under
`include/ovstorage/`. No exported target uses them and they match only the
ovstorage release in `build-info.json`; build against the headers from the
same tree as the C sources.

Set `OVS_USD_RESOLVER_PACKAGE` to the native package prefix. For an existing
executable target named `my_app`, include the standalone CMake helper (CMake
3.20 or later), link its imported target and stage the runtime after linking.
On Linux the helper prepends the staged `$ORIGIN`-relative library directory
to the build and install search paths. With the usual ELF `RUNPATH`, the
application finds the staged core by default. Setting `LD_LIBRARY_PATH` can
select another installation. The loaded core looks for the manifest and
plugin in that installation, so use a compatible runtime when overriding it.

```cmake
include("${OVS_USD_RESOLVER_PACKAGE}/cmake/ovstorage_usd_resolver.cmake")
target_link_libraries(my_app PRIVATE ovstorage_usd_resolver::core)
ovstorage_usd_resolver_stage(my_app)
```

Ship the staged `ovstorage-usd-resolver/` directory beside the executable.
To choose another relative directory, use
`ovstorage_usd_resolver_stage(my_app DESTINATION <dir>)`. Preserve these paths
inside that directory.

| File | Linux | Windows |
| --- | --- | --- |
| Runtime manifest | `build-info.json` | `build-info.json` |
| Core library | `lib/libovstorage_usd_resolver_core.so` | `lib/ovstorage_usd_resolver_core.dll` |
| OpenUSD plugin library | `lib/libovstorage_usd_resolver.so` | `lib/ovstorage_usd_resolver.dll` |
| OpenUSD plugin metadata | `plugin/plugInfo.json` | `plugin/plugInfo.json` |

Include `<ovstorage_usd_resolver/ovstorage_usd_resolver.h>` and check that
`ovstorage_usd_resolver_get_api_version()` matches `OVSTORAGE_USD_RESOLVER_API_VERSION`.
Before creating the first renderer or opening a stage, call
`ovstorage_usd_resolver_initialize(&handle, openusd_path)`. Pass a writable
`OvStoragePlugin_LayerHandle` from `ovstorage_export_handle()` and the full
UTF-8 path the host reports for its loaded OpenUSD library (for example,
`ovstage_usd_get_openusd_library_path().ptr`). Only `INVALID_ARGUMENT` leaves
the handle with the caller. Every other result consumes and clears the pair.

Before loading the plugin by full path, the core checks the runtime manifest
and listed files. It verifies the loaded OpenUSD library's name and build
identity and checks for a second module with the same name. For a split SDK,
the host supplies the path to `usd` and the core also checks the loaded `ar`
library against the manifest. On success, `OvStorageUsdPrimaryResolver`
is primary and the stack serves default contexts and all unbound calls — reads
and writes alike.

Release stages and assets, then call `ovstorage_usd_resolver_shutdown(&live_leases)`
with an `int32_t` count. Shutdown clears the default, drains in-flight calls
and releases the adopted stack. If leases remain, release their owners before
tearing down storage providers. For any non-OK result,
`ovstorage_usd_resolver_get_last_error()` gives the calling thread's diagnostic.

Clients that must also load older API 1 cores can use the original exports
`ovstorage_usd_resolver_api_version()` and `ovstorage_usd_resolver_last_error()`.
They return the same values. The shorter `OVS_USD_RESOLVER_` prefix remains
valid for the version and all statuses.

| Status (prefix `OVSTORAGE_USD_RESOLVER_`) | Value | Meaning |
| --- | ---: | --- |
| `OK` | 0 | The call succeeded. |
| `INVALID_ARGUMENT` | 1 | The handle is malformed, the path does not identify a loaded library, or the core lacks ovstorage handle support. |
| `NOT_FOUND` | 2 | The runtime manifest is missing or invalid, or a listed file is missing or outside the runtime directory. |
| `BUILD_MISMATCH` | 3 | A required OpenUSD library's name or build identity differs from the manifest, its identity is unavailable, or the split SDK's `ar` library is missing. |
| `TWO_OPENUSD` | 4 | Two loaded modules share the expected name of the primary OpenUSD library or the split SDK's `ar` library. |
| `ABI_MISMATCH` | 5 | The exported stack uses an incompatible ovstorage plugin ABI. |
| `LATE` | 6 | OpenUSD already selected a different primary resolver. Initialize earlier in host startup. |
| `ALREADY_INITIALIZED` | 7 | A previous initialization is still active. |
| `LEASES_LIVE` | 8 | Shutdown released the stack while materialization leases were still live. The count reports how many. |
| `INTERNAL` | 99 | Plugin loading, installation or another internal operation failed. Consult the diagnostic. |

### Runtime manifest

The native package and Kit wheel share `build-info.json` schema 1.
`schema` and `api_version` are integers for the manifest format and public C
API respectively. `resolver_version` and `flavour` identify the resolver
release and build flavour. The `openusd` object records the SDK `package`,
`version`, `layout` (`monolithic` or `split`), and the primary library's
`library_name` and `build_id`. Split SDKs also record `openusd.ar.library_name`
and `openusd.ar.build_id`. On Linux, each library name is the ELF SONAME when
present and otherwise the filename. The `ovstorage` object records the
SDK `version` and integer `plugin_abi`. Each `runtime_files` array entry has a
runtime-root-relative `path` and the `sha256` digest of the installed bytes.
Package qualification verifies those digests.

## C++ hosts

The `OvStorageUsdResolver` CMake package exports two targets,
`ovstorage::usd_resolver_core` and `ovstorage::usd_resolver_openusd`. Link the
latter for both `ovstorage_usd_resolver/host.hpp` and
`ovstorage_usd_resolver/openusd_host.hpp`. It supplies the OpenUSD and resolver
core dependencies and links the plugin shared library named in `plugin/plugInfo.json`.
Here `my_host` already compiles ovstorage's C sources.

```cmake
find_package(OvStorageUsdResolver 0.2.0 EXACT REQUIRED CONFIG)
target_link_libraries(my_host PRIVATE ovstorage::usd_resolver_openusd)
```

Pass `-DCMAKE_PREFIX_PATH=/path/to/resolver-sdk` and
`-DOVS_USD_SDK_ROOT=/path/to/exact/kit-sdk` at consumer configuration.
`OvStorageUsdResolver_PLUGIN_DIR` identifies the installed `plugin/` directory.
For manual startup, call `registerResolverPlugin(dir, false)` with that
directory, then `ArSetPreferredResolver(kPrimaryResolverTypeName)` before the
first `ArGetResolver()`. Call `verifyResolverDispatch()` to confirm that OpenUSD
selected `OvStorageUsdPrimaryResolver`, the only resolver type in the package.
Retain the resolver storage and propagate contexts to host workers as described
in the [host guide](primary-resolver-host-guide.md).

The C++17 host compiles ovstorage's C sources into its own binary with hidden
visibility, using the headers from the same source tree. It builds its stack,
calls `ovstorage_export_handle`, and passes the resulting
`OvStoragePlugin_LayerHandle` to `createStorageForSharedStack`. Declared in
`host.hpp`, this plugin entry point imports the handle with the plugin's private
C runtime. Both copies must report the same ovstorage plugin ABI. Compare the
host's `ovstorage_get_plugin_abi_version()` with `ovstorage.plugin_abi` in
`build-info.json`. After the call, the host still owns the exported handle
only on `InvalidArgument`. Every other result consumes it.

Same-copy adoption with `createStorageForStack` and direct bridge construction
with `ovstorage_stack_bridge.hpp` are available only in source builds linking
the static host and bridge targets, respectively. Package consumers migrate
from either path by exporting the host's stack to the plugin. The next section
says what that changes for Kit.

Link one C runtime copy per binary. On Linux, global `ovstorage_*` runtime
symbols can capture calls from another copy. Compile the C sources with
`-fvisibility=hidden` to keep those symbols private in the host,
including an executable linked with `--export-dynamic` and any shared library
linked at startup or opened with `RTLD_GLOBAL`. Check dynamic exports with
`nm -D --defined-only`. Provider plugins and Python extension modules expose
`ovstorage_plugin_*` helpers under `RTLD_LOCAL`. On Windows, keep the runtime
functions private to their DLL. Accept handles only from trusted code in the
same process because the plugin calls through the handle's function table.

### Consumers of the removed static targets

Earlier candidates installed three static libraries: `libovs_ovstorage_capi.a`,
`libovstorage_usd_resolver_ovstorage_bridge.a` and
`libovstorage_usd_resolver_host.a`, with `.lib` forms on Windows. They are the
CMake targets `ovs_ovstorage_capi`, `ovstorage_usd_resolver_ovstorage_bridge`
and `ovstorage_usd_resolver_host` (`ovstorage::usd_resolver_capi`,
`ovstorage::usd_resolver_ovstorage_bridge` and `ovstorage::usd_resolver_host`
in the CMake package). No package ships them now. Kit's
`ovstorage_usd_resolver_ov.BUILD`, which imports the Rendering flavour's package,
and the BUILD file for the stock flavour import all three. Kit makes the
following changes in its own repository, in its re-pin to the first candidate
cut after this change:

1. Both BUILD files stop importing the three targets and import only the
   package's shared libraries: the plugin and the core.
2. The adoption moves out of `omni.storage.stack`, which links no OpenUSD and
   serves both flavours, so it cannot link a plugin tied to one flavour's
   OpenUSD. It moves into `omni.runtime.storage` and `omni.runtime.storage.ov`,
   which already link the stock and Rendering plugin builds. They take the
   stack from `omni_storage_stack_export` and call `createStorageForSharedStack`
   with it, replacing `createStorageForStack`. The alternative is for this
   resolver to export the entry point from an OpenUSD-free library. The
   packages do not do that today: `createStorageForSharedStack` is in the
   plugin.
3. `omni.storage.stack` compiles ovstorage's C sources with the matching headers
   and hidden visibility into its own binary. It used to receive that C runtime
   through the static host target.
4. `HostAttach.cpp` and the Python `activate()` change with the move, since
   they attach the resolver through the host target.

The reference host consumer, `tests/installed/host_consumer.cpp`, shows the call
sequence: `ovstorage_export_handle`, then `createStorageForSharedStack`, dropping
the exported reference only when it returns `InvalidArgument`.

On Linux, the core and plugin libraries export only explicitly annotated entry
points and required type metadata, enforced by the version script; see the
[native export surface](api-stability.md#native-export-surface). macOS uses
visibility annotations without an export allowlist and can expose additional
class members.
These exports retain the preview API posture and carry no C++ ABI guarantee.

The package identifies the USD build it was compiled against by each USD library's build identity: the ELF GNU build-id note on Linux, on Windows the PE CodeView record (PDB GUID and age) or, for a DLL linked without one (Kit's release DLLs), its Authenticode PE image hash (the SHA-256 digest an Authenticode signature signs, which leaves out the CheckSum, the Certificate Table entry and the certificates), and the Mach-O `LC_UUID` on macOS. `find_package` accepts a host SDK whose libraries carry the same identities, so a signed or stripped copy of the same build passes, and it rejects a different build and a conflicting pre-existing `usd_m` target. A library without a build identity (not an ELF, PE or Mach-O image, or one without the note or load command) is identified by its file SHA-256 instead, and configuration prints a message naming that fallback; native and Kit qualification fail if the real SDK library falls back. A library whose bytes are exactly the build-time file's is always accepted. Reading the Authenticode hash needs CMake 3.24 or newer; older CMake identifies such a DLL by its file SHA-256, with a message saying why, so it accepts the exact build-time DLL but not a signed copy. The config exposes `OvStorageUsdResolver_USD_LIBRARIES`, `OvStorageUsdResolver_USD_BUILD_IDS` and, as provenance, the build-time files' `OvStorageUsdResolver_USD_SHA256`; the Kit package's `PACKAGE-INFO.yaml` records `OpenUSD Library`, `OpenUSD Library SHA256` and `OpenUSD Library Build ID`. Both records come from configuration (the build's CMake cache keeps the primary library's `OVS_USD_SDK_PRIMARY_LIBRARY_SHA256` and `OVS_USD_SDK_PRIMARY_LIBRARY_BUILD_ID`), so they name the same build, and Kit packaging fails if the SDK library it packages against is no longer that build.
This is an exact-host check, not a general C++ ABI guarantee: compiler, runtime,
architecture, configuration and the full USD SDK must still match. The package
version check accepts only the exact resolver version. macOS native packages
and arbitrary OpenUSD distributions are not qualified.

The prefix can be moved after installation. On Linux, libraries use relative
rpaths and the CLI is in `bin/`. On Windows, the CLI is in `lib/` beside its
resolver DLLs. The host must expose the exact SDK's `lib`, `bin`, and
`plugin/usd` runtime directories to its loader. Providers are explicitly loaded
from a trusted external directory; they are not part of this install tree.

Package qualification fails if a native SDK, Kit Packman package or wheel
contains a static library. Native CI relocates the install prefix and builds
the embedding example and a C++17 shared-library host outside the source tree.
Both compile the matching ovstorage C sources and link the installed plugin
through `find_package`. CI checks HTTP composition, installed CLI discovery,
wrong-SDK and conflicting-host-target rejection, and exported-handle adoption
by the shared-library host. On Linux the check fails if that host exports an
`ovstorage_*` symbol. A separate C99 application exercises the staged core API.

To reproduce the installed-consumer checks locally on Linux after the build
and install above, run from the resolver component root. Use the same compiler
and exact SDK, and a matching provider directory containing the HTTP provider:

```sh
resolver_sdk=/path/to/resolver-sdk
usd_sdk=/path/to/exact/kit-sdk
providers=/path/to/ovstorage-library-0.5-sdk/plugins
ovstorage_c=/path/to/ovstorage-library-0.5-sdk/c-source
consumer_work=$(mktemp -d)
cp tests/installed/CMakeLists.txt tests/installed/host_consumer*.cpp "$consumer_work/"
cp examples/embed_resolver/embed_resolver.cpp "$consumer_work/"
cmake -S "$consumer_work" -B "$consumer_work/build" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH="$resolver_sdk" -DOVS_USD_SDK_ROOT="$usd_sdk" \
  -DOVS_OVSTORAGE_C_SOURCE_DIR="$ovstorage_c/src" -DOVS_OVSTORAGE_INCLUDE_DIR="$ovstorage_c/include"
cmake --build "$consumer_work/build"
export LD_LIBRARY_PATH="$resolver_sdk/lib:$usd_sdk/lib:$usd_sdk/bin:$usd_sdk/plugin/usd${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
build-native/ovstorage_usd_resolver_embed_example_smoke \
  "$consumer_work/build/installed-consumer" "$resolver_sdk/plugin" "$providers"
"$consumer_work/build/installed-host-consumer" "$resolver_sdk/plugin" "$consumer_work"
```

On Windows x86_64, run the equivalent from PowerShell in a developer shell for
the same MSVC toolchain. The SDK and resolver runtime directories go on `PATH`,
and the providers are the matching Windows DLLs:

```powershell
$resolver_sdk = "C:\path\to\resolver-sdk"
$usd_sdk = "C:\path\to\exact\kit-sdk"
$providers = "C:\path\to\ovstorage-library-0.5-sdk\plugins"
$ovstorage_c = "C:\path\to\ovstorage-library-0.5-sdk\c-source"
$consumer_work = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid())
New-Item -ItemType Directory $consumer_work | Out-Null
Copy-Item tests\installed\CMakeLists.txt, tests\installed\host_consumer*.cpp, `
  examples\embed_resolver\embed_resolver.cpp -Destination $consumer_work
cmake -S $consumer_work -B "$consumer_work\build" -G Ninja -DCMAKE_BUILD_TYPE=Release `
  "-DCMAKE_PREFIX_PATH=$resolver_sdk" "-DOVS_USD_SDK_ROOT=$usd_sdk" `
  "-DOVS_OVSTORAGE_C_SOURCE_DIR=$ovstorage_c\src" "-DOVS_OVSTORAGE_INCLUDE_DIR=$ovstorage_c\include"
cmake --build "$consumer_work\build"
$env:PATH = "$resolver_sdk\lib;$usd_sdk\lib;$usd_sdk\bin;$usd_sdk\plugin\usd;$env:PATH"
.\build-native\ovstorage_usd_resolver_embed_example_smoke.exe `
  "$consumer_work\build\installed-consumer.exe" "$resolver_sdk\plugin" $providers
& "$consumer_work\build\installed-host-consumer.exe" "$resolver_sdk\plugin" $consumer_work
```

The first executable checks HTTP composition through the installed package;
the second checks host-owned stack adoption. To check relocation, move the
installed prefix to a fresh location first and set `resolver_sdk` to that path.
These public-source commands do not perform the internal CI payload scan or
wrong-SDK negative controls described above.

Those checks validate local installation; producing a native archive or Conan
package for distribution requires a separate release decision. No resolver
wheels are published for this release. Maintainer release automation is not
part of the public source checkout.
