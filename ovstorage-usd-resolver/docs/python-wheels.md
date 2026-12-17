# Optional local Python packages

Resolver 0.2 release candidates publish only the `ovstorage-usd-resolver` front
wheel to the internal package index as `X.Y.ZrcN`. The final release publishes
`X.Y.Z` to both that index and PyPI, unchanged from the approved candidate's
original wheel. The ovstage flavour ships inside the ovstage-usd 1.0 wheel.
ovstorage publishes its own packages. See [building from source](building.md).

## Front package for Python applications

The `ovstorage-usd-resolver` distribution provides the `ovstorage_usd_resolver`
module in a `py3-none-any` wheel. Call `initialize(stack)` with the application's
existing stack before creating the first renderer or opening the first stage.

```python
import ovstorage_usd_resolver as resolver

resolver.initialize(stack)
```

The stack must be an `ovstorage.LayerBase` instance or initialization raises
`TypeError`. The resolver holds the stack for the lifetime of the process.
Its default serves all unbound calls — reads and writes alike. After
initialization, passing the same object again is a no-op. Passing a different
stack raises `RuntimeError`.

`shutdown()` reports the live leases when it closes the initialized resolver.
It is idempotent: subsequent calls return zero, not an updated lease count.
Successful initialization registers it to run at interpreter exit. Shutting
down an initialized resolver is terminal. A later `initialize(stack)` raises
`RuntimeError`. Calling `shutdown()` before initialization returns zero.

### Native flavour discovery and build selection

The native C entry point and the ovstage flavour ship separately from the
front wheel. A flavour registers an entry point in
`ovstorage_usd_resolver.flavours`. Loading that entry point must yield an
object with two methods.

- `host_openusd_library()` returns the full path to the OpenUSD library loaded
  by the host, or `None` if the host cannot be imported.
- `build_directories()` returns an iterable of resolver build directories in selection order.

A flavour can also implement `host_openusd_package()` to return the name and
version of the host's OpenUSD package as a string for mismatch diagnostics.

The front package reads only the build directories the flavour returns, wherever
they are installed. ovstage-usd 1.0 bundles the
`ovstorage-usd-resolver-openusd-ov-25.11` package under
`ovstage_usd/bin/plugins/ovstorage-usd-resolver/`. A separate flavour wheel
keeps each build under `builds/<OpenUSD package version>/`.

Each build directory has the same runtime layout. Its
`build-info.json` stores the library identity in the nested `openusd.build_id`
field, `lib/` contains the native resolver core, and `plugin/` contains its
plugin resources. Initialization passes the host's loaded OpenUSD library
path to the core. The core locates the plugin relative to its own library.

Exactly one flavour must identify a host. If no flavour is installed or none
finds its host, `initialize` raises `RuntimeError` with the installation hint
`pip install ovstage-usd`. If multiple flavours find a host, the
error names the matching flavours. A leftover `ovstorage-usd-resolver-ovstage`
wheel alongside ovstage-usd 1.0 triggers this error because both distributions
register `ovstage` for the same host. Uninstall the leftover wheel with
`pip uninstall ovstorage-usd-resolver-ovstage`.

`build_identity(path)` reads the identity used in the build receipt. An ELF
GNU build ID yields `gnu-build-id:<hex>`. PE uses `pe-pdb:<GUID hex><age hex>`
when a CodeView record is available and `pe-authenticode-sha256:<hex>`
otherwise. Mach-O uses `macho-uuid:<hex>`, concatenating UUIDs in slice order
for universal binaries. If the reader finds no identity, it returns the file
digest as `sha256:<hex>`.

`select_build(builds, openusd_library, *, package=None, openusd_package=None)`
returns the first matching directory as a `pathlib.Path`. If none matches,
its `RuntimeError` names the host library and identity, the host's OpenUSD
package (`unknown` when unavailable), and the installed builds. Pass the
host package as `openusd_package` and the flavour to upgrade as `package`.
If the selected core returns a non-OK initialization result, `initialize`
raises `RuntimeError` with the core's message.

### Front/native compatibility

The pure front's version is independent of the resolver native build bundled
by a flavour. The following is a **front-to-native C API** guarantee, not a
C++ ABI or OpenUSD compatibility promise:

| Front wheel | Supported resolver native builds |
| --- | --- |
| `0.2.0rc8` and later `0.2.x` candidates/finals (`>=0.2.0rc8,<0.3`) | `0.2.0-rc.8` and later 0.2 native builds, as a complete core/plugin pair, using public C API 1 and runtime manifest schema 1 |
| Earlier previews, or a different minor line | Not covered by this compatibility guarantee |

A newer 0.2 front must remain usable with the oldest supported native build,
provided the host and ovstorage stack still meet that native build's ABI
requirements below. Changing the front alone does not require replacing the
native resolver in ovstage-usd. This is why ovstage-usd can require
`>=0.2.0rc8,<0.3` rather than pinning one front RC. The package manager can
select a newer front: a final sorts after its own RCs, but an eligible newer
patch RC can sort after that final. The 0.2 front may not add mandatory native
symbols, receipt fields or flavour methods beyond that baseline. New facilities need
an optional, backwards-compatible path or a new minor line and coordinated
consumer bounds. See [the API policy](api-stability.md#python-frontnative-contract).

The guarantee does **not** permit mixing a core and plugin from different
native packages, loading a different host OpenUSD build, or adopting an
incompatible ovstorage stack. The native package must still match the host's
exact OpenUSD identity, and the stack's exported plugin ABI must match the
ovstorage API compiled into the native plugin (`build-info.json` records it
as `ovstorage.plugin_abi`, 30 for the rc8 baseline). The front's dependency
range is not a native ABI pin. These checks remain in force; a front upgrade
cannot repair a host/dependency ABI mismatch. Candidate providers must come
from the qualified ovstorage revision.

The SDK-free `python_front_rc8_contract` test calls the current front through
real ctypes against an independently frozen four-export API-1 fixture, with
the rc8 runtime layout and an older flavour version. It tests selection,
version refusal before stack export, UTF-8 paths/errors, ownership on success
and both failure paths, and shutdown lease reporting. Compile-time guards
keep today's public producer signatures and status values compatible. The
SDK-backed `c_api_*` initialization tests call today's native producer through
the frozen rc8 header, testing the other direction without following changes
to the live header. These are client-boundary checks, not a claim that every
historical host/stack combination has been qualified. Native package and
installed-host qualification still use the exact host/dependency builds.

For index candidates qualified against an ovstorage candidate `v0.5.0-rcM`,
the front's index copy requires `ovstorage>=0.5.0rcM,<0.6`. Unlike `>=0.5,<0.6`,
this admits the qualified candidate without `--pre` in pip and in uv 0.12 or
later (older uv versions refuse the transitive pre-release requirement when an
older stable `ovstorage` is visible on the index). Installing from that index
also requires the matching `ovstorage` package to be published there.
Release-qualified candidates and final wheels retain `ovstorage>=0.5,<0.6`, so
they do not admit older dependency RCs. Only the candidate copy's version
metadata and this requirement change; the original front code is identical. The
original final-version wheel remains the final release input.

Build and check the front wheel from the repository root with

```bash
python -m pip wheel python/ovstorage-usd-resolver --no-deps -w dist/front
python tests/python/front/test_wheel.py --front-wheel dist/front/*.whl
```

## ovstage flavour

ovstage-usd 1.0 requires `ovstorage-usd-resolver` and declares
`ovstage = ovstage_usd._resolver_flavour:FLAVOUR` in the
`ovstorage_usd_resolver.flavours` entry point group. Install the host and its
resolver together with

```bash
pip install ovstage-usd
```

The front package has no `ovstage` extra. Resolver 0.2 publishes no separate
ovstage flavour wheel.

Pull-request CI assembles an unpublished `ovstorage-usd-resolver-ovstage` wheel
from the `ov-25.11` Kit package that ovstage-usd is expected to bundle.
`ovstage_wheel.py check` verifies the wheel contents, architecture and Linux
manylinux policy. `ovstage_wheel.py pins` checks the pinned OpenUSD library
identity and Windows DLL imports. With an installable ovstorage pin, the Linux
x86_64 acceptance job exercises initialization, local and routed stage
composition, rejection of an unrouted reference, and late initialization.
Until an ovstage-usd wheel is pinned, the job uses the unpublished flavour and
a test-only ovstage-usd stand-in for this smoke test.

## Separate flavour wheels

After 1.0, the usd-core and usd-exchange flavours ship as separate wheels.
Each wheel holds its resolver builds under `builds/<OpenUSD package version>/`,
with `build-info.json`, `lib/`, `plugin/plugInfo.json` and `licenses/` in each
build directory. Neither flavour wheel is published in resolver 0.2.

## Kit 25.11 wheel

The `ovstorage-usd-resolver-kit-25-11` distribution imports as
`ovstorage_usd_resolver_kit_25_11`. The `ovstorage_usd_resolver` import belongs
to the `ovstorage-usd-resolver` distribution. The kit distribution name selects the Kit 25.11 flavour family; the
receipt and runtime check select the exact nopy monolithic SDK below. Different
flavour distributions must not be installed together into one environment.

The local wheel build targets the NVIDIA Kit **nopy, ov-full-monolithic,
0.25.11.kit.4-gl.21081** ABI on Linux x86_64, Linux aarch64, and Windows x86_64.
Matching `PXR_VERSION=2511` alone is insufficient. The host supplies this exact
OpenUSD runtime and its system dependencies. The wheel does not bundle another
USD runtime, install `usd-core`, or provide `pxr` Python bindings. Its Python API
configures storage and binds it around a compatible host's OpenUSD work.
macOS remains a source portability target with no qualified wheel SDK.

The package contains the resolver core, USD plugin, a ctypes bootstrap, plugin
metadata, and diagnostic CLI. It statically links the ovstorage C API. Provider
libraries must match the ovstorage C API it was built from (the 0.5 line for
this revision; `build-info.json` records the exact commit); callers
explicitly select its trusted provider directory. Their licenses remain with
that package. Packaging metadata requires `ovstorage>=0.5.0,<0.6.0`, the line
this revision is qualified against: the 0.5.0 candidate named by
`.github/ovstorage-pin.json`, whose packages carry version `0.5.0`. Until ovstorage 0.5.0 is released that qualification is
candidate evidence; see the [ovstorage version and API floor](compatibility-matrix.md#ovstorage-version-and-api-floor).
The wheel preserves the copied C API TOML parser's MIT license separately.

The wheel and its native bootstrap library must come from the same build.
The Python package checks for private bootstrap ABI 10 when it loads the library.
The bootstrap exports only `ovs_python_*` symbols. It calls the same-build
OpenUSD plugin's internal entry table for bridge construction and stack
adoption. The plugin owns the bridge used by the bootstrap, eliminating the
bootstrap's separate linked copy. The bootstrap does not link Python, so the
audited CI wheel tags are
`py3-none-manylinux_2_35_x86_64`, `py3-none-manylinux_2_35_aarch64`, and
`py3-none-win_amd64`. Linux wheel CI builds use Clang 18 with Ubuntu 22.04's
GCC 11 C++ headers, retain the system libstdc++ ABI, and audit the result against
the glibc 2.35 policy. Building with a newer GCC standard library can introduce
newer symbol requirements and is not sufficient evidence for that wheel tag.
Windows builds use the MSVC runtime and the selected Kit DLLs. The manylinux
tag describes the resolver libraries, not the external USD runtime: a host
SDK with newer system-library requirements still needs those requirements
satisfied. Pip cannot check that external dependency.

The Linux audit excludes only the exact host USD SONAME. It must not copy USD,
SDK support libraries, or provider libraries into the wheel. The host SDK
remains a prerequisite: `Requires-External` records its exact flavour/version,
and `build-info.json` records its package, the library's SHA-256 and its build identity. Pip does
not install or enforce `Requires-External`; the host must supply that SDK and
its runtime dependencies before loading the plugin. This is a host plugin,
not a standalone USD installation. Installed-consumer tests exercise this contract on each configured CI target.
That evidence does not make a wheel a published release artifact.

## Python configuration

Register before the host's first OpenUSD resolver use. Import alone does not
load USD or change resolver state. The SDK root can be supplied on the first
registration call; otherwise the host must already provide its loader setup.
An explicitly supplied SDK library must have the build identity the wheel receipt records (ELF GNU build-id, or on Windows the PE CodeView record or, without one, the Authenticode PE image hash), so a signed or stripped copy of the same build is accepted. A library without a build identity must match the recorded SHA-256 instead, and registration warns that it fell back.
`Storage(..., usd_sdk_root=...)` performs the same verification and registration
before constructing storage, so a separate registration call is optional.
Repeating the same SDK root is supported. A different root, or adding a root
following unverified host-based initialization, requires restarting the process.
Omitting the root explicitly leaves ABI selection with the embedding host.
The host must not have loaded an incompatible USD implementation beforehand.
On Linux, configure the host SDK's `lib` and `plugin/usd` loader search paths
before starting Python. On Windows, explicit SDK registration adds its native
DLL directories for this process.

For this low-level recipe, the host must select `OvStorageUsdPrimaryResolver`
after `register_plugin()` and before the first OpenUSD resolver use, including
`storage.bind()`. With the nopy SDK, make this call in the host's C++
integration with `PXR_NS::ArSetPreferredResolver("OvStorageUsdPrimaryResolver")`.

```python
import ovstorage
import ovstorage_usd_resolver_kit_25_11 as resolver

resolver.register_plugin(usd_sdk_root="/path/to/matching/kit-sdk")
# The host's C++ integration selects the primary here.
with resolver.Storage(
    "ovstorage.toml",
    plugin_directory=ovstorage.bundled_plugins_dir(),
    verify_existence=False,
) as storage:
    with storage.bind():
        # Invoke the embedding host's OpenUSD API on this thread.
        # A stage captures this context for its dependency loads and reloads.
        pass
```

Configuration is an explicit ovstorage StackConfig file. Invalid configuration
fails during `Storage` construction. Omitting `plugin_directory` permits only
built-in providers, such as file IO. The API does not silently search for plugin
code. Construction and import do not choose a process-wide default storage;
installing one requires an explicit `set_default_storage(storage)` call, whose
default serves all unbound calls — reads and writes alike — with no scope
argument; the scope overload and the `DefaultStorageScope` enum are deprecated
(the argument is ignored, legacy values 0/1/2 are equivalent).

Pass `trace_sink=callback` to `Storage(...)` to receive every resolver and
storage trace event for that storage. The callback takes one `TraceEvent` with
string fields `operation`, `identifier`, `code`, `status_message`, and `message`.
Identifiers and URI-shaped text in messages are redacted before delivery.
A failed asset open emits `open_asset.end` with its cause in `code`, such as
`not_found`. The `ok` property is true when `code == "success"`.

If the sink raises, ctypes reports the exception through `sys.unraisablehook`.
The resolver operation continues and its caller receives the usual result.
Catch exceptions inside the callback if the host needs to act on them.

Calls can arrive concurrently from any thread, including host-created threads.
ctypes acquires the GIL before invoking the callback. Keep callbacks quick and
avoid calling `close()`, `release_stack()`, or OpenUSD from them.

When it loads, the package installs a GIL release around every blocking wait
in the resolver. A thread that holds the GIL while the resolver calls into
the ovstorage stack, or waits for another thread's request, releases it for
the wait and takes it back before returning. Without the release, a stack
that runs Python on its own worker thread deadlocks: a Python layer exported
with `Storage.from_stack`. This is not a claim about credential callbacks:
in ovstorage 0.5 those run at `Stack.build()` or explicit
`refresh_credentials`, not during I/O. OpenUSD 25.11
releases the GIL inside layer opening and parallel prim-index computation for
`Usd.Stage.Open`, but not in every path that reaches the resolver, such as
`Sdf.Layer.Reload`, `Save` and `Export`, or direct `Ar` calls. The release
passes this interpreter's `PyEval_SaveThread` and `PyEval_RestoreThread` to the
resolver, which links no Python. A thread that does not hold this
interpreter's GIL releases nothing. The separate pure-Python front wheel does
not install this hook. Native code of the host's own that waits for resolver
workers still needs its own handoff. [OpenUSD prim-index computation](https://github.com/PixarAnimationStudios/OpenUSD/blob/v25.11/pxr/usd/pcp/cache.cpp#L1651)

Wheel CI runs `test_stage_open_with_traces` against the pinned nopy SDK. It
checks trace delivery while composing referenced layers through a C++ probe
called via `ctypes.CDLL`, which releases the GIL on entry. The installed-wheel
`test_01b_open_holding_the_gil_releases_it_for_the_python_layer` instead calls
the probe via `ctypes.PyDLL`, which keeps the GIL, to open a Python layer's
stage. Direct coverage of
`pxr.Usd.Stage.Open` requires running the test with a matching SDK that ships
its own Python bindings. The current wheel CI jobs exercise only the probe.
The GIL-held test checks requests added by that open, and its subprocess negative control removes
the hook and requires the watchdog to fire. A plain `Usd.Stage.Open` with
build-time credentials would not distinguish the hook from no hook.

A binding or stage context can still emit events for failed opens after
`Storage.close()`. The last native storage owner releases the callback through
a Python cleanup thread. At interpreter exit the bootstrap stops accepting new
trace callbacks and drains admitted callbacks while GIL-release admission
remains open, then closes and drains GIL-release admission before Python
finalization. While active waits are still draining, waits
entered by in-flight operations remain admitted so a GIL-holding continuation
cannot deadlock the drain; once the in-flight count reaches zero, admission
stays closed permanently before Python enters finalization. A released wait
remains counted until `PyEval_RestoreThread` returns; otherwise CPython
3.10–3.12 can exit that daemon thread through a `noexcept` destructor and
abort the process. The ctypes shutdown call releases the GIL while it waits.
Stop submitting resolver work before shutdown: the drain does not cancel stuck
storage operations, and new callback-dependent work after closure is
unsupported. Keep the interpreter and its libraries alive through the drain;
interpreter reinitialization is not supported.
The pre-3.12 switched-subinterpreter thread-state case and multiple Python
runtimes sharing one resolver core are also not supported by this hook.

Each worker that must use this storage rather than the process default must
enter its own binding. Nested scopes unwind in reverse
order on the entering OS thread. Do not suspend an asynchronous task while a
scope is active: another task on the same thread could observe its context.
`Storage.close()` cancels pending ovstorage operations, drains in-flight bridge
calls, releases the stack and drops the Python owner's reference. Exiting
`with storage:` also calls `close()`. Later opens through surviving scopes and
captured stage contexts fail with `Unavailable` / `storage closed`. The next
default lookup retires the closed storage.

To check for outstanding materialization leases, call `release_stack()` before
`close()`. It performs the same native shutdown, keeps the Python owner and
returns the live lease count. Call it again after releasing leases to query the
remaining count. Once it reaches zero, the resolver has released its stack and
leases even if contexts survive.
The native C++ embedding APIs remain available and independent.

`cli_path()` returns the installed executable. The CLI finds its plugin metadata
relative to itself. Subprocesses need the host SDK loader environment too;
process-local DLL handles from Python are not inherited by a new process.

## Adopting the application's ovstorage stack

Use `Storage.from_stack` when the application already has a built ovstorage
stack. It adopts the integer handle returned by `stack.export_handle()` through
`createStorageForSharedStack`, without composing a second stack or loading
provider plugins. There is no `plugin_directory` argument on this path; the
application has already selected and loaded its providers.

```python
import ovstorage_usd_resolver_kit_25_11 as resolver


def prim_paths_with_stack(stack, open_stage, url, trace_sink=None):
    # stack is the application's already-built ovstorage stack.
    # open_stage invokes the compatible host's OpenUSD API on this thread.
    with resolver.Storage.from_stack(
        stack,
        usd_sdk_root="/path/to/matching/kit-sdk",
        verify_existence=True,
        trace_sink=trace_sink,
    ) as storage:
        with storage.bind():
            stage = open_stage(url)
            return [str(prim.GetPath()) for prim in stage.Traverse()]
```

`Storage.from_stack(..., trace_sink=callback)` delivers the same redacted
`TraceEvent` objects on the thread performing each traced operation, including
host-created threads. A surviving native storage retains the callable after the
Python owner closes. The callback restrictions in
[Python configuration](#python-configuration) also apply to adopted stacks.

The caller's stack remains usable after adoption. The wrapper releases the
export box on success or failure; applications do not free it themselves.
Capsule-form exports are unsupported. The ovstorage dependency pin keeps the
Python package's and resolver's plugin ABIs equal. A mismatched exported handle
raises `RuntimeError` naming both the producer and consumer ABI versions;
matching OpenUSD versions alone does not establish ovstorage compatibility.

Python layers called from C++ threads need a stack built with
`loop=owned_loop.loop`. Keep the interpreter, exported stack and loop alive
while the resolver or its materialization leases still use them. If a returned
stage needs to load more assets, keep its storage open. To check when it is
safe to tear down the stack and loop, use `release_stack()` to obtain the live
lease count before closing the Python owner.

ovstorage's Python host keeps loaded provider plugins mapped for the process
lifetime. Unlike the C runtime, it exposes no plugin handle for the application
to hold. This removes a plugin-handle retention step, but does not shorten the
interpreter, stack, or `OwnedLoop` lifetime requirements.

## Process default

Install or clear a process default explicitly:

```python
resolver.set_default_storage(storage)
try:
    # Invoke host OpenUSD work; unbound reads and writes use this storage.
    pass
finally:
    resolver.clear_default_storage()
```

Installation retains its own native storage reference and rejects a closed
Python owner. Clearing or replacing the default leaves captured contexts usable.
Calling `storage.close()` or `storage.release_stack()` closes the storage for
those contexts and retires it from the default slot at the next lookup.
Synchronize changes to the process default with OpenUSD work; do not use these
calls as per-task context switching. A worker needs its own context binding
only to use a storage other than the default.

`set_default_storage(storage)` installs the process default and serves all
unbound calls — reads and writes alike — with no scope argument. The scope
overload `set_default_storage(storage, scope=...)` and the `DefaultStorageScope`
enum are deprecated (the argument is ignored, legacy values `CONTEXTS_ONLY`,
`CONTEXTS_AND_UNBOUND_READS`, `CONTEXTS_AND_UNBOUND_CALLS` are equivalent).
Explicit scope emits one native OpenUSD `TF_WARN` per process, shared with
C++ and direct bootstrap calls, not a separate Python warning. These
compatibility surfaces are scheduled for removal in 2.0.0; omit the argument.
The C++ one-argument `setDefaultResolverStorage(storage)` has the same single
serving behavior. A `with storage.bind():` block always overrides the default:

```python
resolver.set_default_storage(main)        # unbound calls use `main`
stage = Usd.Stage.Open("s3://main-bucket/scene.usd")
stage.Save()                              # lands in `main`'s storage
with other.bind():
    stage2 = Usd.Stage.Open("s3://other-bucket/scene.usd")
    stage2.Save()                         # lands in `other`'s storage
```

A write uses what is bound when it runs, not the storage the stage was opened
with: `stage2.Save()` after the `with` block would write through `main`. A host
using several storages binds around each save. A host can also explicitly
capture and bind the current default in its C++ integration, for example:

```cpp
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/usd/stage.h>

// After Python installs the default, on the thread performing the open:
pxr::ArResolverContext context =
    pxr::ArGetResolver().CreateDefaultContextForAsset(url);
pxr::ArResolverContextBinder binding(context);
auto stage = pxr::UsdStage::Open(url);
```

With the chained primary selected, `CreateDefaultContext()` combines the
registered default storage's context with the downstream resolver's default context.
The selected no-Python SDK supplies no `pxr` Python bindings; the code above belongs
in the host's C++ integration. For direct Python-controlled scoped work,
`with storage.bind():` remains the explicit alternative.

## Checkpoint message on save

`set_write_message` sets the process-wide default checkpoint message. In a
compatible embedding host, with a configured `storage` and an open `stage`:

```python
resolver.set_write_message("Update scene lighting")
try:
    with storage.bind():
        stage.Save()
finally:
    resolver.clear_write_message()
```

The host supplies `stage`; the pinned no-Python SDK does not include `pxr`
Python bindings. For an asynchronous host save, await completion before the
`finally` block clears the default. Each asset captures the effective message
when OpenUSD opens it for write, for both Replace and Update; later clearing
does not alter an already-open asset. Coordinate overlapping saves that need
different messages. A native `ScopedWriteMessage` takes precedence on its
thread, including an empty scope that suppresses the process default.

An empty string clears the default message. The setter accepts UTF-8 text as
Python `str` and rejects embedded NULs; it loads the native library using the
same host SDK rules as `Storage`. Clearing before native loading is a no-op.
Local writes outside the resolver's ovstorage path ignore the message.
Retention is provider-dependent; the `file` backend drops it. Trace output
contains only presence and byte length, never message text.

## Local paths and the default search path

In a standalone wheel host, the chained primary resolver defaults to
`LocalFormRouting.KEEP_LOCAL`. OpenUSD handles local files even when the
stack has a `file:///` route. To let the stack serve local USD I/O, select
`ROUTE` before the host's first resolver use, including any stage open.

```python
import ovstorage_usd_resolver_kit_25_11 as resolver

resolver.register_plugin()
resolver.set_local_form_routing(resolver.LocalFormRouting.ROUTE)
resolver.set_default_search_path(["assets", "s3://scene-bucket/shared"])
```

The last routing choice before the first `ArGetResolver()` takes effect.
Once OpenUSD constructs the primary type, another call raises `RuntimeError`
with the native `Unavailable` message indicating which choice is fixed.

`set_default_search_path` follows the C++ `setDefaultSearchPath` rules.
Call it before first use or at runtime to replace the ordered host entries
for bare asset names. The setter makes each relative local directory absolute
using the current working directory at the time of the call. Remote roots
use `scheme://authority/path` without userinfo, a query, a fragment, a
package member or format arguments. Pass a local directory as a filesystem
path, including for a directory named by a `file:` URL. An empty entry or
unsupported URI raises `RuntimeError` with the native `InvalidArgument`
message and preserves the previous list. Passing `[]` clears the host entries.
The resolver appends entries from `PXR_AR_DEFAULT_SEARCH_PATH` after the host
entries.

## Build and validation

Acquire the pinned SDK with `tools/dependencies/acquire_openusd_sdk.py` and use
an ovstorage source SDK from the line `pyproject.toml` requires, with the
header-only `ovstorage_cxx17.hpp` C++17 wrapper (the wheel requires the C API
sources, not an external prebuilt C API library). For this revision that is the
candidate source at the commit `.github/ovstorage-pin.json` names; in the
combined source archive, use the bundled `ovstorage/` sources, whose commit
`SOURCE_PROVENANCE.json` records as `components.ovstorage.source_sha`. Configure stops when the SDK's
declared version (`ovstorage-core/ovstorage-python/pyproject.toml` in a source
checkout; in a release archive `VERSION`, or `PACKAGE-INFO.yaml`'s `Version`
in a root from the retired Packman ovstorage-sdk archive) is outside that requirement: pip would install the wheel
next to providers from the required line, and the resolver would then reject
their plugin ABI. The check covers the minor line only. Candidates of one
version can differ in plugin ABI, so with a candidate SDK use providers built
from the same commit. `build-info.json` records the requirement's
line as `ovstorage_api` and the bootstrap's ABI as `python_native_abi`.

```bash
python -m pip wheel . --no-deps -w dist/wheels \
  -Ccmake.define.OVS_USD_SDK_ROOT=/path/to/acquired/kit-sdk \
  -Ccmake.define.OVS_OVSTORAGE_SDK_ROOT=/path/to/ovstorage-source
```

All resolver translation units use C++17. Use GCC 11+, Clang 17+, or
MSVC 19.38+ for the bridge and CMake 3.24+, which reads the Authenticode image hash of the Windows Kit USD DLL (it has no CodeView record); the build stops if it cannot record the library's build identity.
The Kit wheel uses the native package's schema 1 for `build-info.json`.
It records `schema`, `api_version`, `resolver_version`, `flavour`, the
`openusd` and `ovstorage` objects, and the `runtime_files` paths and SHA-256
digests. The Kit wheel inventory includes the core, OpenUSD plugin, Python
bootstrap library, and `plugin/plugInfo.json`. Preparation verifies the raw
wheel before repair or annotation. The target platform determines the required
library filenames and OpenUSD identity format. Wheel data files may ship
alongside the runtime if their installation paths keep the receipt and its
listed files intact. Windows keeps the install-time digests.
Linux refreshes the library digests after auditwheel repair and verifies
the plugin metadata against its original digest.
See the [runtime manifest](native-package.md#runtime-manifest).

Wheel builds require the SDK helper's provenance receipt and preserve its
fields in `openusd`, alongside `library_name` and `build_id`. The wheel adds
`resolver_source_revision`, `openusd_library_sha256`, `ovstorage_source_revision`,
`ovstorage_api`, `provider_source`, and `python_native_abi` at the top level.

Unless the source revisions are supplied explicitly, CMake records each component's `git rev-parse HEAD`, which is right
only in a standalone checkout. In a combined checkout or archive, Git (if any)
reports the combined repository's commit for both components, so always pass
both commits from the `components` entries of the root `SOURCE_PROVENANCE.json`:
`-Ccmake.define.OVS_OVSTORAGE_SOURCE_REVISION=<components.ovstorage.source_sha>`
and
`-Ccmake.define.OVS_USD_RESOLVER_SOURCE_REVISION=<components.ovstorage-usd-resolver.source_sha>`.
Any other source tree without Git metadata needs the same two 40-digit commits.
Relative plugin paths
and loader paths keep build-machine resolver directories out of the install.

The installed-consumer test uses a separate C++ host linked only to USD, since
the selected nopy SDK has no Python bindings. Python configures and binds the
installed resolver; that host composes a remote root and sublayer through it.
The test also checks concurrent threads, invalid configuration, binding order,
lifetime after closing the Python owner, and installed CLI discovery.

Local tests may install with `--no-deps` and use providers built from the
recorded ovstorage revision. Such a test does not exercise normal pip
dependency resolution. CI qualifies in candidate mode at the tag and commit
`.github/ovstorage-pin.json` names. Its providers come from a wheel built at that commit and versioned
`0.5.0.devN+<sha>`, below the declared range, so its installed consumer also
uses `--no-deps`. The wheel manifest therefore checks each wheel's
`Requires-Dist` and `ovstorage_api` against the providers it was qualified with.
Local validation needs providers from the same 0.5 line. Neither validates the
release-mode contract, which waits for the public ovstorage 0.5.0 release.
Neither path publishes resolver wheels.

## Host-owned OVStage integration

The embedding application owns resolver installation, ABI selection and early
registration. Initialize/register before OVStage or another USD user can freeze
resolver discovery; construct storage before creating a stage. Use
`verify_existence=True` for hosts that treat a nonempty Resolve result as proof
of existence. Unbound workers use the process default. To select another
storage, each worker needs its own binding or an explicitly passed captured
context. A Python scope around an asynchronous host call alone does
not propagate the context to host-created workers.

The host selects `OvStorageUsdPrimaryResolver` before the first `ArGetResolver()`
and configures its ovstorage stack to route the remote identifiers it serves.
This resolver does not initialize OmniClient or load Carbonite. Host ownership
of the resolver does not imply that a particular OVStage release uses this exact
Kit SDK; check the actual host package ABI and run an installed OVStage consumer
test before claiming integration. Our USD-only test host proves the bootstrap
contract, not the full OVStage adapter or its worker-thread behavior.

## Local artifact checks

Use the locally built wheel only with its recorded SDK and compatible provider
binaries. Raw Linux development wheel tags do not establish a manylinux runtime
floor; do not rename wheels to imply that guarantee. Existing CI audits native
library dependencies, license inventory, paths and printable binary strings.
These tests remain useful without making package publication a release gate.

A successful local Python consumer is not evidence of Conan packaging or a
complete OVStage integration. Validate the actual host's plugin discovery,
context propagation and remote composition separately.
