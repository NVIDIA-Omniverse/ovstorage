<!--
SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0
-->

# ovstorage C/C++ source distribution

This directory is the standalone C implementation of the ovstorage ABI. Add
the files under `src/` to your application's build and add `include/` to its
header search path. The project does not ship a precompiled
`libovstorage.a`; consumers compile these sources themselves and may package
the resulting objects into a library owned by their build.

`Makefile.example` and `CMakeLists.txt.example` demonstrate that integration
model. They are examples rather than a separately supported ovstorage build
system.

Shipping source rather than a prebuilt static library is deliberate. A
precompiled object is usable only by a consumer whose platform, C runtime,
libc, and compilation flags agree with the ones it was built under, and those
axes form a cross product rather than a short list: a mismatch on any of them
fails at link, or links and then misbehaves at run time. Compiling these
sources inside the consumer's own build settles every axis the same way that
build already settles it, and it is the reason the integration surface is a
file list rather than a matrix of published binaries. What is meant to keep
this implementation aligned with the Rust one is not a shared binary but the
conformance suite that defines the contract — exercised against the Rust host
today, with shared coverage of this baseline still being extended, and not a
claim that the two are bit-for-bit identical.

## C application names

Use `ovstorage_stack_t *stack = ovstorage_create_stack();` to start a builder.
Call `ovstorage_destroy_stack(stack)` to discard it. A successful
`ovstorage_build_stack_sync` or `ovstorage_build_stack` consumes it. The
unsuffixed build takes a completion callback. Use `ovstorage_add_connection_to_stack`
while building and `ovstorage_add_connection` on a live layer handle.

`OVSTORAGE_HAS_VERB_FIRST_NAMES` identifies headers with these spellings.
The original spellings remain supported in 0.5.x as source aliases. No
removal is scheduled. Recompile the application and C source set together.
Use the new linker names for explicit symbol lookups, including macros that
stringify function names. Plugin entry points and layouts are unchanged.

If an original function or constant name collides with a member in your code,
define `OVSTORAGE_NO_ORIGINAL_NAMES` before including any ovstorage header.
This disables the compatibility typedefs and macros. The C++ wrappers work
with either setting. Struct and enum tags stay the same for existing forward
declarations and C++ linkage.

## Header inventory

The copied C headers are frozen ABI inputs. Do not edit the copies in this
directory: the repository's header task keeps them byte-identical to their
canonical versions with a copy-and-diff check.

| Header | Provenance and use |
|---|---|
| `include/ovstorage.h` | Hand-maintained C application API compiled together with `src/*.c`. |
| `include/ovstorage_plugin.h` | Byte-copied from the canonical cbindgen-generated plugin and Layer ABI. |
| `include/ovstorage_defaults.h` | Hand-authored declarations for the passthrough and unsupported default Layer vtables. |
| `include/ovstorage.hpp` | Hand-authored, SPDX-licensed, header-only C++20 RAII and coroutine wrapper over `ovstorage.h`. It is not a cbindgen output. |
| `include/ovstorage_cxx17.hpp` | Hand-authored, header-only C++17 RAII wrapper over `ovstorage.h` with blocking and callback-based calls; see [C++17 wrapper](#c17-wrapper). |

`ovstorage.hpp` covers every C Layer operation. The cc-test suite derives the
operation set from `ovstorage.h` and requires an instantiated `LayerHandle`
method for each entry, so the two application surfaces cannot drift silently.
`ovstorage_cxx17.hpp` is a documented subset with no parity gate; the
[C++17 wrapper](#c17-wrapper) section lists what it covers.

The `ovstorage_plugin.h` value-reclamation helpers (`ovstorage_plugin_*_free`
and `ovstorage_plugin_error_get_next_action`) are implemented in
`src/plugin_values.c`, so hosts built from this tree can reclaim every
plugin-ABI value the header documents as receiver-reclaimed.

The `ovstorage_plugin_auth_credential_decode` and
`ovstorage_plugin_auth_credential_free` declarations are plugin-owned SDK
helpers, not imports that a plugin resolves from its host. A C auth plugin
compiles `src/auth_credential.c`, `src/plugin_values.c`, `src/plat.c`, and
`src/utf8.c` into its own cdylib (or compiles the complete `src/*.c` set) so
decode, error cleanup, and free calls bind within that image. Rust hosts do not
promise process-global exports for these functions. The cc-test suite builds
an auth-capable C plugin with this support set under an undefined-symbol link
check, loads it with local symbol visibility, and invokes its decoder probe.

## Toolchain and dependencies

Compile the implementation translation units as C99 or later with thread-local
storage: GCC/Clang `__thread`, MSVC `__declspec(thread)`, or C11 `_Thread_local`.
The host rejects builds without this support so plugin metrics callbacks retain
their re-entrancy guard.

On POSIX, the sources require the POSIX.1-2008/XSI feature surface and 64-bit
file offsets:
`_POSIX_C_SOURCE >= 200809L`, `_XOPEN_SOURCE >= 700`, and
`_FILE_OFFSET_BITS=64`. The private portability header supplies these values
when the build has not already selected them; do not compile with lower
values.

The optional C++20 wrapper, `ovstorage.hpp`, is async-only: every long-running
method returns `ovstorage::task<T>`, a C++20 coroutine type, and
`ovstorage::sync_wait` drives one from a non-coroutine caller. It therefore
requires a C++20 toolchain with working coroutine support — GCC 13+, Clang
17+, or MSVC 19.40+. Both example build files probe that by compiling
`ovstorage.hpp` and report the floor if the compiler cannot. The C sources
need only C99, so a consumer whose C++ toolchain is below the floor can still
build and use the C API. Keep the `.c` files compiled as C and include
`ovstorage.hpp` from C++ translation units. A host whose C++ toolchain is
below that floor includes `ovstorage_cxx17.hpp` instead; see
[C++17 wrapper](#c17-wrapper).

Every callback `ovstorage.hpp` hands to the C API is `noexcept`, and the header
asserts it: the runtime invokes those thunks from C frames, and unwinding an
exception through one is undefined and would skip the dispatch and stream
pumps' own cleanup. An allocation failure inside a thunk is therefore turned
into a failed `ovstorage::Result` for the awaiting coroutine, which is always
resumed, and any payload the callback was handed to release is released
anyway. The one callback `ovstorage.hpp` does not own is the interactive-auth
observer supplied by the caller; an exception from it is reported as an
`Internal` failure naming what was thrown, and the observer is not called
again for that flow.

POSIX builds use the standard C library, pthreads, positioned I/O, and the
platform dynamic-loader API (`dl`, with `-ldl` where the platform requires
it). Win32 builds use the corresponding native thread, loader, and file APIs.
No Rust toolchain is needed to compile this tree.

This source set has no dependency on tokio, libcurl, or openssl and does not
link those libraries. A dynamically loaded plugin can have its own dependency
set; that does not change the dependency guarantee for the dispatcher,
runtime, and built-in file backend shipped here.

## C++17 wrapper

`include/ovstorage_cxx17.hpp` (namespace `ovstorage_cxx17`) wraps the C API
for hosts that build at C++17. It includes only `ovstorage.h` and the C++17
standard library, throws nothing, and builds under `-fno-exceptions
-fno-rtti`. CI compiles and runs it with GCC 11 and GCC 13 at
`-std=c++17 -Wall -Wextra -Werror -pedantic-errors` and with MSVC at
`/std:c++17 /W4 /WX`; on both GCC versions the `-fno-exceptions -fno-rtti`
build runs under AddressSanitizer, UndefinedBehaviorSanitizer and
LeakSanitizer (GCC 13 through `cargo test`, GCC 11 through
`make c-source-cxx17 CXX17_SANITIZE=address,undefined`).

```cpp
#include "ovstorage_cxx17.hpp"
namespace ov = ovstorage_cxx17;

// Test every Result before dereferencing it: value(), * and -> on a failed
// Result abort, since the header throws nothing. These early returns are
// the body of a function that returns ov::Status.
ov::Result<ov::Registry> registry = ov::Registry::create();
if (!registry) return registry.status();
ov::Status loaded = registry->load_plugin_dir("/opt/ovstorage/plugins");
if (!loaded.ok()) return loaded;
ov::Result<ov::StackConfig> config = ov::StackConfig::from_toml_path("app.toml");
if (!config) return config.status();
ov::Result<ov::Stack> stack = ov::Stack::build(*config, *registry);
if (!stack) return stack.status();

ov::Result<ov::Info> info = stack->stat("https://example.com/a.usd");  // blocking
if (info) use(info->etag());
ov::Result<ov::ReadOptions> window = ov::ReadOptions::window(0, 4096); // [0, 4096)
if (!window) return window.status();
ov::Result<ov::Bytes> bytes = stack->read_bytes("https://example.com/a.usd", *window);
if (!bytes) {
    std::fprintf(stderr, "%s\n", bytes.status().to_string().c_str());
} else {
    use(bytes->data(), bytes->size(), bytes->info().etag());  // the read's own Info
}
stack->read_bytes_async("https://example.com/a.usd", {}, [](ov::Result<ov::Bytes> r) {
    use(std::move(r));  // runtime worker, or inline when the call is rejected before dispatch
});

ov::ListOptions options;
options.recursive = true;
ov::Result<ov::List> listing = stack->list("https://example.com/assets/", options);
if (listing) {
    for (std::size_t i = 0; i < listing->size(); ++i) {
        use(listing->address(i), listing->info(i).etag());
    }
}
stack->list_async(
    "https://example.com/assets/", options,
    [](const ov::InfoView& entry) { use(entry.address()); },  // borrowed: clone() to keep
    [](ov::Status done) { use(done); });                     // exactly once, after the last entry

// The same kind of Stack without TOML: the stack builder as a chain.
ov::StackBuilder builder;
builder.add_layer(*registry, "web", "http")
    .add_connection("web", ov::ConnectionRequest("http").config("root_url", "https://example.com/"))
    .add_layer(*registry, "redirects", "redirect_follower")
    .set_inner("redirects", "web")
    .set_root("redirects")
    .set_product_info("my-app", "1.0");
ov::Result<ov::Stack> built = builder.build();  // or the first failing step, named
```

- **Results.** Calls return `Status` (`code`, `code_name`, `message`) or
  `Result<T>`, which holds either the value or the failing `Status`
  (`status()`). Test it (`ok()`, or the `bool` conversion) before
  dereferencing: `value()`, `operator*` and `operator->` on a failed `Result`
  call `detail::fail_fast`, which aborts the process, because the header
  throws nothing. `code_name` is the name the C API supplied, unchanged (as
  `ovstorage.hpp`'s `Error::code_name()`): the plugin's finer name or the C
  host's coarse one. The wrapper never renames a C error, and it is empty when
  the C side gave none. Of the errors the wrapper mints itself, only
  `Registry::load_plugin_dir`'s directory failures carry a name
  (`"NotConfigured"`, as the C host spells missing configuration); every
  preflight rejection (an empty Stack, a NUL byte or invalid UTF-8 in an
  input) carries none. `Status::is_not_found()`
  is true only for object absence, `code == NotFound` and
  `code_name == "NotFound"`: the coarse `NotFound` status also carries missing
  configuration (`code_name == "NotConfigured"`), and an unnamed `NotFound`
  proves nothing. A host that mints its own absence passes the name:
  `Status::error(OVSTORAGE_STATUS_NOT_FOUND, message, "NotFound")`.
- **Ownership.** `Info`, `Bytes` (with the `Info` delivered by the read),
  `LocalDelegate`, `RootInfo`, `RootInfoList`, `List`, `StackConfig`,
  `Registry` (and the plugins it loaded), `CancelToken`, `SharedStack`, and
  `Stack` are move-only owners that release through the matching
  `ovstorage_destroy_*` (`SharedStack` through its exported vtable's
  `drop`). `StackRef` and `InfoView` are borrowed views.
- **Threads.** Every operation is asynchronous underneath. `*_async`
  callbacks fire exactly once, on a runtime worker or inline when a call is
  rejected before dispatch; a Layer that answers synchronously also completes
  inline. Entry callbacks and the terminal of an opened list stream run on the
  stream's own pump thread. Watch callbacks run on runtime workers, serialized
  per subscription, without a per-stream pump thread. Blocking methods park the
  caller: call them from any thread except an ovstorage callback. Never destroy the Stack or block
  inside a callback: `ovstorage_destroy_layer_handle` waits for in-flight
  operations, and a callback that blocks keeps its operation in flight.
- **Callbacks.** `*_async` accept any callable taking the `Result<T>`: a
  lambda (move-only captures included), a function pointer, or a
  `std::function`. The callable is moved into the operation's single heap
  allocation. A NULL function pointer, an empty `std::function` or `nullptr`
  issues the operation and discards the result. A throwing callback
  terminates; allocation failure inside a completion thunk terminates in every
  build (the thunks are `noexcept`), and elsewhere `std::bad_alloc` propagates
  with exceptions enabled and terminates without.
- **Reading into a caller buffer.** `read_into(address, dst, size, options, cancel)` and `read_into_async` wrap `ovstorage_read_into`: the payload lands in the caller's `size`-byte buffer at `dst`, and the `ReadInto` result carries `bytes_written` and the read's `Info`. `dst` must stay valid, and untouched, until the call returns or the callback fires. A payload longer than `size` fails with `ReadCapExceeded` rather than truncating; a shorter one reports its length. A NULL `dst` with a nonzero `size` is refused inline with `InvalidArgument`.
- **Access checks.** `check_access(address, ops, cancel)` and `check_access_async` wrap `ovstorage_check_access`: `ops` (an `ovstorage_access_ops_t`) and the cancel token reach the C call unchanged, and the owned, move-only `AccessDecision` result carries `allowed()`, `denied_ops()` and an optional `reason()`, releasing the reason with `ovstorage_clear_access_decision` exactly once. A verdict, allowed or denied, is a successful `Result`; not reaching one (`NoRoute`, a backend error, `Cancelled`) is the failure, with the C error's code name as for `stat`. `InfoView::effective_permissions()` is the permissions a stat reported, or `std::nullopt` when the backend did not report permissions (distinct from a reported set that permits nothing); `RootInfo::capabilities()` says which routes answer either (`supports_access_check`, `populates_effective_permissions_on_stat`).
- **Listing.** `list(prefix, options, max_results, cancel)` and
  `list_versions(address, max_results, cancel)` collect the C API's entry
  stream into a `List` (`size()`, `address(i)`, `info(i)`, `take()`);
  `max_results` bounds the collection (zero keeps every entry) and
  `truncated()` reports when the bound stopped it short, so a truncated `List`
  is a prefix of the listing. `list_async` and `list_versions_async` take an
  entry callable (a borrowed `InfoView`, valid only during the call; `clone()`
  keeps it) and a terminal callable that receives the `Status` exactly once.
  `ListOptions` carries `recursive`, `fields` and `versioned_address`. Combine `InfoFields` values such as `InfoFields::size | InfoFields::etag` in C++, or use `OVSTORAGE_INFO_FIELD_*` constants in the C options mask.
  The wrapper enforces a bound through a cancel token it owns when the caller
  passes none; a caller-owned token is never cancelled by the wrapper, so with
  one the stream drains to its end and the entries past the bound are dropped.
  Cancelling a token from inside the entry callable is legal; an entry
  callable that is slow back-pressures the producer and delays cancellation.
- **Connection watches.** `watch_connections_async(on_change, on_done, cancel)` delivers a full `Snapshot`, then `Added`, `Updated` (including sign-in state), and `Removed` events. The move-only `ConnectionChange` owns its snapshot or connection payload and copies removal strings; move from the callback's `ConnectionChange&` to retain it. `snapshot()` and `connection()` return pointers borrowed from that value. `on_done` receives the terminal `Status` exactly once: `Cancelled` on explicit cancellation, or `Ok` when the Stack is destroyed, the stream ends, or the Layer offers no update stream after its Snapshot. The C API uses one multi-fire callback; its terminal fire has a NULL event and `done == true`, with a NULL error for successful completion (Ended). Once watch delivery is reserved, change events and the terminal fire, including an initial listing failure, arrive on a dedicated pump thread with one callback in flight per watch. Invalid arguments or failures to reserve delivery may report their terminal inline or on a runtime worker before any listing is submitted. A separate pull thread coalesces pending Updated rows by `(target, id)` in a bounded queue while a consumer is blocked. Structural events and authentication-state transitions preserve their ordering boundaries. Producer-reported lag triggers a fresh Snapshot and a replacement stream. The Router preserves child-specific removal commits in merged Snapshots, allowing the C watch to report the removed owning target even when children share an id. An ambiguous id-only Removed from another producer carries a NULL target and requests a resync Snapshot. All resyncs share a lifetime limit of eight re-list attempts; a further request ends the watch with `ResourceExhausted` instead of another re-list or Snapshot. Do not destroy the Stack from either callback.
- **Programmatic Stacks.** `StackBuilder` wraps `ovstorage_create_stack` ...
  `ovstorage_build_stack_sync`: `add_layer`, `layer_config`, `add_connection` (a
  `ConnectionRequest` with `config`, `credential`, `display_name`, `persist`),
  `set_root`, `set_inner`, `set_children`, `set_product_info`,
  `set_persistence_id`, `build`. `ConfigValue` converts from strings, `bool`
  and integers (`ConfigValue::toml` for tables). Steps chain; the first
  failure is kept in `status()`, names the step, and makes later steps
  no-ops, so one check after `build()` suffices; a `ConfigValue` or
  `ConnectionRequest` the C side declines is destroyed by the builder.
  `set_product_info(name, version)` and `set_persistence_id(id)` take
  `std::optional<std::string>` and go in any order before `build()`: for
  product info an absent value is not set, both absent clears, and a version
  without a name emits no token; for the persistence id absent or empty
  clears, and leading or trailing Unicode whitespace is refused with
  `InvalidArgument`.
- **Plugin directories.** `Registry::load_plugin_dir` loads every plugin
  library in the directory (`libovstorage_plugin_*.so`/`.dylib`,
  `ovstorage_plugin_*.dll`) in sorted name order and, by default, records
  plugins the host policy refuses, such as a test-only plugin, in `skipped()`
  (`PluginRejected`) rather than failing; `PluginDirOptions` carries
  `allow_test_plugins` and `skip_rejected`. The call is not all-or-nothing:
  it stops at the first other load failure and returns it, and the plugins
  loaded before that one stay registered (`loaded()` names them). A missing
  or unreadable directory,
  and one holding no plugin library, both report `NotFound` with
  `code_name == "NotConfigured"` (so `is_not_found()` is false); a directory
  whose every plugin is refused by policy reports `PluginRejected`.
- **Handing a Stack across copies.** `Stack::share()` exports one
  `SharedStack` (`ovstorage_export_handle`). Pass its raw
  `OvStoragePlugin_LayerHandle` (`release()`) to the other copy, which adopts
  it with `Stack::adopt(SharedStack::from_raw(raw))`
  (`ovstorage_import_handle`). Only the C struct crosses the boundary. Within
  one copy, `Stack::retain(borrowed)` gives an owned Stack over a borrowed
  root. The refusal and disposal rules follow `ovstorage_import_handle`: a
  `SharedStack` never adopted is dropped through its vtable, except one whose
  vtable the import would not trust (NULL, or a `struct_size` below this
  build's table), which `adopt` refuses and leaves with the caller, and whose
  destructor abandons it without calling `drop`, as import does; see the
  paragraph "Match the plugin ABI, and check it" under
  [Embedding ovstorage in a library](#embedding-ovstorage-in-a-library).
- **Symbols.** The wrapper lives in an inline namespace spelled
  `v<MAJOR>_<MINOR>_<PATCH>_abi<ABI>` from the `OVSTORAGE_VERSION_*` and
  `OVSTORAGE_PLUGIN_ABI_VERSION` macros (`OVSTORAGE_CXX17_ABI_NAMESPACE`
  overrides it); callers still write `ovstorage_cxx17::Stack`. On GCC and
  Clang outside Windows (ELF and Mach-O) that namespace is
  `visibility("hidden")` (`OVSTORAGE_CXX17_VISIBILITY` overrides the
  attribute), so a library exports no wrapper code even from a translation
  unit built with default visibility, and two libraries that each embed a copy
  of the C sources run their own wrapper over their own runtime. On Windows
  the macro is empty: an MSVC DLL exports only what it declares, but a MinGW
  or Cygwin DLL exports every external symbol by default, wrapper code
  included, so windows-gnu embedders control exports themselves (a `.def`
  file, `-Wl,--exclude-all-symbols`, or `__declspec(dllexport)` on their own
  API alone).
  Build wrapper translation units with `-fvisibility=hidden` anyway: wrapper
  types are hidden types, so GCC warns (`-Wattributes`) about a
  default-visibility class of yours that holds one; give an exported class
  explicit visibility instead. `-fvisibility-inlines-hidden` alone leaves the
  type-info of the `std::function` callbacks the wrapper accepts exported, and
  a build that defines `OVSTORAGE_CXX17_VISIBILITY` as empty must use
  `-fvisibility=hidden`. A wrapper object crosses a library boundary only when
  both sides reach the same runtime copy; between copies, hand over only
  `SharedStack::release()`'s `OvStoragePlugin_LayerHandle`.
- **Ranges.** `ReadOptions::window(offset, length)` returns a `Result` and
  refuses a zero length or a wrapping window; `ReadOptions::range(offset,
  length)` is its unchecked form for ranges already validated (a violation
  aborts).
- **Read preconditions.** `ReadOptions::if_match_etag` pins a read to the
  etag `stat` or `write` returned; a stale etag completes with
  `ObjectModified` (`Status::is_object_modified()`), and an engaged empty etag
  is refused with `InvalidArgument`.

`cargo test -p ovstorage-c-source-cc-test --test cxx17` runs the wrapper's
contract test (`tests/cc/cxx17_wrapper.cpp`) against the file backend and,
with the test plugins built, a router(file, http) Stack over an in-process
loopback origin. `tests/cc/two_copy_cxx17_*` is the two-library
symbol-isolation check (Linux): two shared libraries each embed a runtime copy
and include the wrapper, neither exports it, and a Stack passes between them.
`ovstorage-core/ovstorage-c-source-cc-test/cxx17_standalone.sh` builds the
same tests without cargo, for other compilers, `-fno-exceptions -fno-rtti`
and sanitizer runs; its `--run` pins `OVSTORAGE_AUTH_DIR` and `NO_PROXY` for
the loopback origin, so only a wrapper binary started by hand needs
`NO_PROXY=127.0.0.1,localhost` for the plugin leg.

## C ABI stability at 1.0

The project is pre-1.0. At 1.0, stability applies to exported C symbols, POD
layouts, enum/status values, callback signatures, ownership rules, and
documented thread/cancellation behavior.

The two surfaces in this tree reach that guarantee differently, because they
are distributed differently:

- `ovstorage.h` is the header for the C implementation shipped beside it.
  Consumers compile the header and `src/*.c` together, so there is no binary
  boundary between them to freeze; its compatibility story is source-level,
  and it is free to evolve with the implementation it declares.
- `ovstorage_plugin.h` is a genuine binary contract. Plugins are prebuilt
  cdylibs the host `dlopen`s at runtime, so host and plugin are compiled
  separately and must agree on layout at the ABI level. It stays generated
  from the `ovstorage-plugin` crate, and a layout change requires a version
  bump.

The struct-extension machinery follows the distribution model, so the two
headers differ here:

- `ovstorage_plugin.h` uses two separate mechanisms, and they are not applied
  to the same structs. The 44 structs that cross the boundary as a
  caller-declared unit — every per-operation `*Options` and `*Request`, the
  manifest, the init result, both vtables, `HostCallbacks`, and the kind
  descriptors — begin with `size_t struct_size`. Callers set it to
  `sizeof(the version they compiled against)`; callees validate the known
  prefix before reading fields, accept larger future structs, and ignore
  unknown tails. Trailing reserved slots are the *second*, narrower
  mechanism: they sit on the `*Request` structs and the vtables, so a new
  field or function slot lands without moving anything. The `*Options`
  structs have no reserved slots (bar the two directory ones) and grow by
  appending a field and bumping `struct_size` — prefix validation is the
  whole guarantee there. Breaking layout or semantic changes require a new
  versioned type or symbol.
- `ovstorage.h`'s public structs carry neither `struct_size` nor reserved
  padding. Header and implementation are always compiled from the same tree,
  so there is no version skew for a size field to detect and no need to
  reserve space for fields that can simply be added. A field a caller does not
  know about cannot exist; a field that changes shape is a compile error --
  the same diagnostic prefix-validation machinery substitutes for on the
  plugin ABI, obtained here for free.

A consumer is of course free to repackage these sources into a shared library
of their own, and that does reintroduce a binary boundary — but it is *their*
boundary, spanning *their* build of the library and *their* callers. They own
its stability: they choose when to rebuild, what to version, and whether to
freeze layouts. This distribution cannot make that guarantee on their behalf
(it does not know which subset they export or when they cut a release), so it
does not charge every consumer for machinery only repackagers need. A
repackager who wants prefix-validated extensibility should add it at their own
surface, where they control both sides of it.

Completed snapshots use visible read-only structs: `ovstorage_info_t`,
`ovstorage_connection_t`, `ovstorage_auth_event_t`, `ovstorage_root_info_t`, and their
list forms. Pointer fields borrow storage owned by the enclosing snapshot;
list item arrays are contiguous and borrowed from the list. Destroy only an
independently owned snapshot or its enclosing list. `ovstorage_clone_info`
deep-copies an `Info` when it must outlive a borrowed list item.

Live runtime objects remain opaque handles. Buffers and snapshot strings are
copied into allocations released by their documented clear or destroy
function.

The storage plugin ABI is separately versioned from the application C API.
Both use versioned manifests/vtables and exact compatibility checks.

## Embedding ovstorage in a library

Several independently compiled copies of these sources can share one process.
A host, a resolver, and an adapter each vendoring the tree get their own copy,
and they hand a built Stack between those copies through
`ovstorage_export_handle` and `ovstorage_import_handle`. The arrangement is
supported, with rules that keep the copies from interfering.

**Build each shared library with hidden visibility.** Compile `src/*.c` with
`-fvisibility=hidden` (or the MSVC equivalent of not exporting by default) and
export only the entry points your own surface needs. Every `ovstorage_*` and
`ovc_*` symbol then stays private to the library that defines it, so two copies
in one process never interpose on one another's functions or process-global
state. Exporting them instead lets the dynamic linker bind one copy's call to
another copy's definition, which silently merges state that must stay separate.

**Only the exported handle crosses between copies.** The one value that may
pass from one copy to another is the `OvStoragePlugin_LayerHandle` that
`ovstorage_export_handle` mints — the shared plugin ABI from
`ovstorage_plugin.h`, whose layout both copies agree on. An
`ovstorage_layer_handle_t *` must never cross: it is an opaque handle into the
copy that created it, wired to that copy's allocator, worker pool, and vtables,
and dereferencing it from another copy is undefined. Export in the producing
copy, import in the consuming copy, and let the consumer drive the result.

**Each copy keeps its own state, and stays loaded.** The worker pool, the
set-once host callbacks and auth substrate, and the durable credential store
are process-global *within each copy*, not once per process. An initialized
runtime starts detached worker threads that run for the life of the process,
and no operation shuts them down: destroying every handle does not stop them.
An initialized runtime image must therefore remain loaded until process exit.
Do not `dlclose` or otherwise unload a copy that has initialized its runtime,
even after every handle and stream it produced is destroyed, because its worker
threads keep return addresses into its code. The import may outlive the
exporting `ovstorage_layer_handle_t` (the root proxy holds the inner Layer alive
through a counted reference), but it may not outlive the copy itself.

**Match the plugin ABI, and check it.** `ovstorage_import_handle` refuses a
handle whose `abi_version` is not this copy's `OVSTORAGE_PLUGIN_ABI_VERSION`,
returning `OVSTORAGE_STATUS_INCOMPATIBLE_TYPE` and consuming the handle exactly
once. A handle whose vtable lacks the required slots is refused the same way.
Two refusals happen before the vtable header is trusted and do not consume the
handle: a NULL `state` or `vtable` returns `InvalidArgument`, and a vtable whose
`struct_size` is smaller than this copy's returns `IncompatibleType`. Ownership
stays with the caller after either. Release the handle through the producer's
own cleanup mechanism. Call `vtable->drop(state)` only when the vtable and its
drop slot are known to be valid, because a NULL or undersized vtable may not
expose a safe drop slot. Two copies built from different source drops can
coexist as long as their plugin ABI versions agree.
`ovstorage_get_plugin_abi_version()` returns the value a copy accepts and
`ovstorage_get_version()` returns its `MAJOR.MINOR.PATCH` release string (also
available as the `OVSTORAGE_VERSION_*` macros at compile time), so a consumer
can confirm agreement with another component's copy before exchanging a handle
rather than discovering a mismatch at import.

**Allocate request buffers on the ABI heap when you drive the raw vtable.**
A consumer that calls the exported handle's vtable slots directly, instead of
importing it, hands each slot a request that the slot then owns. Allocate
every `Str`, `Bytes`, and `List` buffer the request reaches with `malloc` on
POSIX or `HeapAlloc(GetProcessHeap(), ...)` on Win32, because the slot
releases them through that heap whether it serves the request or declines it.
A stack array, a string literal, or memory from any other allocator corrupts
the heap when the slot frees it. The request struct itself and its
`extensions` stay the caller's. A request that never reached a slot is
released with the release helper for the slot's request type from
`ovstorage_defaults.h`; helpers are named after the request type, not the
slot, so `materialize`'s `OvStoragePlugin_ReadRequest` is released with
`ovstorage_plugin_read_request_release`. The
[allocator contract](../docs/public/plugin-development/README.md#allocator-contract)
states the full rule.

**Own teardown in order.** Destroy every imported `ovstorage_layer_handle_t`
(`ovstorage_destroy_layer_handle`) and release every derived stream before the
copy that produced them shuts down. Releasing an import drops the producing
copy's reference to the shared inner Layer exactly once. A handle that was never
imported, or that `ovstorage_import_handle` refused without consuming, is
released through the producer's own cleanup mechanism; `vtable->drop(state)` is
called only when its vtable and drop slot are known to be valid (see "Match the
plugin ABI, and check it" above). The runtime has no
shutdown operation, so releasing handles leaves the copy loaded; see "Each copy
keeps its own state, and stays loaded" above.

Known hazards of the multi-copy arrangement, each tracked separately:

- **Values are freed by the copy that made them.** An `ovstorage_bytes_t`,
  `ovstorage_info_t`, error message, or snapshot returned by a call into copy A
  is released by copy A's matching destroy function, because it was allocated
  by copy A's allocator. Passing it to another copy's destroy mixes allocators.
  Values that cross the ABI boundary with the handle instead are minted and
  reclaimed on the process-wide operating-system heap (`abi_alloc`) documented
  on `ovstorage_plugin.h`.
- **Per-copy process-global state is initialized more than once.** Pinning the
  auth substrate or registering host callbacks affects only the copy it runs
  in, so a value that one copy expects to be process-wide is not seen by
  another. Configure each copy that needs it.
- **A plugin file is loaded by exactly one copy.** A Rust plugin image binds
  to the host identity that initializes it first; another copy's
  `ovstorage_load_plugin` of the same file fails with `InvalidArgument` and
  a `Warn` record through that copy's log route. The other copies reach the
  plugin's Layers through `ovstorage_export_handle` / `ovstorage_import_handle`
  from the loading copy; see [Several embedded copies of the runtime in one
  process](#several-embedded-copies-of-the-runtime-in-one-process). The
  cc-test two-copy http leg pins both halves of this rule.
- **Each copy reports its own runtime threads.** `ovstorage_is_runtime_thread`
  answers for the worker pool, stream and build threads, and callbacks of the
  copy that is asked. A thread running another copy's completion callback
  answers `false` in this copy, so code that blocks from inside another copy's
  callbacks must ask that copy as well.
- **A version or ABI skew is silent until a handle crosses.** Mismatched copies
  run independently without complaint; the mismatch only surfaces at
  `ovstorage_import_handle`. Compare `ovstorage_get_version()` /
  `ovstorage_get_plugin_abi_version()` up front when the copies come from different
  builds.

## Declarative Stack configuration

Applications can build the canonical `[ovstorage]` TOML schema directly rather
than reproducing its topology with imperative calls. The C surface owns an
opaque, reusable `ovstorage_stack_config_t`; the C++20 wrapper exposes it as the
move-only `ovstorage::StackConfig`, and `ovstorage_cxx17.hpp` as
`ovstorage_cxx17::StackConfig`.

```c
ovstorage_registry_t *registry = ovstorage_create_registry();
ovstorage_stack_config_t *config = NULL;
ovstorage_layer_handle_t *root = NULL;
ovstorage_error_t error = {0};

ovstorage_status_t status = ovstorage_create_stack_config_from_toml_path(
    "app.toml", &config, &error);
if (status == OVSTORAGE_STATUS_OK) {
    status = ovstorage_build_stack_from_config_sync(
        config, registry, NULL, &root, &error);
}

ovstorage_destroy_layer_handle(root);
ovstorage_destroy_stack_config(config);
ovstorage_destroy_registry(registry);
ovstorage_clear_error(&error);
```

`ovstorage_create_stack_config_from_toml_path` applies the `OVSTORAGE__` environment
overlay. `ovstorage_create_stack_config_from_toml_string` deliberately does not.
`ovstorage_create_stack_config_from_default_path` tries `./ovstorage.toml`, then the
XDG user config path, and succeeds with a null config when neither exists.
Overlay prefixes and key paths are ASCII case-insensitive; key paths themselves
must be ASCII, values must be UTF-8, and overlapping table paths coalesce.

A parsed config retains literal credential bytes until it is destroyed. The C
loader clears file, overlay, and parser storage before releasing it, but
`${NAME}` references are preferred because only the placeholder remains in the
reusable config.

The registry controls factory resolution. Load trusted plugin cdylibs, register
their factories, and keep the plugin handles alive before building a config
that names those kinds. The config loader performs no directory scan and has
no backend-specific kind list. A config and registry remain reusable after a
blocking or asynchronous build starts.

Both `ovstorage_build_stack_from_config_sync` and `ovstorage_build_stack_sync` match the
Rust builder: after the graph exists, declared connections
(`[[ovstorage.connections]]` in TOML) are applied through the built root in
declaration order. The loaded router compares roots by node, so
`https://origin/assets` equals `https://origin/assets/`; containment is not a
collision, and nested roots use longest-prefix routing. A connection whose
every root is already served by another layer is skipped after a successful
rollback; the rest of the stack builds, with a WARN targeting `ovstorage.stack`
delivered through the plugin log sink (`ovstorage_set_plugin_log_options`)
or stderr, subject to the configured log level. If rollback fails, the
connection remains registered but the router withholds its roots. The build
continues with a distinct WARN for `CommitAmbiguous` with next action
`remove-refused-leftover`, unless cancelled; remove that connection by hand.
A partial overlap is kept: the contested roots stay with the incumbent
(first declared connection), regardless of router child order, and unique
roots remain routable. At
runtime, `ovstorage_add_connection` returns code name `RouteConflict`
(status `PreconditionFailed`) for a total collision whose rollback succeeds,
or `CommitAmbiguous` (status `Internal`) if rollback fails. Use
`ovstorage_replace_connection` to hand a prefix to a successor atomically,
without a remove/add gap, on the `http`, `s3`, and `azure` backends; other
backends return `Unsupported`. Use
`ovstorage_get_error_code_name` to distinguish `CommitAmbiguous` from other
errors with status `Internal`. Partial overlaps keep the same shadowing
behavior. Connections seeded from a layer's own config
are outside the add path. See
[address-root collisions at startup and at runtime](../docs/public/configuration.md#address-root-collisions-at-startup-and-at-runtime)
for the shared contract and the HTTP plugin's config-seeding note.

Built layer handles retain their producing factories for their full ABI
lifetime. This keeps each plugin alive if a router retains a child for
background work after the public root handle is destroyed.

## Layer config and connection roots

`ovstorage_add_layer_config_to_stack` records factory-time configuration for any
declared Layer and forwards it through the plugin ABI during Stack build.
Connection configuration remains separate.

The built-in file backend's `create_backend` accepts no Layer config: every root arrives through a connection (`ovstorage_add_connection_to_stack` before build, or `ovstorage_add_connection` at runtime) whose config carries a `root` string. A configured file Layer fails with `InvalidArgument`. On POSIX a backend with no connections routes nothing (`NoRoute`). On Windows, as in the Rust backend, a backend with no connections, or with a connection whose `root` is `file:///` (`file:` and `file:/` are the same root), serves the whole local filesystem under the synthetic `file:///` root, which lists the logical drives; see "Serving the whole filesystem" in [the file backend page](../docs/public/plugin-storage/plugin-file.md).

A file connection also accepts the boolean `case_insensitive`, defaulting to
`true` on Windows and `false` elsewhere. Both declared and runtime connections
can override that default. Discovery advertises the rule to loaded routers;
root matching folds ASCII only when enabled. Filesystem access anchors the
matched prefix to the configured root's spelling and retains the request's
suffix, so a recased sibling directory stays outside the served namespace.

A file connection accepts the boolean `confine_to_root`, defaulting to `false`,
with the meaning the Rust backend gives it. A root that leaves it unset follows
a symlink inside the root wherever it leads. A root that sets it checks the
canonical path of every address it encloses against its own canonical root and
refuses one that leads outside with `PermissionDenied`. A recursive listing
omits such an entry. A watch does not: a snapshot that meets an entry leading
outside ends the watch with `PermissionDenied`. (On Windows a link of a kind
the backend refuses, whose target it therefore cannot check, is left out of
the snapshot as it is left out of a listing.) The check compares canonical
paths exactly, whatever `case_insensitive` says. A value that is not a boolean is refused with
`InvalidArgument`.

## User metadata

The file backend stores no user metadata. A `write` whose `user_metadata`
map is non-empty is refused with `Unsupported` before anything touches disk
(a present-but-empty map is accepted), `update_metadata` is `Unsupported`,
`stat` and `list` report an empty map, and the descriptor declares
`supports_user_metadata = false`. A `.ovstorage-meta` directory found on disk
is ordinary content: it is listed, addressable, and blocks `delete_directory`
of its parent with `DirectoryNotEmpty` like any other entry.

`delete_directory` clears an atomic-write staging temp whose writer no longer
holds its advisory lock; a temp whose lock is held is a write in flight and
refuses the removal with `DirectoryNotEmpty`. Every other entry blocks the
removal. A symlink or name-surrogate reparse point at the addressed directory
is refused with `InvalidArgument`, matching the Rust reference.

## Durable credential store

The standalone C host backs the plugin ABI's `secret_get`, `secret_put`, and
`secret_delete` callbacks with a dependency-free, durable plain-file store.
Its scope is one OS user, one auth directory, and one application namespace.
Credentials survive a process restart and are shared by every process for
that user that pins the same auth directory and namespace. Opening the
substrate is lazy: resolving and pinning it performs no file I/O until a
secret callback first uses the store.

`ovstorage_init_auth_substrate_options_t.credential_namespace` selects the
application namespace. NULL selects `default`; an explicit value is 1–64
bytes of `[A-Za-z0-9._-]` and starts with an ASCII alphanumeric character.
Unrelated applications should choose distinct namespaces so that equal
plugin credential keys cannot collide. Cooperating applications share
credentials by choosing the same namespace.

Call `ovstorage_initialize_auth_substrate` before loading a plugin to pin the pair.
The pin is one-shot and global to each runtime copy: repeating the same
resolved directory and namespace is a no-op, while changing either is
unsupported. Passing NULL
for the options selects the default directory and namespace; a non-NULL
options struct must set at least one of `auth_dir` or `credential_namespace`.
An explicit empty or relative `auth_dir`, or an empty or relative
`OVSTORAGE_AUTH_DIR`, is invalid and does not pin the substrate: the store
re-opens paths under that directory for the life of the process, so it must
not move with the working directory (the same rule the platform variables
already follow). On Windows that also excludes drive-relative (`C:dir`) and
root-relative (`\dir`) forms: a drive qualifier must be followed by a
separator, or the path must be UNC, which is what the shared
`ovc_path_is_absolute` predicate enforces on every arm.
The Rust hosts' `ovstorage::auth::default_state_root` applies the same rule:
an empty or relative `OVSTORAGE_AUTH_DIR` returns `InvalidArgument`.
Every host refuses such an override instead of resolving it against the
working directory.
Every process that is meant to share credentials must pin the same pair.

The stack owner can instead register the substrate with `ovstorage_initialize_auth_substrate_with_authority`, before the first `ovstorage_load_plugin`. That call mints the copy's one `ovstorage_credential_authority_t`, only when it creates the substrate; once a substrate exists, whether pinned explicitly or auto-initialized by a plugin load, it answers `OVSTORAGE_STATUS_ALREADY_INITIALIZED` and mints nothing. Holding the authority, the owner reads a connection's current access token with `ovstorage_get_access_token` (by `owning_target` and `connection_id`, or by normalized realm such as `discovery:https://host/`, `nucleus:server/` or `oidc:https://issuer/`), and watches token changes with `ovstorage_watch_tokens` (`OVSTORAGE_AUTH_EVENT_KIND_TOKEN_CHANGED` events carry no token bytes). Plugins answer through the required `current_access_token` vtable slot and report changes through the host's `token_rotated` callback; the C host delivers those reports to watchers on its runtime, never inside the reporting plugin's call.

The auth-directory resolution order is the same as in the Rust hosts:
`OVSTORAGE_AUTH_DIR`, then the platform per-user data directory plus
`ovstorage/auth`, then a user-scoped directory below the process temporary
directory when the environment names no home. The environment override is
the simplest way to pin a deployment or test. Within that directory a
namespace owns these paths:

- `<auth_dir>/c-credentials/<stem>.creds` is the record file.
- `<auth_dir>/c-credentials/<stem>.lock` coordinates readers and writers.
- `<auth_dir>/c-credentials/<stem>.creds.tmp` is transient replacement state.

The stem is the lowercase hexadecimal encoding of the namespace's ASCII
bytes. This injective encoding keeps case-distinct namespaces isolated on
case-insensitive filesystems while leaving namespace comparison case-sensitive.

On POSIX, the auth and `c-credentials` directories are `0700`, store files
are `0600`, and any missing ancestors the host creates on the way are `0700`
too rather than `0777 & ~umask` (a pre-existing ancestor keeps its mode);
opens refuse symlinks and files or directories owned by another user. On Windows, directories and files receive a protected owner-only DACL
and reparse points are refused; a pre-existing directory or file is accepted
only if its owner is the process token's user or the token's default owner
(the built-in Administrators group for an elevated token), because a foreign
owner keeps implicit `READ_CONTROL | WRITE_DAC` no matter what the DACL says,
so it is refused with `EACCES` as on POSIX. These file permissions are the
whole protection for the credentials: the bytes are stored in the clear, as
they are in the Rust store. The store does not put credential values in its
errors or logs.

On Windows, absolute filesystem paths passed to Win32 are normalised with
`GetFullPathNameW` and passed in `\\?\` extended-length form; paths already
carrying an extended-length or device prefix are preserved. An
`OVSTORAGE_AUTH_DIR` or file-backend root deep enough to push paths such as
`<auth_dir>/c-credentials/<stem>.creds` past `MAX_PATH` therefore works without
the `LongPathsEnabled` registry opt-in. The 255-character per-component limit
is unchanged, and relative paths (such as config files) are passed as before.

Every mutation holds the namespace lock, reads and validates the complete
record file, writes a complete replacement to `.creds.tmp`, syncs and closes
that file, atomically replaces `.creds`, and syncs the containing directory.
On Windows every file primitive inside the lock (opening `.creds`, removing a
stale `.creds.tmp`, creating the replacement, and the replacement itself)
retries a transient sharing or access-denied failure, because an antivirus
scanner or the search indexer commonly holds a freshly written file open for a
few milliseconds without write or delete sharing, and a single attempt would
turn that into a spurious `secret_get` or `secret_put` failure under
cross-process contention. The retries share one two-second budget per
operation, so a held file delays an operation by at most two seconds in total
against the ten-second lock timeout other processes are waiting on; once the
budget is spent the failure is reported with the same error a single attempt
would have given. A read-only `.creds.tmp`, or a file whose ACL genuinely
denies the process, spends that budget before the same error is reported. A
failure before replacement leaves the prior record file in place. A
failure to sync the directory after replacement is still reported because
the replacement's crash durability is not guaranteed. The next mutation
removes stale transient state before creating its replacement. A process
crash therefore cannot expose a partially written `.creds` file.

Reads use the same lock, so processes observe a complete file rather than a
partial update. Lock acquisition is bounded at 10 seconds; exceeding that
bound returns `Transient`. On Windows a waiter queues its `LockFileEx` request
in the kernel and waits on it up to that bound, instead of polling with
`LOCKFILE_FAIL_IMMEDIATELY`, so a neighbour that releases the lock and
immediately takes it again no longer wins through a polling gap. On POSIX the
waiter retries nonblocking `fcntl` locking with a sleep between attempts.
The lock file is per namespace, so unrelated namespaces do not serialize
each other.

Lock identity matters when several runtime copies share a credential store.
Linux and macOS use `F_OFD_SETLK` locks owned by each open file description;
Windows uses `LockFileEx` locks owned by each file handle. Separate opens of
the same lock file therefore exclude each other even within one process.
On POSIX targets without OFD support, or when the kernel rejects the OFD
command with `EINVAL`, the lock primitive falls back to process-scoped
`F_SETLK` locks. That fallback coordinates separate processes but does not
exclude runtime copies within one process. The credential store refuses
every read, write, and delete using that fallback before accessing credential
records. The callbacks return `StateRootUnavailable` with a diagnostic naming
the missing open-file-description locking and the cross-copy restriction.
Credential storage on POSIX requires a kernel and filesystem with OFD support;
separate namespaces or application serialization do not bypass this check.

The v1 file begins with the 16-byte `ovstorage-creds\0` magic, followed by a
little-endian 32-bit format version and record count. Each record contains
four little-endian 32-bit lengths followed by the bytes for `backend_kind`,
`connection_id`, `field`, and credential value, in that order. A trailing
64-bit little-endian FNV-1a checksum covers every preceding byte. The
checksum detects damage; it is not encryption or cryptographic
authentication.

A corrupt, truncated, oversized, or unsupported record file is refused and
reported as `StateRootUnavailable`, with the record-file path and the reason
in the error; a path too long for the message is elided from the left so the
file name and the reason both survive.
The host never resets or overwrites that file during a failed read. Recovery
is an operator action: move the named file aside and authenticate again to
create a fresh store.

Store-owned credential buffers and temporary encoded images are zeroed before
release (`SecureZeroMemory` on Windows). This limits ordinary reuse of freed
memory but makes no promise of forensic secure deletion from memory, storage,
backups, or filesystem snapshots.

Directory, permission, format, and I/O failures surface from `secret_get`,
`secret_put`, or `secret_delete`; persistence failures are never converted to
an in-memory success. There is no in-memory fallback. The C store does **not**
interoperate with the Rust hosts' `auth.sqlite`, even though both stores live
under the same resolved auth directory.

### Test harnesses

Any harness or example that drives the C host without calling
`ovstorage_initialize_auth_substrate` resolves the real per-user auth directory. It
must set `OVSTORAGE_AUTH_DIR` to a scratch root before loading a plugin,
because the credential store persists anything the run writes. The
`make c-source-examples` gate pins this variable beneath its own temporary
root for every leg it runs: the examples, the embedded `*_TEST_MAIN` suites,
the secret-wipe seam, and the leak contracts.

### Why a plain file rather than sqlite

SQLite and a plain file were both acceptable durable designs. The plain file
fits this store because an application namespace normally holds only a
handful of records, and every required primitive — exclusive create, file
and directory sync, atomic rename-replace, owner-only DACL construction, and
secure zeroing — already exists in this source tree. The sqlite amalgamation
would add roughly a quarter-million lines of third-party C, WAL shared-memory
caveats, and third-party-notice maintenance to a distribution whose
integration surface is deliberately a file list.

## OAuth helper status

`ovstorage-oauth` does not exist today and is not included in this source
distribution. OAuth device-flow and browser-flow helpers for C consumers are
planned for that crate, with delivery tracked by its owning PR. Until that
planned work lands, this source set provides no built-in OAuth flow helper;
applications obtain authentication through a capable plugin or broker, or
supply their own implementation.

## Several embedded copies of the runtime in one process

An application can compile the runtime into several components in one
process. Each copy has its own auth substrate and log route, but loading the
same plugin file can share one plugin image between those copies. Observe
these rules:

- **Callbacks:** A Rust plugin image binds to the first initializing host's
  identity: its `host_state` and callback code. Repeated initialization from
  that same identity is accepted; the callback-table address and host kind
  do not distinguish hosts. A different runtime copy's load fails with
  `InvalidArgument`, and the plugin emits a `Warn` record through the
  rejecting copy's own log route. Its callbacks remain bound to the first
  host. This constrains sharing rather than giving one plugin image separate
  callback state for each copy. Designate exactly one copy to load plugins;
  other copies use `ovstorage_export_handle` and `ovstorage_import_handle`
  to access its stacks. Custom plugins must enforce their own host binding.
- **Locks:** Credential-store locks are per open file description on Linux
  and macOS and per handle on Windows, so independent runtime copies contend
  on the same namespace lock. If POSIX selects the process-scoped `F_SETLK`
  fallback, credential operations fail with `StateRootUnavailable` and a
  diagnostic before accessing records, as described in
  [Durable credential store](#durable-credential-store).
- **Lifetime:** An import pins the producer's plugin registrations through
  the exported root's retained factories. The producer may destroy its
  handle, registry, and `ovstorage_plugin_t` objects while imports remain
  alive. The last reference drops the root Layer before releasing those
  factories. The producer's runtime copy must stay mapped while any import
  lives. A copy that has initialized a Rust plugin image must stay mapped
  until the process exits: the image stays bound to that copy's callback
  table after every plugin object is destroyed, and later loads from any
  copy compare against it. Other plugins require the initializing copy to
  stay mapped while they can call its callbacks. Runtime mappings are the
  embedding application's responsibility.

## Platform status

POSIX and Win32 source paths compile in CI. The embedded `*_TEST_MAIN` suites,
including the dedicated `credential_store` suite, and the cc-test round-trip /
contract harness run on both platforms; a few cases remain Unix-gated where
they pin POSIX-only facilities: symlink planting and credential-store symlink
assertions (the Win32 `temp_dir` suite plants its own symlinks when Developer
Mode or `SeCreateSymbolicLinkPrivilege` allows it, and skips those legs
otherwise), `chmod` and credential-store mode-bit assertions,
ThreadSanitizer's condvar race, the build-abandon regression's companion
plugin, the two-copy harness (a host binary and a `dlopen`-loaded shared
object compiled from the same runtime sources, covering callback rejection,
lock exclusion, and imported plugin lifetime), the C++17 wrapper's two-copy
check (two shared libraries that each embed the runtime, their exported
symbols checked with `nm` and their images told apart with `dladdr`), and
the callback-boundary allocation-failure driver (whose leak assertion
interposes `free` and forwards to `__libc_free`, so it is glibc-only). Both
shipped examples build and run through `CMakeLists.txt.example` on POSIX and
Windows. `Makefile.example` uses GNU make, a POSIX shell, and `cc`-style
flags, so Windows consumers use the CMake example instead.
