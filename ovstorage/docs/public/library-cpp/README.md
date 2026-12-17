<!--
SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0
-->

# Persona: C++20 application using `ovstorage.hpp`

The header-only C++20 wrapper `ovstorage.hpp` composes ABI-v2 Layers with
`ovstorage::Registry` and `ovstorage::Stack`. A successful build returns an
immutable `ovstorage::LayerHandle`; object, introspection, and connection calls
run through that handle. A toolchain below the C++20 floor includes
`ovstorage_cxx17.hpp` at C++17 instead, a blocking and callback-based subset
of the same surface; see [C++17 wrapper](#c17-wrapper) below and the
`ovstorage-c-source/README.md` section "C++17 wrapper".

The C examples use the spellings available with
`OVSTORAGE_HAS_VERB_FIRST_NAMES`. When supporting older headers, check
that macro before using the new function, type and enum names. Feature
macros such as `OVSTORAGE_HAS_CREDENTIAL_AUTHORITY` establish availability
independently of spelling. The compatibility aliases at the end of
`ovstorage.h` let existing callers keep the original names when rebuilding.

> **"ABI-v2" is the plugin ABI family, not an ovstorage release.** The plugin
> ABI carries its own version number (30 in the current source tree and 15 in
> ovstorage 0.2.1, within the v2 family whose floor is 5). Nothing on this page
> named `v2` refers to the package version.

## Build and link

ovstorage ships its C/C++ surface as source. There is no library to link:
add `ovstorage-c-source/src/*.c` to your build, put
`ovstorage-c-source/include` on the header search path, and
`#include "ovstorage.hpp"` from your C++ translation units. The `.c` files
stay compiled as C99; only your own code is compiled as C++.

`ovstorage.hpp` is header-only and needs C++20 coroutines, `<span>` and
`<concepts>`. The C sources need only C99, so a toolchain below the C++ floor
can still build and use the C API. Such a toolchain includes
`ovstorage_cxx17.hpp` at C++17 instead: a header-only wrapper with blocking
and callback-based calls over the same C sources, described in the
`ovstorage-c-source/README.md` section "C++17 wrapper".

`ovstorage-c-source/` carries two worked build files and a round-trip example
that exercises the wrapper end to end:

```sh
cd ovstorage-c-source
make -f Makefile.example check          # builds and runs all examples
```

or, with CMake:

```sh
cp CMakeLists.txt.example CMakeLists.txt
cmake -S . -B /tmp/ovstorage-build
cmake --build /tmp/ovstorage-build
ctest --test-dir /tmp/ovstorage-build --output-on-failure
```

Both are examples of the integration model rather than a supported ovstorage
build system. Copy the pattern into your own build.

## Plugin log routing

Plugin log callbacks are production-quiet by default: the standalone host discards TRACE, DEBUG, and INFO before it formats a record, and writes WARN and ERROR to stderr. `OVSTORAGE_LOG` takes precedence over `RUST_LOG` when no application configuration is installed; the C host derives one threshold from valid comma-separated global and `target=level` Rust-style directives, while a bare valid target selects TRACE. A malformed directive invalidates its whole variable, causing `OVSTORAGE_LOG` to fall through to `RUST_LOG` and then WARN. Target-specific filters require an application sink.

Configure logging during process initialization before loading plugins. The sink is host-owned, receives borrowed target/message bytes, and is serialized across concurrent plugin callbacks; it must stay alive until replaced or reset and must not call ovstorage.

```cpp
void plugin_log(void* state, ovstorage_plugin_log_level_t level, const char* target,
                std::size_t target_len, const char* message, std::size_t message_len) {
    // Route accepted plugin records into the application's logging system.
}

ovstorage::PluginLogOptions logs{
    OVSTORAGE_PLUGIN_LOG_LEVEL_DEBUG, plugin_log, app_log_state};
auto configured = ovstorage::set_plugin_log_options(logs);
```

Call `ovstorage::reset_plugin_log_options()` to restore the `OVSTORAGE_LOG`, `RUST_LOG`, then WARN fallback. The C API offers the same control through `ovstorage_plugin_log_options_t` and `ovstorage_set_plugin_log_options`.

## Plugin metrics routing

`ovstorage_plugin_metrics_sink_t` mirrors the plugin metrics table slot for slot:
`register_instrument`, `add`, `observe`, and `set`. The runtime assigns stable
instrument handles; the sink's registration callback returns `bool` to accept
or refuse each descriptor. Metrics are dropped until a sink is installed.
Instruments registered before installation are replayed to the new sink, and
refusals are remembered for that sink.

Install the sink with the C++20 wrapper:

```cpp
#include "ovstorage.hpp"

ovstorage::Result<void> configure_plugin_metrics(
    const ovstorage_plugin_metrics_sink_t& sink, void* state) {
    return ovstorage::set_plugin_metrics_options(
        ovstorage::PluginMetricsOptions{&sink, state});
}

ovstorage::Result<void> stop_plugin_metrics() {
    return ovstorage::reset_plugin_metrics_options();
}
```

Populate `sink` with its `struct_size` and application callbacks before calling
`configure_plugin_metrics`. Measurement callbacks run concurrently without
serialization; the sink must be thread-safe, must not block, and must not call
ovstorage. Registration callbacks are serialized with each other. Callback
arguments are borrowed for the call. The runtime copies the table and borrows
`state` until replacement or reset, which waits for in-flight callbacks before
returning. Check each returned `Result` before releasing the previous state.

C hosts and applications using the C++17 wrapper call
`ovstorage_set_plugin_metrics_options` directly with
`ovstorage_plugin_metrics_options_t`; passing `NULL` options removes the sink.
Configuration applies to one runtime copy. In a process with multiple copies,
set it on the producer copy that loads the plugins (Kit's storage component in
Kit's two-copy topology), not an importing consumer copy.

## Build a Stack

`Registry` starts with exactly one built-in Layer factory: the `file` backend.
Load trusted ABI-v2 plugins with `Plugin::load`, keep each `Plugin` alive, and
add it to the registry. For an application whose topology is already TOML,
`StackConfig` is the direct path to a built root:

```cpp
#include "ovstorage.hpp"

ovstorage::Registry registry;
// Load the plugins named by app.toml and add each one to registry first.

auto loaded = ovstorage::StackConfig::from_toml_path("app.toml");
if (!loaded.has_value()) {
    // loaded.error() is an ovstorage::Error
}
ovstorage::StackConfig config = std::move(loaded).value();

auto built = ovstorage::sync_wait(config.build(registry));
if (!built.has_value()) {
    // built.error() is an ovstorage::Error
}
ovstorage::LayerHandle handle = std::move(built).value();
```

`from_toml_path` reads the canonical `[ovstorage]` schema and applies the
`OVSTORAGE__` environment overlay. `from_toml_str` parses an in-memory document
without reading the environment. `from_default_path` tries
`./ovstorage.toml`, then the XDG user config path, and returns an empty optional
when neither exists. A config can build more than one Stack. The registry and
config are borrowed only while `build()` starts; the eager task owns the
translated builder until completion.

Environment prefix and key matching is ASCII case-insensitive, while key paths
must be ASCII and values valid UTF-8. Prefer `${NAME}` credential references:
literal credentials remain in the reusable parsed config until its destructor
clears the parser storage.

`StackConfig` never loads plugins itself. Every `kind` in the document resolves
through the supplied registry, so applications choose their plugin discovery,
trust, and lifetime policy explicitly.

Use the imperative `Stack` builder when topology is generated by application
logic rather than loaded from configuration. `Stack` records named layers and
graph edges; `build()` consumes it on success.

```cpp
#include "ovstorage.hpp"

ovstorage::Registry registry;
ovstorage::Stack stack;

auto added = stack.add_layer(registry, "files", "file");
auto rooted = stack.set_root("files");

ovstorage::ConnectionRequest request("file");
request.set_persist(false);
request.add_config(
    "root", ovstorage::ConfigValue::string_("file:///srv/assets/"));
auto connected = stack.add_connection("files", std::move(request));

auto built = ovstorage::sync_wait(stack.build());
if (!built.has_value()) {
    // built.error() is an ovstorage::Error
}
ovstorage::LayerHandle handle = std::move(built).value();
```

Both build paths return `task<LayerHandle>` and drive the non-blocking async
build. Coroutine-native code uses `co_await`; `sync_wait` drives a task to
completion for synchronous callers. An imperative Stack must outlive the await
along with every request recorded in it. Pass `build(options, &cancel)` to
build under a `CancelToken`.

When embedding, both builders follow the Rust builder's
[address-root collision rules](../configuration.md#address-root-collisions-at-startup-and-at-runtime):
declared connections are applied in declaration order, total collisions are
skipped with a WARN after successful rollback, and partial overlaps keep
unique roots routable while contested roots stay with the first declared
incumbent. Roots compare by node (`assets` and `assets/` are equal);
containment uses longest-prefix routing. If rollback fails, the connection
stays registered but cannot route;
the builders continue with a distinct WARN unless cancelled. These warnings
reach the plugin log sink configured by `ovstorage::set_plugin_log_options`
(`ovstorage_set_plugin_log_options` in C), or stderr, subject to the configured
log level. Runtime `add_connection` returns `RouteConflict` for a total
collision whose rollback succeeds (C status `PreconditionFailed`), or
`CommitAmbiguous` (C status `Internal`) if rollback fails, instead of
suppressing the error. Inspect `Error::code_name()` (`ovstorage_get_error_code_name`
in C) to distinguish `CommitAmbiguous` from other errors with status `Internal`.
Use `LayerHandle::replace_connection` to hand a prefix to a successor atomically,
without a remove/add gap, on the `http`, `s3`, and `azure` backends; other
backends return `Unsupported`.

Wrappers use `set_inner`; routers use `set_children`.
`add_layer_config(instance, key, ConfigValue)` supplies factory-time Layer
configuration. Backend connection configuration and credentials remain
separate in `ConnectionRequest`.

There is no directory-scan plugin loader on this surface: enumerate the
cdylibs yourself and call `ovstorage_load_plugin` (or `Plugin::load`) on each.

Plugin loading executes platform loader hooks. Only load trusted paths.
`Plugin::inspect` is for discovery UI and permanently pins the inspected cdylib
for process lifetime, so inspect a path once rather than polling it.

For a complete progression from the one-file Stack through routing, HTTP,
caching, and a native C++ wrapper, follow the
[numbered C++20 examples](https://github.com/NVIDIA-Omniverse/ovstorage/tree/main/ovstorage/ovstorage-c-source/examples/tutorial).

Set `Stack::set_product_info("Kit", "107.1")` before `build()` to identify the
application on backend requests, including connections added to the built
`LayerHandle`. The optional name and version preserve absent values;
`set_product_info()` clears the declaration. The equivalent C call is `ovstorage_set_stack_product_info`.
`StackConfig` accepts `product_name` and `product_version` under `[ovstorage]`;
see [Product identity](../configuration.md#product-identity) for precedence,
transport coverage and connection identity semantics.

Set `Stack::set_persistence_id("<component-id>")` before `build()` to supply
`persistence_id` to connections of kinds that declare the key and lack an
explicit value. Explicit per-connection values, including an empty string,
block injection. The setting also applies to connections added to the built
`LayerHandle` and probe requests made through it.
Eligibility uses backend kind names and schema eligibility copied from registries
supplied to `ovstorage_add_layer_to_stack`, with factories pinned by declared layers
taking priority. A kind outside those snapshots receives no injection.
The equivalent C call is `ovstorage_set_stack_persistence_id`; `NULL` or an
empty string clears the declaration (`set_persistence_id()` in C++ also
clears it). Check the setter result: surrounding whitespace immediately
returns `OVSTORAGE_STATUS_INVALID_ARGUMENT` in C or a failed `Result<void>`
in C++. See the
[services-client persistence semantics](../plugin-storage/plugin-services-client.md#stored-credentials-belong-to-one-account).

## Native C++ Layers

`LayerHandle::export_handle()` mints an owned
`OvStoragePlugin_LayerHandle`. A native C++ Layer can wrap that handle using
the same operational vtable a plugin implements, then pass its own handle to
`LayerHandle::import_handle()`. The imported result is the new driveable root;
Layers above it do not need to know that the implementation is C++ rather than
plugin-provided.

Start wrapper implementations from `OVSTORAGE_PASSTHROUGH_VTABLE` in
`ovstorage_defaults.h`, replace the slots they decorate, and preserve its state
layout rule: the owned inner handle is the first state member. A wrapper with
additional state must replace `drop`. The default `drop` also calls `free()`
on the state block, so a wrapper allocated with `new` must replace it even
when the inner handle is its only state. The native logging example
`examples/tutorial/06_native_layer.cpp` decorates every asynchronous request
slot and demonstrates the complete ownership transfer.

A Layer that calls its inner handle's slots, or any code that drives an
exported handle through the raw vtable, hands each slot a request the slot
owns. Every buffer that request owns is allocated on the ABI heap (`malloc`
on POSIX, `HeapAlloc(GetProcessHeap(), ...)` on Win32), never on the stack or
in a C++ container; the
[allocator contract](../plugin-development/README.md#allocator-contract)
states the rule.

## Surface inventory

Owning wrapper types are move-only and destroy their C handle:

- `Registry`: kind-to-factory registry seeded with the built-in `file`
  backend;
- `Plugin`: one loaded ABI-v2 plugin and its advertised factories;
- `StackConfig`: reusable immutable declarative topology parsed from TOML;
- `Stack`: mutable composition accumulator, consumed by successful build;
- `LayerHandle`: immutable built root and operational handle;
- `ConnectionRequest`, `ConfigValue`, and credential builders;
- result payload wrappers such as `Info`, `Bytes`, `LocalDelegate`,
  `WriteRedirectBatch`, and lists;
- value types for streamed writes, redirect results, watch events, read
  ranges, and connection-attribute patches;
- `CancelToken`: shareable cooperative cancellation.

`LayerHandle` exposes coroutine operations for object I/O, listing,
materialization, metadata and directory operations, connection lifecycle,
authentication events, and Layer introspection. Consult `ovstorage.hpp` for
the exact overload and option shape; it is hand-written and tested against the
C sources it ships beside.

`stat` and `list` each come in two forms: the positional one, and one that
takes the C options struct by value — `stat(address, ovstorage_stat_options_t
options, cancel)` and `list(prefix, ovstorage_list_options_t options, max_results,
cancel)` — which is how `versioned_address` is requested. A listing is a
stream in the C API (`ovstorage_list` fires once per entry); `list` and
`list_versions` collect it into a `List` bounded by `max_results` (zero keeps
every entry) whose `truncated()` reports when the bound stopped the collection
short, and `list_stream` / `list_versions_stream` hand each borrowed
`InfoView` to an observer without buffering. No continuation token exists: a
truncated `List` is a prefix of the listing, never the whole of it. `Info` and `InfoView` expose
the answer through `has_versioned_address()` and
`std::optional<std::string> versioned_address()`, `std::nullopt` when the C
field is `NULL`.

For stat and list, combine scoped C++ fields with `|`, for example `InfoFields::size | InfoFields::etag`. The default is `InfoFields::none`. `InfoFields::all` requests every metadata field. In C, set the options member `.fields` to a mask such as `OVSTORAGE_INFO_FIELD_SIZE | OVSTORAGE_INFO_FIELD_ETAG`. Zero requests a plain result and `OVSTORAGE_INFO_FIELDS_ALL` requests every field. Backends may also return fields they have on hand.

With `versioned_address` set, a
versioning backend returns the pinned address for every object it versions;
an absent `versioned_address` under the flag means the backend does not
version this object.

The `Info` that a write or copy returns may carry the pin of the version that
operation created; the S3, Azure and GCS backends fill it. `std::nullopt`
(`NULL` in C) there means only that the result supplies no known pin. It does
not establish that the object is unversioned or that versioning is off, and a
later `stat` reports the version current at that time, which another writer
may have created.

The object-I/O surface includes producer-driven `write_stream`, the
`write_redirect` / `continue_write` handshake, `get_latest_version`, and
multi-fire `watch_directory`. Connection management includes borrowed-builder
`probe` and `update_connection_attributes`.

`ovstorage_watch_connections` in C, `LayerHandle::watch_connections` in C++20, and `StackRef::watch_connections_async` in C++17 deliver a `Snapshot` containing the full `ConnectionList` first, followed by `Added`, `Updated`, and `Removed` events from the Layer's update stream. `Updated` carries authentication-state transitions through `auth_state_kind`, `awaiting_auth_reason`, and `authenticated_expires_at`. In C, the callback owns the event's `snapshot` and `connection` payloads: retain them or release them with `ovstorage_destroy_connection_list` and `ovstorage_destroy_connection`, respectively. The event frame and removal strings are borrowed only during the callback. Both C++ wrappers adopt the payloads into a move-only `ConnectionChange` and copy removal strings; move from the callback's reference to keep the event, or use C++20's `take_snapshot()` / `take_connection()` to keep a payload. `Removed` carries the id and the owning target retained by the runtime from earlier rows. The Router retains rows separately for each child. When children share an id, it applies the removal to those retained rows and emits a merged Snapshot for that commit. The C watch compares it with its retained rows, reports the missing `(target, id)` as `Removed` with the correct target, and then delivers the Snapshot. This preserves removal identity even when a later commit re-adds that id. An id-only removal from a producer without this child-aware merge still has a NULL target when multiple retained rows match; the watch then re-lists and publishes a fresh Snapshot to restore its retained rows while its resync budget remains. A target is also NULL when no retained row matches or the row has no target. Treat every Snapshot as the authoritative full connection set: replace the rows retained by the host. Applying the same Snapshot again is idempotent.

Once watch delivery is reserved, change and terminal callbacks run on a dedicated pump thread, including the initial Snapshot or an initial listing failure, with at most one callback in flight per watch. Invalid arguments or failures to reserve delivery may report their terminal inline or on a runtime worker before any listing is submitted. A separate pull thread fills a bounded queue while a consumer is blocked, leaving runtime workers and other operations available. Pending `Updated` events for the same `(target, id)` coalesce to the latest row. Added, Removed, Snapshot, and authentication-state transitions preserve their ordering boundaries. When the queue fills, only that watch's pull thread waits. Producer-reported `TransientError` still triggers a fresh Snapshot and replacement stream to recover lost updates. The C API uses one multi-fire callback: `ovstorage_watch_connections(handle, cancel, on_change, user_data)`. This deliberately follows `ovstorage_watch_directory`: events and termination share one callback and context, with no separate `on_terminal` argument. Change fires have a non-NULL event, a NULL error, and `done == false`. The terminal fire occurs exactly once with a NULL event and `done == true`: an error with code `Cancelled` for explicit cancellation, a NULL error for Ended (successful completion) when the owning handle / C++17 Stack is destroyed or the stream ends, and an error for listing or stream failure. A Layer without an update stream, including the file backend and a Router whose children offer no update streams, ends after its Snapshot. A Router merges its children's live streams and retains each row's owning target. Cancellation from inside a Snapshot callback reports `Cancelled`, including when no update stream is offered. No callbacks follow the terminal fire. C++20 returns the terminal result through its task; C++17 delivers it to `on_done`. A throwing C++20 observer stops receiving events, cancels its private subscription, and returns its exception as an `Internal` failure once termination completes. Each connection watch owns a cancellation scope that forwards caller cancellation; cancelling the subscription never cancels the caller's token or other operations sharing it. Keep callback context alive until termination, and do not destroy the owning handle or Stack from a callback. `ovstorage_list_connections` stays snapshot-only. Use `#ifdef OVSTORAGE_HAS_WATCH_CONNECTIONS` to guard the watch surface.

A Router child intended for continuous connection watching keeps its update stream open while its subscription is live. Child EOF triggers a resnapshot signal rather than silently leaving that child's retained connections unchanged. The C watch re-lists the Router to recover. Its first resync is immediate; repeated resyncs use cancellable backoff from 100 ms up to one second between re-list attempts. One second without a resync attempt resets the backoff; individual events do not. Each watch also limits all resyncs to eight re-list attempts. Recovery from child EOF or lag and reconciliation after ambiguous Removed events share this budget. The next resync request terminates with `ResourceExhausted` instead of re-listing or delivering a resync Snapshot. Elapsed time and delivered events do not replenish the budget. This bounds both resync frequency and the total number of re-list attempts even when each replacement stream yields an event and then ends. The listing does not poll child update streams. Each child's rows are as of its own listing, and a child stream that ends, lags or fails reaches the watch through the update stream while the listing itself succeeds. A child that subscribes before it lists can replay changes its snapshot already reflects, so a change callback can briefly receive an older row, including an older authentication state, before the newer one arrives again. Snapshot-only callers can discard that stream; watches receive the initial Snapshot before recovering. Plugins that offer only a snapshot return no update stream. See the [Plugin Layer contract](../plugin-development/README.md#plugin-layer-contract) for child-stream lifetime and recovery behavior.

For session-long connection monitoring, handle terminal `ResourceExhausted` by scheduling a new watch through the application's bounded retry and backoff policy. The lifetime recovery limit also counts ordinary producer lag, so even recoveries spaced hours apart can exhaust it. A new watch starts with a fresh recovery budget and an authoritative Snapshot; replace the application's retained connection rows with that Snapshot. Bound automatic restarts as well, so a persistently failing producer cannot cause unlimited re-listing across successive watches.

`list_address_roots()` returns a point-in-time discovery snapshot.
Use `root_info_for(address)` for a decision about one address: the configured
Layer graph returns the authoritative owning root. Plugin-backed Layers parse
and canonicalize absolute URLs at the plugin ABI boundary; native C Layers
define their own accepted spelling and routing semantics. Raw string-prefix
matching against the discovery snapshot is not equivalent routing behavior.
For plugin-backed Layers, invalid address syntax returns `InvalidArgument`;
an address returns `NoRoute` when no configured route matches it and no
anonymous fallback is granted for its scheme.

`read_bytes`, `read_stream`, `read_local_file`, and `get_latest_version` each
accept an optional `ReadOptions` carrying a byte range, `if_match_etag`, and `max_bytes`.
The ETag is the opaque token returned by `stat` or `write`; a mismatch fails
with `PreconditionFailed`. Through a content cache an unpinned read is fetched
fresh, and a pinned one can only return the bytes that ETag names. A start on its own
reads to the end of the object; a start with an inclusive end reads that
window. An end with no start is refused with `InvalidArgument`, since the C
struct beneath gates both endpoints behind one flag and cannot express it.
An end that precedes its start is refused for the same status but a
different reason: the C struct can carry it, and the C layer would answer with
one catch-all string naming neither endpoint. Whether a range is honored at
all is a backend property: `read_local_file` materializes, and the `file://`
backend refuses a window rather than staging one. `RootInfo::range_read_strategy`
reports what a range costs on a given root — `MaterializeOnly` means a small
window pulls the whole object.

`max_bytes` is an optional host-side cap on the payload returned by a read. `read_bytes` fails with `ReadCapExceeded` and returns no bytes if the payload exceeds the cap. The C++ wrapper aggregates `read_stream`, so it fails the same way and returns no bytes. The C callback surface delivers chunks within the cap, suppresses the chunk that crosses it, and then delivers one terminal `ReadCapExceeded`. This error is not retryable. A payload exactly at the cap succeeds. With a byte range, the cap measures the ranged payload, not the whole object's size. `read_local_file` and `get_latest_version` forward the cap without enforcing it in the host.

`read_into` writes a read's payload into a buffer the caller owns: `ovstorage_read_into` in C, `LayerHandle::read_into(address, std::span<std::byte>, options, cancel)` in the C++20 wrapper, and `read_into` / `read_into_async` in the C++17 wrapper. The runtime copies streamed chunks into the buffer as they arrive, copies a payload the backend returns whole once, and reads a local file straight into the buffer; it never stages the payload in a buffer of its own. The completion reports `bytes_written` and the read's `Info`. The cap is the buffer's size, or `max_bytes` when that is smaller, and it reaches the backend as `max_bytes`: a payload over the cap fails with `ReadCapExceeded` and is never returned truncated, while a shorter payload, such as an empty object or a range that runs past the end of the object, reports its length. Ranges and `if_match_etag` behave as they do for `read_bytes`, and a cancel stops the read between chunks with `Cancelled`. The runtime writes the buffer from its own threads until the read completes, so the buffer must stay valid, and the caller must not touch it, until then. On a failure `bytes_written` is zero and the buffer's contents are unspecified, because a streamed payload can fail after writing a prefix. A NULL buffer is accepted only with a zero length. A backend that hands the host a whole buffer, such as the `file` backend for any range, still holds the payload once itself before the host copies it. Code that also builds against an older drop can use `#ifdef OVSTORAGE_HAS_READ_INTO`.

In C, set `ovstorage_read_options_t::has_max_bytes` to enable `ovstorage_read_options_t::max_bytes`; when the flag is false, the value is ignored. Code that also builds against an older drop can use `#ifdef OVSTORAGE_HAS_READ_PRECONDITIONS` to guard access to `if_match_etag`, `has_max_bytes`, and `max_bytes`, including their C++ counterparts.

**How a read `if_match` is checked**

| Backend | Check location |
|---|---|
| `file` | In the plugin |
| `nucleus` | In the plugin |
| `huggingface` | In the plugin |
| `s3` | At the origin |
| `azure` | At the origin |
| `gcs` | At the origin, via `ifGenerationMatch` |
| `http` | After the response arrives; `if_match` does not guarantee avoiding payload transfer on a mismatch. Data may already have been downloaded before `PreconditionFailed` is returned. |

Every backend in this table reports a stale read `if_match` as
`PreconditionFailed`, before delivering bytes to the caller. `ObjectModified`
reports a change detected after streaming begins, such as a mid-stream re-check
or a resumed range with a different validator; bytes already delivered are not
rolled back. Only the `file` backend honors this precondition on
`get_latest_version`.

`read_local_file` returns a move-only `LocalDelegate` containing a local path
and the metadata snapshot delivered with that result. When the producer
supplies a path lease, the delegate retains it until destruction.

A delegate whose producer attached a lease is **pinned**, and
`ovstorage_is_local_delegate_pinned` (`is_pinned()` on both C++ wrappers)
reports it. Until a pinned delegate is destroyed, ovstorage itself never
unlinks, renames over, truncates or writes the file at its path, and the file's
bytes match the delegate's info (size, etag), so the path may be opened and
memory-mapped read-only for the delegate's whole lifetime. The info describes
the object the file holds a copy of: its modification time, when present, is
the object's, not the file's own. Unmap it before
destroying the delegate. Cache hits are pinned: `byte_cache`'s file is a
read-only blob in its cache directory, `hub_cache`'s is the hub's own file
(see the cache layers in [Configuration](../configuration.md#pinned-cache-delegates)).
The guarantee does not cover processes outside ovstorage that modify a cache
directory, or a second cache index over the same cache root: it assumes one
index per root. It can lapse in one documented case: a `hub_cache` delegate
whose lease a hub reconnect dropped and that could not be re-acquired, which is
logged at `warn` and counted in `ovstorage_hub_cache_lease_lost_total`.

An **unpinned** delegate (the `file` backend's, or an inner layer's delegate a
cache passes through uncached) names the live source file. It is valid when
handed out, but other writers may replace or modify it; ovstorage's own writes
replace it atomically by rename. Mapping it carries the usual hazards: a
`SIGBUS` if the file is truncated underneath the mapping, and on Windows a live
mapping makes ovstorage's own replace of that file fail until the mapping is
released.

The snapshot
is backend-dependent and may contain fewer fields than a later `stat`, notably
on cache hits. `LocalDelegate::info()` is a borrowed `InfoView` available only
on lvalue delegates. Moving transfers the underlying handle without
invalidating existing views; destroying or move-assigning over its current
owner invalidates them. Clone the view when metadata must outlive that owner.
When a backend returns a validator for a stable materialization, consumers
should use that value rather than issuing a second `stat` that may observe a
different revision; an absent validator must remain absent.

`write`, `write_stream` and `write_redirect` each accept an optional
`WriteOptions` carrying `no_overwrite`, `if_match_etag` and `size_hint`. The
two preconditions are mutually exclusive — `no_overwrite` fails if anything is
at the destination, `if_match_etag` fails unless what is there carries exactly
that etag — and setting both is refused with `InvalidArgument` rather than
given a precedence. An empty etag is refused too, so propagating an absent
`Info::etag()` as `""` is an error rather than a silent unconditional
overwrite. `Capabilities::supports_if_match_write` reports whether a backend evaluates
the precondition; the host forwards it either way rather than pre-screening on
that bit, since capabilities are reported per root.

`WriteOptions::checkpoint_message` (`ovstorage_write_options_t::checkpoint_message`
in C, a NUL-terminated UTF-8 string or NULL) annotates the version a write
creates. C carries it on `ovstorage_write`, `ovstorage_write_stream` and
`ovstorage_write_redirect`, the C++20 wrapper on `write`, `write_stream` and
`write_redirect`, and the C++17 wrapper on its two write entry points, `write`
and `write_async`. A backend that
versions objects records it as the version's message, which is what Nucleus
shows in version history as the checkpoint message. A backend without that
slot keeps it as user metadata under `x_ov_message` where it can store user
metadata, and otherwise drops it; the `file` backend drops it. The message is
droppable by contract: a backend that cannot keep it still completes the
write. An empty string is sent as an empty message rather than as no message,
and a string that is not valid UTF-8 is refused with `InvalidArgument`. Code
that also builds against an older drop can use
`#ifdef OVSTORAGE_HAS_WRITE_CHECKPOINT_MESSAGE`.

`Capabilities` exposes every field of the C struct through a typed accessor,
with the two optional fields — `version_list_order` and
`watch_directory_max_lag_nanos` — returning `std::optional`. Verb availability
(`supports_write`, `supports_delete`, `supports_create_directory`, …) is
distinct from mechanism (`supports_server_side_copy`, `supports_atomic_rename`):
the first says a verb can be attempted, the second says how it runs.

`Info` carries `versioned_address`, `modified_by`, `checksums` and
`effective_permissions` alongside the metadata maps. `Connection` exposes the auth-state payloads —
credential expiry under `Authenticated`, the `AuthReason` under
`AwaitingAuth`, and an error code under `AuthFailed` — each returning
`std::nullopt` for a variant other than the one `auth_state_kind()` names.
Every connection operation takes a `target` parameter naming the owning Layer
instance; `RootInfo::owning_target` is that instance name, which is not
derivable from the root URL. `Connection::owning_target()` reports the same
name on the connection row itself, so a connection that publishes no address
(one parked in `AwaitingAuth` or refused into `AuthFailed`) can still be
addressed by `(target, id)`.

`ovstorage_root_info_t` carries the services associated with the root in `services` and `services_len` (`RootInfo::services()` in C++20, a span, and `services()` with `services_size()` in the C++17 wrapper), with `services_refreshed_at_unix_nanos`. Each `ovstorage_service_entry_t` names a `kind`, `endpoint`, `transport` and `tls`; filter by `transport` and `kind`, comparing a `grpc` kind with its version segment dropped. ovstorage stamps `auth_realm`, `auth_owning_target`, `auth_connection_id` and `provider` from the connection that published the root, so `auth_realm` names the sign-in the service accepts (`"none"` when it takes no credential). Entries are borrowed from the `RootInfo` that carries them. `ovstorage_root_info_t` has no `struct_size`; these tail fields change the stride of `ovstorage_root_info_list_t`, so a `RootInfo` never crosses between separately compiled copies of the C runtime.

`Connection::access_mode()` and `Connection::visible()` report the stored
attribute values, returning `std::nullopt` when the Layer reports none.

`ovstorage_auth_event_t` is a union. Check the discriminant before reading a
variant; reading the wrong one is undefined behaviour.
`ovstorage_interactive_auth_capability_t` encodes `0 = None`, `1 = Headless`,
`2 = Browser`, so a stored or serialized numeric value must be read against
that order. `ovstorage_initialize_auth_substrate` takes an options struct that, when
non-NULL, *must* set `auth_dir` and/or `credential_namespace`; pass
`options = NULL` to request both defaults. `credential_namespace` selects the
durable credential store's application namespace (default `default`). An
explicit empty or relative `auth_dir`, or an empty or relative
`OVSTORAGE_AUTH_DIR`, is invalid and leaves the process-global substrate
unpinned; the directory must be absolute so it does not move with the working
directory (on Windows, drive-relative `C:dir` and root-relative `\dir` forms
count as relative).

### Reading access tokens: the credential authority

The application that owns the stack can read the access tokens its connections hold and hand them to a component that talks to the same realm, such as a live-edit client, without a second sign-in. Register the substrate with `ovstorage_initialize_auth_substrate_with_authority` before the first `ovstorage_load_plugin`. It takes the same options as `ovstorage_initialize_auth_substrate` and mints an `ovstorage_credential_authority_t *` at most once per ovstorage copy, only on the call that creates the substrate. When a substrate already exists, created explicitly or by `ovstorage_load_plugin`'s auto-initialization, it returns `OVSTORAGE_STATUS_ALREADY_INITIALIZED` and writes no handle; the idempotent path of `ovstorage_initialize_auth_substrate` never mints one. Hold the handle natively: the C++ and Python wrappers expose none of these calls. The authority is a per-copy convention for one documented read path, not a boundary against code in the same process: each ovstorage copy mints its own, a handle is accepted only by the copy that minted it, and a lent layer handle does not gate it. A component that compiles its own copy of the sources and is lent the stack (through `ovstorage_export_handle` / `ovstorage_import_handle`) can, if its copy's substrate was never initialized, mint that copy's authority and read tokens through the lent handle.

`ovstorage_get_access_token(authority, handle, selector, cancel, callback, user_data)` reads one token. The `ovstorage_token_selector_t` names a connection by `owning_target` and `connection_id`, or a realm by `realm`. The callback receives an `ovstorage_access_token_t` with the connection's `realm`, `owning_target`, `connection_id`, the `access_token` (borrowed for the callback, zeroed afterwards; never log it), `expires_at_unix_nanos` (0 when it does not expire), and its `generation`. A token inside the plugin's refresh skew is refreshed first; refresh material is never returned and no sign-in is started. The statuses are `Ok`; `PermissionDenied` with code name `AuthRequired` when the connection is parked awaiting sign-in; `Unsupported` when its credential is not an access token (static keys, IAM); `NotFound`; and `Conflict` with code name `AmbiguousRealm` when several connections serve the realm.

`ovstorage_watch_tokens(authority, handle, selector, cancel, callback, user_data)` delivers `OVSTORAGE_AUTH_EVENT_KIND_TOKEN_CHANGED` events for the handle's connections that match `selector` (NULL: every connection). Each carries `realm`, `owning_target`, `connection_id`, `expires_at_unix_nanos`, `generation`, and `reason`: `Rotated` on a first sign-in, refresh, re-sign-in, or credential update; `Revoked` on sign-out, removal, replacement, or a rejected refresh that parks the connection. Events carry no token bytes; call `ovstorage_get_access_token` for the new token. `generation` is per connection key and process lifetime: it starts at 1, increases by one with every change, and continues across `replace_connection` and a re-add of the same key.

Realms are normalized before they are compared: `discovery:<root>/` for a service reached through discovery, `nucleus:<server>/` for a Nucleus server, and `oidc:<issuer>/` for an OpenID Connect issuer, with the kind and host lower-cased, a default port, user info, query, and fragment dropped, and the path always ending in `/`.

The options structs are plain C structs with no `struct_size` member, so `{0}`
zero-initializes their fields and selects each field's default. The auth
substrate call deliberately rejects that all-default struct; pass a NULL
options pointer to select both substrate defaults. Do not initialize an
options struct with `= { sizeof o }`: that sets the leading member —
`no_overwrite` on a write — rather than any size field.

The runtime thread count defaults to available parallelism clamped to
[2, 32]. It is process-global: the first `stack_build` wins, and a later build
requesting a different count warns rather than taking effect.

`WatchDirectoryOptions` carries no resume position: a subscription starts from
"now", the backend owns reconnection, and a `Lapsed` event tells the observer
to relist.

`sync_wait` blocks the calling thread and must not be called from a runtime
worker thread, the same constraint `ovstorage_build_stack_sync` carries: the
process-global runtime's workers run tasks to completion, so nested blocking
calls exhaust the pool. Use `co_await` inside a callback the library invoked.

A host that offers its own blocking wrapper asks `ovstorage_is_runtime_thread()`
before it waits, and fails the call instead of blocking when the answer is
`true`. It is `true` on the runtime workers, on the threads that pull plugin
streams and run an async Stack build, and on any thread while a plugin's call
into the library is in progress: a completion with the callback it delivers, a
write-stream pull, or a host callback such as a log record. When it returns
`false`, blocking the calling thread cannot by itself keep a completion of any
Stack from arriving. It is a thread-local read, cheap enough to call before
every wait, and each embedded copy of the sources answers for its own threads.

On POSIX systems, every thread the library starts blocks `SIGHUP`, `SIGINT`, `SIGQUIT`, `SIGTERM`, `SIGUSR1`, `SIGUSR2`, `SIGALRM` and `SIGWINCH` from its first instruction, and so does every thread such a thread starts, so the kernel delivers a process-directed signal (Ctrl-C, a supervisor's termination request) to one of the host's own threads, where a handler that must run on the main thread (CPython's, for one) takes effect. Synchronous fault signals, the profiling timers and real-time signals are not blocked. Windows has no per-thread signal mask and needs none.

Every async operation returns `task<T>`. Awaiting the task yields
`Result<T>`; the wrapper does not throw for ovstorage failures.

```cpp
auto outcome = ovstorage::sync_wait(handle.read_bytes("file:///srv/a.usd"));
if (!outcome.has_value()) {
    std::fprintf(stderr, "%s\n", outcome.error().message().c_str());
}
```

Streaming reads are aggregated into `Bytes` by the C++ wrapper. Use
the C ABI's multi-fire callback surface when per-chunk delivery is required.

### C++17 wrapper

`ovstorage_cxx17.hpp` (namespace `ovstorage_cxx17`) is a documented subset of
this surface for hosts that build at C++17. Every verb comes in a blocking
form and a callback form in place of a coroutine, and two names differ from
the C++20 header: `Stack` is the built root (the analogue of `LayerHandle`,
with `StackRef` as its borrowed view) and `StackBuilder` is the imperative
builder (the analogue of `ovstorage::Stack`). It covers:

- `Status` (`code`, `code_name`, `message`) and `Result<T>`;
- owning types `Registry`, `StackConfig`, `Stack`, `StackBuilder`,
  `ConnectionRequest`, `ConfigValue`, `Info`, `Bytes`, `LocalDelegate`,
  `RootInfo`, `RootInfoList`, `List`, `SharedStack` and `CancelToken`, with
  `InfoView` as the borrowed entry view;
- `Registry::load_plugin` and `load_plugin_dir`; `StackConfig` from TOML
  text, a path or the default path; `StackBuilder` with `set_product_info`
  and `set_persistence_id`;
- `stat`, `read_bytes` (byte range and `if_match_etag`), `read_into`, `read_local_file`,
  `write`, `list` and `list_versions` (collected into a `List`, or streamed
  entry by entry through `list_async` / `list_versions_async`),
  `watch_connections_async` (streamed through an owned `ConnectionChange`),
  `check_access` (an owned `AccessDecision`: `allowed()`, `denied_ops()`,
  `reason()`), `root_info_for`, `list_address_roots`, and `share()` /
  `adopt()` over `ovstorage_export_handle` / `ovstorage_import_handle`;
- `InfoView::effective_permissions()`, `std::nullopt` when the backend did
  not report permissions (distinct from a reported set that permits nothing).

Anything else stays reachable through `ovstorage.h` in the same translation
unit. The `ovstorage-c-source/README.md` section "C++17 wrapper" carries the
worked example, the ownership and threading rules, and the symbol-visibility
rules for a library that embeds a copy of the C sources.

## Coroutine internals

Each method creates an awaiter state shared with its C callback. The tasks are
**eager**: calling a method submits its operation immediately, and awaiting
only collects the result — a task you construct and never await has still
performed its operation. Completion stores a `Result<T>` and the callback
resumes the continuation. Completion may race suspension; the bridge uses a
commit protocol so either ordering resumes exactly once.

`sync_wait` is a convenience for synchronous callers. Coroutine-native code
should `co_await` tasks directly. Callbacks run on runtime worker threads, so
do not assume thread affinity.

Completion is not guaranteed to be asynchronous. Argument rejections in the C
ABI's prologue, and Layers that answer synchronously, complete inline on the
calling thread. The awaiters handle both orderings, so this is not something
callers have to reason about — but do not build on an assumption that the
callback lands on another thread.

`CancelToken` can be shared across operations. Destroying the C++ token does
not invalidate copies already held by in-flight work. Cancellation is
cooperative and returns through the normal `Result` path.

## Ownership and errors

All owning types are move-only. Moved-from/default handles are null; operations
on a null `LayerHandle` return `InvalidArgument`. `Stack::build` consumes the
Stack when the build succeeds; a build that fails or is cancelled does not
consume it, so it can always be inspected or destroyed safely.

The C snapshot types behind `Info`, `Connection`, `AuthEvent`, `RootInfo`, and
their lists have visible read-only fields. The C++ wrappers preserve null and
variant guards around those fields. `List::info(i)` returns a borrowed
`InfoView` (`VersionList` is the same type); call `.clone()` only when the
item must outlive its list, or `take()` to own the collected `Info` values.
The clone is an owning `Info` and performs a deep copy of strings and
metadata. A `list_stream` observer's `InfoView` is valid only for the call.

A failed build is generally **not** retryable in place. Any path that reaches
the build epilogue zeroes recorded credentials for secret hygiene, after which
a retry is rejected with `InvalidArgument` for every connection that carried
secrets. Connections without credentials retry unchanged, and a prologue
rejection leaves the builder untouched. Recover by destroying the Stack and
rebuilding it with fresh credentials rather than re-awaiting `build()`. This
applies equally to `ovstorage_build_stack_sync` and `ovstorage_build_stack`.

No exception crosses the C boundary. `ovstorage::Result<T>` carries either a
value or an `ovstorage::Error` with the stable status code and message. Plugin
authors using C++ internally must catch exceptions before returning through a
C vtable. `ovstorage_error_t` carries `code`, `message` and `code_name`.

Use `ovstorage::Error::code()` for portable status handling and the retry
policy described below. `Error::code_name()` copies the name actually supplied
by the C API into an optional owned string; it does not refine or normalize
errors. Copying or moving an `Error` preserves any name it carries. Calling
`code_name()` may allocate and throw while making its owned copy.

| Error source | `code_name()` contract |
| --- | --- |
| Plugin-originated error | Preserves the plugin's finer identity. For example, plugin `NotFound` and `NotConfigured` share coarse `OVSTORAGE_STATUS_NOT_FOUND` but carry distinct names. Use the supplied name rather than message parsing for this distinction. The authentication names `"AuthRequired"`, `"AuthExpired"` and `"AuthCancelled"` (all folded into `PermissionDenied`) are stable C ABI identifiers whose spellings will not change. |
| Error minted by the C host | Carries the coarse status name, which need not identify the concrete cause. An unset credential environment variable during `StackConfig::build()` reports both status `NotFound` and name `"NotFound"`. Consult the failing operation/setup context and diagnostic message; the name alone cannot establish missing-object semantics. |
| C++ status/message construction, including wrapper preflight rejection | No supplied name: returns `std::nullopt`. This includes invalid string inputs, null handles, and unexpressible read ranges rejected before entering C. Equivalent C ABI rejections can carry `"InvalidArgument"`; use `code()` for policy that must cover both paths. |

`Connection::auth_failed_code_name()` and `AuthEvent::failed_error_code_name()`
return the same stable names `"AuthRequired"`, `"AuthExpired"` and `"AuthCancelled"`
for the corresponding authentication failures, under the C header's
`ovstorage_get_error_code_name` guarantee.

Neither an engaged optional nor the string `"NotFound"` proves that an asset
is absent. A failed configuration load or stack build is a setup failure,
not an object lookup. Messages can explain host-minted failures where no finer
name is available, but are diagnostic text, not a stable machine-readable
taxonomy. Callers needing a finer machine-readable distinction on such a path
must retain operation context or request that identity from its originating
API rather than assume this accessor can manufacture it.

The values of `ovstorage_status_t` range from 0 through 18, plus
`OVSTORAGE_STATUS_INTERNAL` (255). A read exceeding `max_bytes` returns
`OVSTORAGE_STATUS_READ_CAP_EXCEEDED` (17). Calling
`ovstorage_initialize_auth_substrate_with_authority` after the auth substrate
has been initialized returns
`OVSTORAGE_STATUS_ALREADY_INITIALIZED` (18). Neither is retryable.
Use `ovstorage_is_status_retryable` to distinguish retryable failures such
as `OVSTORAGE_STATUS_RESOURCE_EXHAUSTED` from failures such as
`OVSTORAGE_STATUS_PARTIAL_COMPLETION`, where retrying can be destructive.

Every string argument crosses the C ABI as a `const char*`, which ends at its
first NUL. A `std::string` carrying an embedded NUL would therefore arrive
truncated — a different address, a different config key — so the wrapper
rejects it with `InvalidArgument` instead of letting it through. This applies
to every entry point that takes a string, not just addresses.

### Mixing header and implementation versions

Building from source, as ovstorage distributes it, removes most of this
hazard: the header and the implementation come from one tree and are compiled
together, so they cannot disagree.

The hazard appears if you package these sources into a shared library of your
own and then link older application objects against a newer build of it. That
puts back a binary boundary the source distribution does not have, and every
caller-allocated struct in `ovstorage.h` is where it bites. `ovstorage_error_t`,
the options structs, and `ovstorage_capabilities_t` are all plain structs
callers may stack-allocate, with no `struct_size` field, no reserved padding
and no version macro, so a layout change is a **silent** break rather than a
detected one — a caller compiled against a stale layout has the newer library
write past the end of its object.

This is deliberate rather than an oversight. In the source-distribution model
there is no boundary for that machinery to guard, and paying for it everywhere
so that a repackager need not think about versioning would be the wrong trade.
The `ovstorage-c-source/README.md` section "C ABI stability at 1.0" carries the
full rationale.

There is no runtime guard on a caller-allocated struct's layout. If you own
that packaging, rebuild everything from one source tree rather than mixing a
stale translation unit with a newer build. This differs from the plugin ABI,
where a version mismatch is refused at load with `IncompatibleType` — the
application C API has no equivalent per-struct gate, because in the
source-distribution model it does not need one. For the coarser question of
*which* release a build came from, `ovstorage.h` carries the file-level
`OVSTORAGE_VERSION_*` macros and `ovstorage_get_version()` / `ovstorage_get_plugin_abi_version()`,
so a repackager can detect release skew between separately compiled copies at
their own boundary — see `ovstorage-c-source/README.md`, "Embedding ovstorage
in a library".

## STL mismatch posture

The public plugin and host ABI is POD C. Do not put `std::string`, containers,
exceptions, RTTI objects, or C++ allocators in plugin manifests or vtables.
This keeps a plugin built with a different standard library from exchanging
STL ownership with the host.

The header-only application wrapper does use the application's STL. That is
safe because its STL objects are consumed within the application translation
unit and converted to C ABI buffers/handles at the boundary. A plugin that
uses C++ internally remains responsible for keeping its C++ runtime and object
ownership on its side of the ABI.

## Current toolchain posture

Documented compiler floors are GCC 13+, Clang 17+, and MSVC 19.40+. Both
shipped example build files enforce that with a capability probe: they compile
`ovstorage.hpp` itself and report the floor if the compiler cannot, rather
than emitting template diagnostics from inside the wrapper. Probing the header
is deliberate — a narrower coroutine probe passes on compilers that then
reject it. Below the floor, the CMake example omits the C++ target and keeps
generating the C99 ones.

`ovstorage_cxx17.hpp` has a C++17 floor. CI compiles it and runs its contract
test with GCC 11 and GCC 13 at
`-std=c++17 -Wall -Wextra -Werror -pedantic-errors` and with MSVC at
`/std:c++17 /W4 /WX`; on both GCC versions the `-fno-exceptions -fno-rtti`
build runs under AddressSanitizer, UndefinedBehaviorSanitizer and
LeakSanitizer. The `c-source-linux` job's `cargo test` step keeps the pinned
`g++-13`; a second step builds and runs the wrapper with `g++-11` through
the cargo-free script (`make c-source-cxx17`), sanitizers included.

A full compiler/STL/sanitizer matrix is not currently provided. Symbol
versioning, pkg-config files, and generated CMake package files are also not
yet shipped.

### Known toolchain defects

**GCC 15.2 and later, including GCC 16 — non-atomic coroutine frame refcount (affects coroutines resumed on another thread before the ramp returns)**

GCC 15.2 adds a 16-bit `_Coro_frame_refcount` field to every coroutine frame
and manipulates it with plain (non-atomic) read-modify-write instructions.
GCC 15.1 does not have the field; GCC 16.1, 16.2 and current trunk carry the
same code.
The ramp function increments the refcount before entering the coroutine actor
and decrements it after the actor returns; the actor does the same pair around
its body. When a coroutine handle is published to another thread from inside
`await_suspend` — the only conforming place for a callback-driven awaiter —
that thread's decrement races the ramp's decrement. The result is UB and can
leak the coroutine frame (both sides read 2, both write 1, neither frees).

Single-threaded coroutines and coroutines whose handles are published only
after the ramp has returned are not affected — there is no concurrent refcount
operation in those cases.

This is a compiler defect, not an ovstorage defect. `ovstorage.hpp`'s
synchronization is correct; the race is in the code GCC 15 generates for any
coroutine whose handle is published to another thread inside `await_suspend`,
independent of the library. ThreadSanitizer reports a 2-byte data
race on the coroutine frame heap block and exits non-zero. That output can look
like a `sync_wait` failure even when the condvar-destruction check itself passes.

This repository's test suite detects the defect and attributes it. On an
affected compiler `cpp20_toolchain_coroutine_frames_are_race_free` fails and
names it; that test's driver includes no ovstorage header, so its verdict is
about the compiler alone. `cpp20_sync_wait_does_not_destroy_a_condvar_in_use`
then builds without ThreadSanitizer and says so loudly, because a TSan build
would halt on the frame race and never reach the condvar race it exists to
pin — so on GCC 15 that leg catches a wrong outcome or a hang, but contributes
no condvar-race coverage. This is a property of the compiler in use, not of
the ovstorage version: the same test gives full coverage on GCC 13, GCC 14 and
Clang 17+.

**Pinned CI compiler:** every Linux CI job that builds and runs the
`ovstorage-c-source-cc-test` probe, whether through `cargo test` or through
`cargo clippy --all-targets`, uses `g++-13`, selected through a shared
composite action.

**Supported local alternatives:** use GCC 13, GCC 14, or Clang 17+. Select GCC
13 explicitly with `CXX=g++-13 CC=gcc-13`; `g++-14` and `clang++-17` are also
supported alternatives. For example, from `ovstorage-c-source/`:

```sh
CXX=g++-13 CC=gcc-13 make -f Makefile.example check
```

or, with CMake, pass the same `CXX=g++-13 CC=gcc-13` to the `cmake -S . -B`
configure step shown above; both build files honour them.

**Acknowledging an unsupported host:** on an affected local host,
`OVSTORAGE_ACKNOWLEDGE_UNSUPPORTED_TOOLCHAIN=1` softens only
`cpp20_toolchain_coroutine_frames_are_race_free`, which reports an acknowledged
unsupported-toolchain result. The
`cpp20_sync_wait_does_not_destroy_a_condvar_in_use` test still runs without
ThreadSanitizer when the build-time probe run recorded the race; if only the
re-run observed it, that test was built with ThreadSanitizer and will itself
halt on the compiler's frame race, which the acknowledgement does not cover.
The acknowledgement is refused in CI (when `GITHUB_ACTIONS` or `CI` is set)
and alongside `OVSTORAGE_REQUIRE_TSAN=1`, and it never covers a probe
self-check failure or an unrelated sanitizer report.

**Retirement:** drop `OVSTORAGE_ACKNOWLEDGE_UNSUPPORTED_TOOLCHAIN=1` when the
probe passes without it. The CI pin moves when a GCC release containing the fix
becomes the desired compiler, and this entry retires with the pin and
acknowledgement.

**Upstream status:** reported as
[GCC PR c++/127320](https://gcc.gnu.org/bugzilla/show_bug.cgi?id=127320) on 2026-09-10. GCC trunk
commit `43e408f675f8e998c94462346f4306cd4716e138` introduces the field as part
of the ramp/actor refcount rework that resolves PR c++/115908, PR c++/118074,
and PR c++/95615; its GCC 15 backport `b4da8ee3e613502b50501773f5ecb494d3a51c8b`
landed on 2025-07-29 and first shipped in 15.2.0, and the refcount code is
unchanged in 16.2.0 and on trunk as of 2026-09-08, so no upstream fix exists
yet. PR c++/121961, the single-threaded analogue (an `await_suspend` that
destroys the just-suspended coroutine, fixed 2026-04-15), is not this race.
Check PR c++/127320 for the fixing release before moving the CI pin.

## ThreadSanitizer-instrumented plugins

A host built with `-fsanitize=thread` that loads the shipped plugin cdylibs
gets reports whose every frame is inside the plugins: their Rust atomics,
Tokio's scheduler hand-offs and std's own locking are uninstrumented, so the
host's runtime sees each of them as an unsynchronized access. Those reports
say nothing about whether the plugins race. To run a host's TSan matrix
against plugins the runtime can see into, build instrumented ones from a
source checkout (Linux x86_64 or aarch64):

```sh
make tsan-toolchain   # once: the date-pinned nightly, with rust-src
make tsan-plugins     # core, cache and azure, into target/tsan/plugins/
```

`target/tsan/plugins/` then holds:

| File | What it is |
|---|---|
| `libovstorage_plugin_core.so`, `libovstorage_plugin_cache.so`, `libovstorage_plugin_azure.so` | The plugins, with std rebuilt under the same instrumentation (`-Zbuild-std`) and the bundled SQLite compiled with `-fsanitize=thread` |
| `librustc-nightly_rt.tsan.a` | The ThreadSanitizer runtime those plugins were instrumented against |
| `tsan-suppressions.txt` | Suppressions for SQLite's deliberate initialization races and for one Tokio I/O-driver hand-off the TSan runtime does not model, and nothing else |

The plugins leave every `__tsan_*` symbol undefined; the host process provides
the runtime. Load them from this directory with `ovstorage_load_plugin` in
place of the shipped ones, and satisfy three requirements:

- **The host's runtime must be new enough.** Current LLVM instrumentation calls
  `__tsan_memcpy`, `__tsan_memmove` and `__tsan_memset`. The `libtsan` of GCC
  11 and 12 does not export them, so the first plugin load fails with an
  undefined symbol; check a candidate runtime with
  `nm -D <libtsan.so> | grep __tsan_memcpy`. When the host's own runtime lacks
  them, compile the host with `-fsanitize=thread` as usual but link it without
  that flag, against the staged archive instead:
  `-Wl,--whole-archive librustc-nightly_rt.tsan.a -Wl,--no-whole-archive
  -Wl,--export-dynamic -lpthread -ldl -lm -lrt -lstdc++`. Exactly one TSan
  runtime may be present in the process.
- **The runtime must be visible to `dlopen`ed code.** A shared `libtsan.so`
  already is. A static runtime linked into the executable needs
  `-Wl,--export-dynamic`, as above.
- **Load the suppressions**: add
  `suppressions=<dir>/tsan-suppressions.txt` to `TSAN_OPTIONS`. Each entry says
  why it is benign: SQLite's deliberate races inside the bundled amalgamation,
  and Tokio's epoll token hand-off, whose ordering the runtime loses because it
  does not intercept the `fcntl(F_DUPFD_CLOEXEC)` that duplicates the epoll fd.

With those in place, a report whose frames are in the plugins is a finding on
the plugin side of the ABI, not an artefact of missing instrumentation.
Instrumented plugins are for testing only: they are several times slower, and
they are built from a nightly toolchain, not the release toolchain.

The repository runs the same arrangement in CI: the plugin crates' own tests
under instrumentation, and a TSan-built pure-C host that loads these three
cdylibs, drives a byte-cache, metadata-cache, alias, retry and router Stack
over `file` and an Azurite emulator through concurrent writes, reads and
deletes, and then shuts the Stack down.

See [configuration](../configuration.md) and the
[glossary](../GLOSSARY.md). `ovstorage.h` remains the exact C API reference; it
is hand-maintained alongside the implementation it declares, and the two are
edited together.
