---
description: >-
  Install the ovstorage Python wheel from PyPI and use one async API to read,
  write and list objects on local files, S3, Azure Blob and Google Cloud
  Storage, and to read from Hugging Face Hub and HTTP.
---

<!--
SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0
-->

# Persona: Python application using the `ovstorage` wheel

I'm writing a Python app - a CLI, an ML training pipeline, a web service,
a Jupyter notebook - that needs to compose a storage `Stack` from
`LayerBase` declarations and then drive it through one async API. I want
to declare connections while composing the stack, read and write objects,
inspect connection and address-root snapshots, and have my asyncio
cancellation actually cancel the underlying work.

## Installation

Install the Python wheel from PyPI:

```sh
pip install ovstorage
```

For local development from a checkout, `make dist-wheel` from the component
root (the directory that contains the ovstorage `README.md`) produces a wheel
equivalent to the released one — including the bundled plugins — under
`dist/wheels/`:

```sh
make dist-wheel
pip install dist/wheels/ovstorage-*.whl
```

`maturin` can also build the extension directly, but **a standalone `maturin`
build produces a plugin-free wheel**: the cdylibs are staged into the package
by `make dist-wheel`, not by `maturin` itself, so `bundled_plugins_dir()`
raises `FileNotFoundError` on such a build. Use it when iterating on the
binding, and point a `PluginRegistry` at `target/release` as described below:

```sh
# from a checkout of this repo:
cd ovstorage-core/ovstorage-python
maturin build --release          # produces a plugin-free wheel under target/wheels/
pip install target/wheels/ovstorage-*.whl

# or, for an editable dev install into the current virtualenv:
maturin develop --release
```

See [AGENTS.md](AGENTS.md) for the full source build recipe.

**Plugin discovery.** The wheel ships the first-party plugin cdylibs — S3, GCS,
Azure, Nucleus, HTTP, OpenDAL, broker, the Omniverse storage service client, and
the core and cache Layer families — inside the installed package.
`ovstorage.bundled_plugins_dir()` returns their directory:

```python
registry = ovstorage.PluginRegistry([ovstorage.bundled_plugins_dir()])
stack = await (
    ovstorage.Stack(root="s3")
    .with_registry(registry)
    .backend(ovstorage.plugin.PluginBackend("s3"))
    .build()
)
```

Bundling affects what the wheel contains, not how plugins are loaded: shipping
the libraries in the wheel registers nothing, and a stack loads only the
directories and files you hand it.
`bundled_plugins_dir()` raises `FileNotFoundError` for builds that carry no
bundled plugins — a standalone `maturin build`, `maturin develop`, or an
editable install. Use the `target/release` recipe below for those.

Build a `PluginRegistry` from the plugin libraries you trust and attach it to a
`Stack` with `.with_registry(...)`. Each registry entry is either a plugin
library file or a directory of them — a directory (such as the `plugins/`
directory of a release archive) is scanned one level deep for
`libovstorage_plugin_*.so` / `libovstorage_plugin_*.dylib` on Unix and
`ovstorage_plugin_*.dll` on Windows, in sorted order, so you do not have to
spell out per-platform library filenames. Files that do not match that shape
are ignored, and a matching one is skipped only when it has no plugin
manifest, is a policy-refused `test_only` plugin, or was built for an
incompatible ABI — a corrupt or foreign-architecture library raises instead of
being passed over. A directory that yields no usable plugin raises
`InvalidArgumentError`. A directory also raises `InvalidArgumentError` when
two plugin libraries advertise the same Layer kind; remove stale or duplicate
copies instead of relying on filename order. The registry paths are opened only
when `await stack.build()` runs, so nothing is loaded implicitly.

> **Already ran `make dist` from the component root?** `<component-root>/dist/plugins/` already has every first-party plugin built. Skip straight to:

```sh
python my_app.py
```

Otherwise, build the first-party plugins used by your graph and point the
registry at their directory. The `file` backend is the one built-in and needs
no plugin build:

```sh
cargo build -p ovstorage-plugin-http-abi --release
# Build output lands in the workspace target/ at the repo root.
export OVSTORAGE_PLUGIN_DIR="$PWD/target/release"
python my_app.py
```

When ovstorage is nested inside a larger checkout,
`git rev-parse --show-toplevel` names the outer repository; set
`OVSTORAGE_PLUGIN_DIR` to `<component-root>/target/release` instead.

### Load a Stack from configuration

`Stack.from_config()` loads the same `[ovstorage]` graph and connections that
the CLI writes:

```python
registry = ovstorage.PluginRegistry([ovstorage.bundled_plugins_dir()])
stack = await ovstorage.Stack.from_config().with_registry(registry).build()
```

With no `path`, resolution is `$OVSTORAGE_CONFIG`, then
`./ovstorage.toml`, then `$XDG_CONFIG_HOME/ovstorage/ovstorage.toml` (defaulting
to `~/.config/ovstorage/ovstorage.toml`), and finally an empty stack when no
file exists. Pass `path=` to load one file explicitly or `toml=` to parse an
in-memory document; the two arguments are mutually exclusive. File loading,
including `path=`, applies the `OVSTORAGE__` environment overlay, while
`toml=` skips that overlay.

Configuration declares the complete graph, so a `from_config()` composer
cannot also use `.layer()`, `.backend()`, `.wrapper()`, `.router()`, or
`.connection()`. `.with_registry()` remains available so configured plugin
layer kinds can be loaded before `build()`.

`from_config()` does not accept the constructor-only
`interactive_auth_capability`, `credential_cache_durability`,
`credential_callback`, `credential_callback_name`, `principal_id`,
`product_name`, `product_version`, or `persistence_id` options; a configured
stack declares its product identity under `[ovstorage]` and sets
`persistence_id` per connection in each `[ovstorage.connections.config]`
table instead. A programmatic composer passes
`Stack(product_name="Kit", product_version="107.1")`, and the built Stack
forwards that identity to every backend it routes to; the backends listed
under *Product identity* in `docs/public/configuration.md` emit it as the
`User-Agent` product token.
`Stack(persistence_id="<component-id>")` propagates to connections of kinds
that declare `persistence_id` and lack an explicit value, including connections
added at runtime and probe requests; see the
[services-client persistence semantics](../plugin-storage/plugin-services-client.md#stored-credentials-belong-to-one-account).
`Stack(persistence_id="")` is valid and means unset: it injects no value.
The constructor accepts the value as given; surrounding whitespace raises
`ovstorage.InvalidArgumentError` when awaiting `build()`.
For stacks loaded with `Stack.from_config()`, declare non-interactive
credentials in each
`[ovstorage.connections.credentials]` table; `${NAME}` references resolve
from the environment when the stack is built. A connection may omit that
table when its backend accepts anonymous access or when the application will
run the backend's native interactive-auth flow after the build. The binding
still detects its normal environment/default interactive capability, but a
`from_config()` composer cannot override that capability or attach callback,
principal, or cache settings.

## What you import

```python
import ovstorage
```

The wheel is built from the `ovstorage-python` crate. It is a PyO3 binding
that links the Rust `ovstorage` library directly - PyO3 uses Rust-native
types rather than going through the C ABI. The wheel ships as
`abi3-py310`, so a single artifact covers Python 3.10 and every later
3.x release. `ovstorage/py.typed` and package/submodule `.pyi` files are included in the wheel,
so `mypy --strict` and `pyright` see the public API.

The top-level module exposes:

- `ovstorage.Stack` - the composer for declarative layer graphs;
- `ovstorage.LayerBase` - the shared base for native-Python wrappers;
- `ovstorage.file.FileBackend`, `ovstorage.plugin.PluginBackend`, and
  `ovstorage.router.Router`;
- snake_case wrapper modules: `ovstorage.byte_cache`,
  `ovstorage.metadata_cache`, `ovstorage.retry`,
  `ovstorage.redirect_follower`, `ovstorage.alias`, and
  `ovstorage.copy_rename_fallback`;
- `ovstorage.address` - string-in / string-out address primitives (see
  [Address helpers](#address-helpers));
- `ovstorage.PluginRegistry` - trusted plugin library files, or directories of
  them, to open at build time;
- `ovstorage.OwnedLoop` - a context-managed asyncio loop a host can own for
  the lifetime of a built stack.

`LayerBase.export_handle()` and the static `LayerBase.import_handle(...)` move
a built layer across the binding boundary as a handle; see
[Hand a built layer to other code](#hand-a-built-layer-to-other-code).
`ovstorage.plugin_abi_version()` returns the plugin ABI version those handles
carry, and `ovstorage.free_exported_handle(address)` frees an int handle once
its consumer has taken it.

## Compose a Stack

`ovstorage.Stack` is the Python composer. It mirrors the native
`StackBuilder` flow: declare layers, attach connection requests, add an
optional plugin registry, then build once into the immutable runtime
composition.

```python
import asyncio
import tempfile
from pathlib import Path

import ovstorage


async def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        request = ovstorage.ConnectionRequest("file")
        # ConfigValue is a tagged union (string / int / bool / toml).
        # Wrapping the value in `ConfigValue.string(...)` lets the
        # binding validate the field against the backend's descriptor
        # schema before reaching the plugin - a typed string fails
        # cleanly on a backend that expects an int.
        request.add_config("root", ovstorage.ConfigValue.string(str(root)))

        stack = (
            ovstorage.Stack(root="files")
            .backend(ovstorage.file.FileBackend("files"))
            .connection("files", request)
        )
        built = await stack.build()

        # `as_uri()` encodes the root; `join_relative` appends the child.
        address = ovstorage.address.join_relative(root.as_uri(), "hello.txt")

        written = await built.write(address, b"hello, ovstorage")
        assert written.size == 16

        payload, info = await built.read_bytes(address)
        assert payload == b"hello, ovstorage"
        assert info.etag is not None  # local file backend supplies an ETag

        await built.delete(address)


asyncio.run(main())
```

The returned object from `await stack.build()` is the built stack handle. It is
a `LayerBase` surface, so the same async dispatch methods work on it directly,
and it is the object you call every operational method on. Its layer graph is
fixed at build time; connections can be declared before the build or added,
updated and removed afterwards (`add_connection`, `update_connection_credentials`,
`remove_connection`; see
[Runtime connection management](#runtime-connection-management)). Alias rules
can be added and removed through the same connection API by targeting the
alias layer's instance name. To add a rule, pass `ConnectionRequest("alias")`
with string-valued config entries `from` and `to`, and optionally `id`; no
other config keys are accepted. Leave `persist` set to `False` (the default).
Changing a rule requires remove-then-add.

Every built-in Layer declaration accepts an optional `config` mapping. Values
use the same tagged `ConfigValue` type as connection configuration. Layer
config is passed to the factory when the Stack is built; connection config is
passed later when a connection is attached. Python-declared Layers use their
Python constructor state instead of a factory config mapping:

```python
retry = ovstorage.retry.Retry(
    "retry",
    "files",
    config={"max_attempts": ovstorage.ConfigValue.int_(3)},
)
```

## Declare Python Layers

Use declaration-form `LayerBase` subclasses when a Python object should become
a node inside a Rust-composed `Stack`. The declaration is explicit:

- `name` is the node name used by the composer;
- `layer_type` is either `"backend"` or `"wrapper"`;
- `inner` names the child node for wrappers and must stay unset for backends;
- `roots` declares the static address roots for Python leaf backends.

```python
import ovstorage


class PythonLeaf(ovstorage.LayerBase):
    async def read(self, address, **kwargs):
        return b"from-python"


class PythonWrapper(ovstorage.LayerBase):
    async def read(self, address, **kwargs):
        return await super().read(address, **kwargs)


leaf = PythonLeaf(
    name="py-leaf",
    layer_type="backend",
    roots=["memory://python/"],
)
wrapper = PythonWrapper(
    name="py-wrap",
    layer_type="wrapper",
    inner="py-leaf",
)
```

PyO3 routes declaration arguments through `LayerBase.__new__` before a
subclass `__init__` runs. Constructor-free subclasses are simplest. A custom
initializer is also valid when it accepts the same declaration keywords and
does not pass them to `object.__init__`:

```python
class NamedLeaf(ovstorage.LayerBase):
    def __init__(self, *, name, layer_type, inner=None, roots=None):
        self.label = name

    async def read(self, address, **kwargs):
        return self.label.encode()


named = NamedLeaf(
    name="named-leaf",
    layer_type="backend",
    roots=["memory://named/"],
)
```

Pass `name`, `layer_type`, `inner`, and list-valued `roots` explicitly. Store
additional state after construction when it would require extra constructor
keywords, because those keywords would also reach `LayerBase.__new__`.

The dispatchable override surface is:

| Method | Python signature | Returns |
|---|---|---|
| `stat` | `stat(address: str, fields: int = 0, versioned_address: bool = False)` | `Info` |
| `read` | `read(address: str, if_match: str \| None = None, range_start: int \| None = None, range_end_inclusive: int \| None = None, max_bytes: int \| None = None)` | `AsyncIterator[bytes] \| bytes \| tuple[bytes, Info]` |
| `write` | `write(address: str, data: bytes \| bytearray \| memoryview, if_dest_exists: Literal["overwrite", "fail", "match_etag"] = "overwrite", if_dest_etag: str \| None = None, size_hint: int \| None = None, user_metadata: dict[str, str] \| None = None, message: str \| None = None)` | `Info` |
| `write_stream` | `write_stream(address: str, data: AsyncIterator[bytes] \| bytes \| bytearray \| memoryview, if_dest_exists: Literal["overwrite", "fail", "match_etag"] = "overwrite", if_dest_etag: str \| None = None, size_hint: int \| None = None, user_metadata: dict[str, str] \| None = None, message: str \| None = None)` | `Info` |
| `delete` | `delete(address: str, if_match: str \| None = None)` | `None` |
| `copy` | `copy(source: str, destination: str, if_source: str \| None = None, if_dest_exists: Literal["overwrite", "fail", "match_etag"] = "overwrite", if_dest_etag: str \| None = None, message: str \| None = None)` | `Info` |
| `rename` | `rename(source: str, destination: str, if_source: str \| None = None, if_dest_exists: Literal["overwrite", "fail", "match_etag"] = "overwrite", if_dest_etag: str \| None = None, message: str \| None = None)` | `None` |
| `update_metadata` | `update_metadata(address: str, if_match: str \| None = None, allow_rewrite_emulation: bool = False, user_metadata_set: dict[str, str] \| None = None, user_metadata_remove: list[str] \| None = None, message: str \| None = None)` | `Info` |
| `check_access` | `check_access(address: str, read: bool = False, write: bool = False, delete: bool = False, update_metadata: bool = False)` | `AccessDecision` |
| `materialize` | `materialize(address: str, if_match: str \| None = None, range_start: int \| None = None, range_end_inclusive: int \| None = None, max_bytes: int \| None = None)` | `LocalDelegate` |
| `list` | `list(prefix: str, recursive: bool = False, fields: int = 0, versioned_address: bool = False, max_results: int \| None = None)` | `Listing` (`items`, `truncated`) |
| `list_stream` | `list_stream(prefix: str, recursive: bool = False, fields: int = 0, versioned_address: bool = False)` | `AsyncIterator[Info]` |
| `list_versions` | `list_versions(address: str, max_results: int \| None = None)` | `Listing` (`items`, `truncated`) |
| `get_latest_version` | `get_latest_version(address: str, if_match: str \| None = None, range_start: int \| None = None, range_end_inclusive: int \| None = None, max_bytes: int \| None = None)` | `Info` |
| `create_directory` | `create_directory(address: str)` | `Info` |
| `delete_directory` | `delete_directory(address: str)` | `None` |
| `probe` | `probe(target: str, request: ConnectionRequest)` | `Connection` |
| `watch_directory` | `watch_directory(prefix: str, recursive: bool = False, include_metadata_changes: bool = True, poll_interval_seconds: float = 1.0)` | `AsyncIterator[ChangeEvent]` |

The `versioned_address` keyword reaches a `stat` or `list` override only when
it is `True`, so an override declared without it keeps serving default calls.

`user_metadata`, `user_metadata_set` and `user_metadata_remove` carry
`str` keys; a key matching `[a-z_][a-z0-9_]*` is accepted by every
backend that stores user metadata, wider names are backend-specific,
and the `ovstorage_` prefix is reserved for host-attested keys — see
[User-metadata keys](../plugin-storage/CONFORMANCE.md#user-metadata-keys).

`LayerBase(layer_type="router", ...)` is intentionally unsupported. Routers are
native only, and Python declaration edges are always names rather than nested
child objects.

A Python leaf backend reaches a native Router only through its declared static
`roots`. A rootless Python backend cannot occupy a native Router child slot and
fails compose-time validation instead of being discovered later at runtime.

### Raising typed errors

An override may raise any public `ovstorage.Error` subclass directly. The
bridge preserves its category when the exception crosses back into Rust and
the caller receives the corresponding typed exception with `.code` populated:

```python
class PythonLeaf(ovstorage.LayerBase):
    async def stat(self, address, fields=0, versioned_address=False):
        raise ovstorage.NotFoundError(f"missing: {address}")
```

Custom subclasses of a public binding error are also categorized through that
base class and may provide `next_action`. An unrelated exception is always
mapped to `Internal`, even if it defines a duck-typed `code` attribute; use the
public error hierarchy rather than spoofing category strings.

## The async surface

Every long-running method on the built stack is `async def` and returns a
coroutine backed by a tokio runtime initialized once per process inside
`#[pymodule]`. There is one runtime per Python process, shared across every
built stack. Dispatch begins when the coroutine takes its first step — on
`await`, inside `asyncio.create_task`, or through any other asyncio primitive.
An un-awaited call therefore performs no work at all and emits a
`RuntimeWarning`; re-driving one coroutine raises `RuntimeError`.
That means you call methods like any other asyncio coroutine:

```python
stack = ovstorage.Stack(root="routes")
built = await stack.build()
info = await built.stat("file:///etc/hostname")
```

The async surface includes:

- Finite operational calls return a coroutine that resolves once. The set
  covers object reads/mutations, metadata/version queries, directory slots,
  access checks, materialization, and connection probing.
- `read(addr, ..., max_bytes=None)` and `read_bytes(addr, max_bytes=None)`
  return `(bytes, Info)`. Set
  `max_bytes` to bound memory use; use `materialize(addr)` when a large or
  random-access read needs a stable local path.
- `read_stream(addr, if_match=None, range_start=None, range_end_inclusive=None,
  max_bytes=None)` returns `(AsyncReadStream, Info)` when awaited. `if_match`
  supplies the expected etag; a stale value raises `PreconditionFailedError` from
  the awaited call. `range_start` is the zero-based starting byte offset, and
  `range_end_inclusive` is the inclusive ending byte offset. Omitting the start
  uses zero; omitting the end reads through EOF.
  The returned `Info` contains metadata supplied by the routed layer. For
  `file://` reads, `info.size` is the full file size, including ranged reads;
  other backends may report the response size or `None` when the total is unknown.
  Metadata is available before consuming the body with `async for chunk in stream`;
  each chunk is `bytes`. Consume each handle from a single task. Concurrent
  `__anext__()` pulls are serialized and split chunks across tasks in lock order.
  Use `await stream.aclose()` when stopping early; it waits
  for the underlying stream to be dropped. With no file I/O in flight, this
  releases a local-file stream's file descriptor before the coroutine returns.
  In the worst case, backend cleanup for in-flight file I/O can finish
  asynchronously, so close does not guarantee that a local file is immediately
  renameable or removable.
  For a Python `read` override, the producer iterator's `aclose()` runs during
  bridge teardown and may finish after `await stream.aclose()` returns, so
  producer-owned resources may still be in use after that await.
  Closing is idempotent, and dropping or garbage-collecting the handle also
  cancels the read. Closing or dropping the handle ends iteration with
  `StopAsyncIteration`, so an `async for` finishes cleanly; callers who stop
  early must treat the bytes already collected as a partial body. A stream
  error is terminal: it is raised once, then iteration ends.
  With `max_bytes`, an oversized buffered backend result raises
  `ReadCapExceededError` from the awaited call. Streaming bodies, including
  local delegates, raise it during iteration when a chunk would exceed the
  cumulative cap, possibly after earlier chunks have been delivered. The
  overflowing chunk is not delivered. Handle `ReadCapExceededError` both
  when awaiting `read_stream` and during iteration: the routed layer determines
  whether the body is buffered or streaming. Unlike `read` / `read_bytes`, which
  collect before returning, callers must account for partial consumption.
  Local delegates are opened as file streams without collecting the whole
  file; an unfollowed redirect raises `InternalError` from the awaited call.
- `LayerBase`, including imported handles, provides one-shot
  `list_connections()` and `list_address_roots()` snapshots, plus
  `add_connection(...)`, `remove_connection(...)`, and
  `update_connection_attributes(...)` for runtime connection management
  (see [Runtime connection management](#runtime-connection-management)).
  The built Stack provides `set_credential(...)` and
  `refresh_credentials(...)` for proactive credential injection; on an
  imported handle both raise `NotConfiguredError`. Native
  interactive-auth flows are available through
  `authenticate_connection(...)`.
- On `LayerBase` and its subclasses, `watch_directory(...)` returns a
  cancellable async stream of change events. Awaiting `watch_connections()`
  or `watch_address_roots()` opts into a closeable async iterator of complete
  snapshots: `list[Connection]` or `list[AddressRoot]`, respectively.
- `root_info_for(address)` returns the `AddressRoot` that serves one address,
  the answer the C `ovstorage_get_root_info` and the Rust
  `Stack::root_info_for_address` give for the same stack and address. It
  raises `NoRouteError` when no layer routes the address. An `AddressRoot`
  carries every field of the native root info: `address`, `backend_kind`,
  `display_name`, `connection_id`, `owning_target`, `case_insensitive`,
  `reads_in_place`, `capabilities`, `range_read_strategy`, `visible`,
  `visibility`, `icon`, `user_metadata`, the route source (`source_kind` and
  the `source_*` properties of that kind), the alias state
  (`alias_state_kind`, `alias_state_chain_too_long_reason`) and the services.
  `capabilities` reports every capability of the native root info: the
  flags, `version_list_order`, `watch_directory_max_lag_nanos`, the
  change kinds a directory watch reports as `watch_directory_kinds` (spelled
  as `ChangeEvent.kind` spells them), and the fields a listing entry and a
  plain `stat` carry as `list_entry_fields` and `stat_fields` (masks of the
  `INFO_FIELD_*` constants).
- `AddressRoot.services` lists the services associated with the root as
  `ServiceEntry` objects (`kind`, `endpoint`, `transport`, `tls`, `source`,
  `auth_realm`, `auth_owning_target`, `auth_connection_id`, `provider`,
  `metadata`); filter by `transport` and `kind`. ovstorage stamps the `auth_*`
  fields from the connection that published the root.
  `AddressRoot.services_refreshed_at_unix_nanos` is 0 when the provider never
  obtained them.

On the built Stack, `read` and `read_bytes` collect to `(bytes, Info)`, while
`read_stream` streams the body, including bodies supplied by a Python `read`
override. `read_stream` is a consumer verb, not an override slot: layer authors
provide streaming bodies by returning an async iterator from `LayerBase.read`.
Consumers may stop early by closing or dropping the returned stream. Iterators
that own resources must implement an idempotent async `aclose()` to release
them on early exit as well as exhaustion. The adapter calls and awaits
`aclose()` when present during producer teardown; this cleanup is bounded and
best-effort and requires the captured event loop to remain running.
`write_stream` accepts async byte iterators. Python-implemented layers cannot author
interactive-auth or connection and address-root update streams. Native inner
layers provide interactive authentication and snapshot update streams
through the built Stack. Use credential callbacks or `set_credential` for
non-interactive credential handoff, and call `list_address_roots()` for a
current snapshot.

A synchronous wrapper around this surface (for example one that blocks on
`asyncio.run_coroutine_threadsafe(...).result()`) asks
`ovstorage.is_runtime_thread()` before it blocks, and raises instead of waiting
when the answer is `True`. It is `True` on the binding's runtime workers, where
synchronous credential callbacks run, on an `OwnedLoop` thread, on the threads
ovstorage starts to drive plugin slots and bridge streams, and on any thread
while a plugin's call into the binding is in progress. When it returns `False`,
blocking the calling thread cannot by itself keep a completion from arriving,
with one exception that stays the caller's to avoid: a thread running an
asyncio event loop must not block on an operation that needs that loop. An
operation needs the loop its result is delivered to (the one that awaits the
coroutine), the loop its Stack's Python Layers run on (the one the Stack was
built with), and the loop an async credential callback runs on. It is a
thread-local read, cheap enough to call before every wait.

### Watching connections and address roots

Await `built.watch_connections()` to obtain an
`AsyncConnectionSnapshotStream`, or `built.watch_address_roots()` to obtain
an `AsyncAddressRootSnapshotStream`. Each item is a complete Python list of
`Connection` or `AddressRoot` objects, respectively, with the same item shape
as the corresponding `list_*()` result. The initial snapshot arrives first,
followed by one full snapshot per native update. A layer without an update
stream yields the initial snapshot and ends.

Each watch calls the native list method once, plus one call per native
address-root resync nudge or ambiguous connection removal. Recovery obtains a
fresh snapshot and update subscription before releasing the existing
subscription, then publishes the fresh snapshot. Connection rows are keyed by
`(owning_target, id)`: layers can own distinct connections with the same ID.
A removal that names an ID shared by several owners triggers recovery.

For example, with a built stack, consume address-root snapshots as follows:

```python
stream = await built.watch_address_roots()
try:
    async for roots in stream:
        print(roots)  # Each list is the complete current address-root snapshot.
finally:
    await stream.aclose()
```

Use `built.watch_connections()` in the same pattern to watch connections.
Always await `stream.aclose()` in `finally`, including when leaving the loop
early. Closing is idempotent and signals the producer to stop and release the
native subscription; dropping or garbage-collecting the stream also signals
teardown. Cancelling a pending pull cancels only that receive, so a later pull
can continue consuming the stream. A stream error raises an `ovstorage.Error`
and terminates the stream.

## Cancellation

Cancel an in-flight operation by cancelling the asyncio task that wraps the
coroutine. Cancelling the task cancels the `asyncio.Future` the coroutine is
suspended on, which fires `CancellationToken::cancel` and plumbs through
`pyo3-async-runtimes` into the underlying tokio future:

```python
task = asyncio.create_task(built.read_bytes("file:///large/object"))
await asyncio.sleep(0)   # let the operation start
task.cancel()
```

With the default task factory, cancelling a task before yielding control to
the event loop guarantees the operation never reaches the Rust side. Dispatch
is lazy: the Rust operation is not started until the coroutine's first step,
which is also why an un-awaited call does nothing at all.
Once the coroutine has started, fast paths such as
`stat("file:///unrouted")` — an address no configured route matches, on a
scheme with no anonymous fallback granted — may resolve to `NoRoute`
synchronously inside the runtime worker before a subsequent cancellation is
observed;
`await asyncio.sleep(0); task.cancel()` may therefore find the future already
settled.

> **Note:** this guarantee holds only with the default task factory.
> `asyncio.eager_task_factory` (Python 3.12+) steps the coroutine
> synchronously inside `create_task()`, so the Rust operation may be
> dispatched before the caller yields, and a subsequent `task.cancel()` no
> longer prevents it from starting. Avoid eager task factories when
> cancel-before-start semantics are required.

For the long-lived `read_stream`, `list_stream`, `watch_directory`,
`watch_connections`, and `watch_address_roots` handles, each wrapper owns a
`CancellationToken` for its lifetime. Awaiting `stream.aclose()`, dropping,
or garbage-collecting the Python stream object signals the underlying read,
listing, or watch producer and its subscription to stop. Cancelling a pending
`stream.__anext__()` pull, including an `asyncio.wait_for` timeout, leaves the
handle open for later pulls.
For `read_stream`, cancelling a pull preserves any undelivered chunk for a
later pull. Cancelling a `list_stream` or `watch_directory` pull can
discard an item already produced before delivery to Python.
Closing a read-stream handle ends iteration cleanly with `StopAsyncIteration`,
including a pull racing with `aclose()`; bytes collected before an early close
form a partial body.
There is no public group-cancel token on the Python stack surface. For a set
of calls, cancel the
`asyncio.gather(...)` future: `gather` wraps each coroutine in a task, and
cancelling what it returns cancels every child. Cancelling tasks individually
works too. Group-cancel across unrelated calls is C / C++ only (see
[`library-cpp`](../library-cpp/README.md)).

Ctrl-C cancels a pending call under `asyncio.run` the same way: the loop raises `KeyboardInterrupt` and cancels its tasks. On Unix, every native thread the binding and its plugins start blocks `SIGHUP`, `SIGINT`, `SIGQUIT`, `SIGTERM`, `SIGUSR1`, `SIGUSR2`, `SIGALRM` and `SIGWINCH`, so the kernel delivers a process-directed signal to the interpreter's main thread, the only thread on which CPython runs Python signal handlers and the one whose selector wait the signal has to interrupt. Python code the binding calls on one of those threads (a synchronous credential callback, a `LayerBase` override) runs with the mask the importing thread had for these signals, so a subprocess it spawns still stops on `terminate()` and on Ctrl-C, and a signal the application blocks to `sigwait` for stays blocked. The binding's own work on those threads, such as converting a result, keeps them blocked. A signal sent to one particular native thread (`signal.pthread_kill`, `tgkill`) while no callback runs on it stays pending on that thread and has no effect. On Windows, Ctrl-C reaches the interpreter through its console control handler, which wakes the event loop without any thread routing.

## Documented Limits

The Python bridge keeps the following constraints explicit:

- Canonicalization stays at the Rust `Stack` boundary. Python nodes see
  canonical request addresses and do not add a second normalization policy.
- Native delegation preserves the original `Request.extensions`. When a Python
  override forwards through an r2p base method, that method builds a fresh
  request, so extensions are stripped on the forwarded sub-chain instead of
  being mirrored back into Python. Native trace-context entries (`TRACE_PARENT`
  and `TRACE_STATE`) are not projected into Python overrides; a traced Rust
  facade call supports an override without an `extensions` parameter. Other
  registry entries cross as an `extensions` keyword containing a
  `dict[str, bytes]` copy.
- Concurrent Rust operations may dispatch overlapping coroutines on one Python
  instance. The bridge provides cancellation and bounded queues, not an
  instance-level mutex.
- If user code stores the built Stack object back on the declaration instance,
  it creates a cross-language strong-reference cycle that neither Python GC nor
  Rust reference counting breaks automatically.
- Wrapper instances receive `inner` but no owner. Surfaces that require an
  owner, including `set_credential` and the Stack snapshot helpers, raise
  `NotConfigured`.
- Every Python-dispatched operation requires the exact asyncio loop captured at
  build time to be running. A closed or stopped loop yields `NotConfigured`.
- Declaration-form overrides run under the `contextvars` context captured once
  by `Stack.build()`, not the context of each later operation caller. Pass
  per-request identity or tracing data through operation arguments or explicit
  concurrency-safe layer state instead of relying on changing context variables.
- Synchronous Python overrides are unsupported. Every dispatchable override
  must be `async def` and return a coroutine when called.
- Python result enums are narrower than the Rust trait surface: `read` cannot
  produce `LocalDelegate` or `Redirect`, and `copy` cannot produce
  `WriteStep::Redirects`.
- `Info` does not expose native checksums, effective permissions, or
  `modified_by`, and absent metadata projects as empty maps. Returning an
  `Info` from an override cannot preserve those native-only fields.
- `LocalDelegate`, `Connection`, and `ChangeEvent` are not constructible from
  Python. Python implementations of `materialize`, `probe`, and
  `watch_directory` can only forward those result objects from a native layer.
- A bytes-only `write` override never receives a collected stream or local
  file. It receives `Unsupported`, preserving bounded-transfer behavior.
- Marshaling `ConnectionRequest` data for `probe` never reveals the bytes stored
  in `SecretValue`.
- Static Python roots are declaration-time snapshots with no live updates and
  no connection ownership.
- Stream teardown is idempotent and always requests shared-token cancellation,
  but awaiting Python `aclose` is best-effort if the captured loop is not
  runnable or CPython is finalizing.
- Native `BodyStream` sources are blocking iterators. Cancellation interrupts
  channel backpressure within a deliberate 10 ms polling bound and is checked
  between pulls, but cannot preempt a `next_chunk()` implementation that is
  already blocked indefinitely. Such a producer remains counted as active
  until the pull returns.
- Loop-stop detection is periodic wall-clock detection. It prevents an
  unbounded stopped-loop wait, but it cannot make a stopped loop run queued
  callbacks.
- Python routers are not supported. `layer_type="router"` and any router
  position in the native composer are out of scope for this surface.
- The `ovstorage.oauth` surface is deferred and absent from this tree.

## Etag-bound writes

Every read returns an `Info` containing the caller-facing `ObjectAddress`
plus `etag`, `etag_strength`, `version`, `versioned_address`, `size`, and
`mtime_unix_nanos`. The address names *which* object; the etag asserts *which
version of its bytes* you observed.

For `stat`, `list` and `list_stream`, pass an integer mask such as `fields=ovstorage.INFO_FIELD_SIZE | ovstorage.INFO_FIELD_ETAG`. The default, `fields=0`, requests a plain result. Pass `fields=ovstorage.INFO_FIELDS_ALL` for every metadata field. Passing a boolean raises `TypeError`. Backends may also return fields they have on hand.

With `versioned_address` set, a
versioning backend returns the pinned address for every object it versions;
an absent `versioned_address` under the flag means the backend does not
version this object.

`Info.versioned_address` (`str | None`) is the address that serves this exact
version — a pin, not an identity or a durable key; writes through it are
refused. Ask for it with `stat(address, versioned_address=True)` or
`list(prefix, versioned_address=True)`; `list_versions` and
`get_latest_version` return it equal to the item's own address.

The `Info` that `write`, `write_stream` or `copy` returns may carry the pin of
the version that operation created; the S3, Azure and GCS backends fill it.
`None` there means only that the result supplies no known pin. It does not
establish that the object is unversioned or that versioning is off, and a
later `stat` reports the version current at that time, which another writer
may have created.

The Python binding exposes the same optimistic-concurrency options used by the
layer protocol. `write` and `write_stream` accept `if_dest_exists` plus
`if_dest_etag`; `delete` accepts `if_match`. `copy`, `rename`, and
`update_metadata` carry their source/destination preconditions as well. Use the
etag returned by `read`, `read_bytes`, or `stat` with `"match_etag"` to avoid
silently overwriting a newer object.

## Connection accessors

`Connection` carries the read-only attributes `id` (`str`), `backend_kind`,
`display_name`, `addresses` (a `list[str]` of the address roots the
connection serves; in Rust this is `current_addresses: Vec<Url>`),
`auth_state_kind`, `capabilities`, `user_metadata`, `access_mode` (`str | None`),
and `visible` (`bool | None`). Use
`connection.addresses[0]` as the prefix when building the first object's
address; for backends that publish multiple roots, iterate the list.

### Runtime connection management

`LayerBase` exposes async `add_connection(target, request)`,
`replace_connection(target, connection_id, request)`,
`remove_connection(target, connection_id)`, and
`update_connection_attributes(target, connection_id, *, display_name=None,
access_mode=None, visible=None, user_metadata=None)`. These methods route
through the layer handle, so both built stacks and handles imported with
`LayerBase.import_handle(...)` work. The `target` is the owning native layer's
instance name in the stack, which can differ from its plugin kind. To find an
existing connection's target, read `Connection.owning_target` from
`list_connections()`. It is `None` when the stack could not attribute the row;
Python has no other lookup, so the target must then come from whoever composed
the stack. Backend
support determines which management operations are available. An unknown
`target` or connection ID raises `NotFoundError`; a backend that does not
support an operation raises `UnsupportedError`. A [declaration-form](#declare-python-layers)
`LayerBase` subclass cannot implement these operations: the stack never
dispatches them to a Python override, it forwards them to the native layer
beneath a Python wrapper, and a Python node cannot be a connection target.
Passing its name raises `NotFoundError` when a router or a native layer
handles the call, and `UnsupportedError` when the Python node is the stack
root with no native layer beneath it. Calling these methods on a
declaration instance before its Stack is built raises `NotConfiguredError`
at the call, before any coroutine is returned.

For a composer containing a backend named `tenant` that supports these
operations, and a fresh `ConnectionRequest` configured for that backend:

```python
built = await composer.build()
connection = await built.add_connection("tenant", request)
connection = await built.update_connection_attributes(
    "tenant", connection.id,
    display_name="Project assets",
    user_metadata={"project": "demo"},
)
await built.remove_connection("tenant", connection.id)
```

`add_connection`, `replace_connection`, and `update_connection_attributes`
return a `Connection`; `remove_connection` returns `None`. A successful
`remove_connection` removes the connection from the live stack, but does not
by itself guarantee that its durable credential is gone from this machine: the
credential is retained when another live connection shares its stable id, and
a durable delete failure is recorded without failing removal. When the durable
delete runs and succeeds, the stored credential is gone from this machine.
This does not revoke tokens already issued: they remain valid at the identity
provider until they expire, and other processes on this machine may keep
serving until their access tokens expire or the server rejects them. Use the
provider's revocation or account tools to invalidate credentials there. The add
request is consumed on the
coroutine's first step, so create a fresh request for each addition; reusing
or modifying a consumed request raises `ovstorage.Error` ("ConnectionRequest
already consumed").

Put a new connection's initial credentials on the request with
`add_credential(...)`, and its initial display name with
`set_display_name(...)`, before adding it; `update_connection_attributes(...)`
can change a display name later but cannot clear it. Whether the add validates them is
backend-defined: some backends accept a bad credential and fail on first use
with `AuthRequiredError`. Correct them with `update_connection_credentials(...)`.
`ConnectionRequest` has no user-metadata setter; add metadata to a new
connection afterward with `update_connection_attributes(...)`.
The request's `set_persist(...)` flag
is forwarded to the backend and defaults to `False`; how a backend treats
`persist=True` is backend-defined, and some reject it with `UnsupportedError`.
`add_connection(...)` changes only the built layers and adds no declaration to
the `Stack` composer, so a stack built again from that composer does not
include the connection unless the backend restores it itself. Likewise,
`remove_connection(...)` changes only the built layers: a stack built again
from that composer still declares a removed build-time connection.
Adding a connection whose root another backend in the stack already serves
raises `RouteConflictError` and leaves the connection set unchanged. Adding a
root the same backend already serves is backend-defined. The native contract
reports rejecting an equivalent connection as `AlreadyExistsError`; a backend
may instead accept it as a second connection. After
`remove_connection(...)`, an operation on an address that no remaining
connection serves raises `NoRouteError`.

`replace_connection(target, connection_id, request)` is the gap-free alternative
to remove-then-add on built stacks and imported handles. The owning layer installs
the successor and retires the incumbent under one write guard, returning a
`Connection` with a fresh ID. The request is consumed on the coroutine's first
step; closing it or cancelling its task before that step leaves it reusable.
The successor's credentials use `update_connection_credentials(...)`, outside
the `set_credential(...)` / `refresh_credentials(...)` fan-out. An unknown target
or incumbent raises `NotFoundError`, a backend without replacement support
raises `UnsupportedError`, and a root conflict rejected before commit raises
`RouteConflictError` with the incumbent unchanged. If the router discovers a
conflict with a sibling after the backend commits, it attempts to remove the
successor and reports `CommitAmbiguousError`: the incumbent is already retired,
even when removing the successor succeeds. After `CommitAmbiguousError` or
cancellation after dispatch, re-read `list_connections()` and
`list_address_roots()` to determine the outcome before taking further action;
do not blindly retry the replacement.

`display_name` accepts `str | None`; omitting it or passing `None` leaves
the display name unchanged, so this API cannot clear a display name.
`user_metadata` accepts
`dict[str, str | None] | None`: string values set keys, `None` values remove
keys, and unmentioned keys stay unchanged. Omitting `user_metadata` or passing
`None` leaves all metadata unchanged. Validation is backend-defined.
`access_mode` (`str | None`) and `visible` (`bool | None`) are forwarded to the
backend; omitting either or passing `None` leaves that attribute unchanged.
The `s3`, `gcs`, `azure`, `huggingface`, `broker-client`, and `services-client`
backends raise `UnsupportedError` before applying any part of a patch containing
either field, as do `http`, `nucleus`, and `opendal`. For its own connections,
the `alias` layer ignores `access_mode` and rejects `visible` with
`InvalidArgumentError`. `Connection.access_mode` and
`Connection.visible` report stored values, or `None` when the backend reports
none.

`set_credential(...)` and `refresh_credentials(...)` take the backend's plugin
kind as `backend_id` (for example `"s3"`), not its instance name, and fan out
to every build-declared connection of that kind. Runtime-added connections are
outside that fan-out. `Connection` does not report which origin a row has, so
`list_connections()` cannot show which rows a rotation covers; keep the
`(owning_target, id)` pair of each connection `add_connection(...)` returns,
since a bare `id` is not unique across layers. Use
`update_connection_credentials(target, connection_id, credentials)` to change
their credentials after the add. Removing a build-declared connection leaves its
credential tracking record until the next `set_credential(...)` or
`refresh_credentials(...)` call for its kind. That call still applies the
credential to the kind's surviving connections. It then raises `NotFoundError`
naming the removed connection (unless another connection failed with a more
specific error) and drops that connection's record. Because the call reports
a failure, the Stack owner's credential cache does not keep the new
credential, although the surviving connections already hold it. Later calls
apply normally to the surviving connections, or raise `NotFoundError` if none
remain.
Re-adding it with `add_connection(...)` does not restore its
`set_credential(...)` / `refresh_credentials(...)` fan-out coverage. That
`NotFoundError` says to "declare and add it again explicitly"; after
`remove_connection(...)` that advice does not apply. A re-added connection's
credentials are managed with `update_connection_credentials(...)`.

If a management call raises `ovstorage.CommitAmbiguousError`, the mutation
was reported as applied, but the backend or a layer above it could not
confirm its derived state, such as routing. Treat the outcome as uncertain. This error is
**non-retryable**: do not repeat the mutation. Re-read
`await built.list_connections()` to inspect connection presence, display names,
and user metadata before deciding what to do. An ambiguous add returns no
`Connection`. To find its row, snapshot the
`(Connection.owning_target, Connection.id)` pairs from `list_connections()`
before the add and diff them afterward (a bare `id` is not unique across
layers). The pair is unique only for attributed rows: a row whose
`owning_target` is `None` can collide with another layer's row of the same
`id`, so treat a match on an unattributed row as ambiguous and rely on the
`target` you passed to the call. Matching the
configured root against `Connection.addresses` is unreliable, because a
backend may accept a second connection on a root it already serves or
normalize the addresses it publishes.

Cancellation after dispatch does not guarantee that a management mutation
was rolled back: the backend may commit before cancellation is observed,
while the caller receives `asyncio.CancelledError`. Re-read
`await built.list_connections()` before retrying a cancelled management
operation. A cancelled add returns no `Connection`, so find its row by
diffing `(owning_target, id)` snapshots, as for an ambiguous add.
Cancelling an add coroutine before its first step leaves its request
unsubmitted and reusable. The in-tree test reference is
`ovstorage-python/tests/test_connection_management.py`.

## Credential callbacks

For deployments where credentials are minted by an external control-plane
(a portal, a sidecar, a token-broker over WebRTC) rather than discovered
through OAuth or env vars, supply a credential callback to the `Stack`
constructor:

```python
async def fetch_token(backend_id: str, principal_id: str) -> dict:
    creds = await portal.fetch(backend_id, principal_id)
    return {
        "source_name": "portal",
        "expires_at_unix_nanos": creds.expires_at_ns,
        "fields": {"access_token": creds.token_bytes},
    }

stack = ovstorage.Stack(
    credential_callback=fetch_token,
    credential_callback_name="portal",
)
```

The binding auto-detects sync vs. coroutine via
`asyncio.iscoroutinefunction`. The callback fires when the resolved-credential
cache misses for `(backend_id, principal)` (e.g. on first use, after
`PermissionDenied` invalidation, or post-expiry); the returned dict is
committed to the cache and reused until the next miss. `add_connection(...)`
does not consult the callback, and later cache misses never re-credential a
runtime-added connection: refilled credentials reach only build-declared
connections. When a runtime-added connection's credential expires or is
rejected, call `update_connection_credentials(...)`.
After `built = await stack.build()`, calling
`built.set_credential(backend_id, principal_id, credential)` proactively
pushes a credential into the Stack owner's cache from outside the provider
chain - handy for portal-driven proactive rotation. It reaches only connections
declared at build time; connections added later need
`update_connection_credentials(...)` (see
[Runtime connection management](#runtime-connection-management)).
`built.refresh_credentials(backend_id, principal_id=None)` takes no
credential: it resolves a fresh one through the configured credential
callback for `principal_id`, which defaults to the `Stack(principal_id=...)`
the stack was built with, and fans it out the same way to every
build-declared connection of that kind. It requires a callback; with none
configured it raises `AuthRequiredError`. The in-tree test
reference is `ovstorage-python/tests/test_credential_callback.py`.

## What's not supported

- **No public cancel token.** The Python stack surface does not expose a
  cancel-token type; per-call cancellation works via the asyncio
  `CancelledError` plumbing, but group-cancel (one token shared across
  multiple in-flight ops) is C / C++ only.
- **Typed Error subclasses.** Catch `ovstorage.Error` for the common base,
  or catch subclasses such as `ovstorage.NotFoundError`,
  `ovstorage.NoRouteError`, and `ovstorage.UnsupportedError` when you need
  category-specific handling. `NoRouteError` means no configured route
  matches the address and no anonymous fallback is granted for its scheme.
  Each exception also exposes `.code` (for example `"NotFound"`) and
  `next_action`. The message format is the stable category prefix, then the
  redacted message. Nine bucket base classes sit between `Error` and the
  per-code classes, so you can catch a whole category as well as a single
  code.
- **Connection requests are consume-on-use.** Every mutating method on a
  `ConnectionRequest` (including the scalar `set_*` setters) raises after
  that request is consumed. `Stack.connection(...)` consumes it immediately;
  `LayerBase.add_connection(...)` and `LayerBase.probe(...)` consume it on
  the coroutine's first step, so cancelling before that step leaves it
  reusable. Build a fresh request per call:

  ```python
  req = ovstorage.ConnectionRequest("file")
  req.add_config("root", ovstorage.ConfigValue.string("/tmp/a"))
  # consumed by Stack.connection(...), or once add_connection(...) starts
  ```
- **One auth substrate per process.** Multiple stacks built in one process
  share the same process-global plugin-ABI auth substrate. The first
  `init_auth_substrate(auth_dir=...)` call pins the auth directory;
  re-initializing with a different `auth_dir` raises `ovstorage.Error`;
  only one `auth_dir` per process is supported.
- **`read` and `read_bytes` collect; `read_stream` exposes chunks.** `read` and
  `read_bytes` return `(bytes, Info)`; use `max_bytes` to bound collection.
  For large objects use `read_stream(address, ...)`, which returns
  `(AsyncReadStream, Info)` and yields chunks with `async for` (each chunk is
  one backend frame, so its size is backend-defined), or `materialize` for a
  local file / random access. A declaration-form Python
  `read` override may return an async byte iterator, which stays producer-owned
  until the Stack or another native layer consumes it. `write_stream` accepts
  bytes-like values or async byte iterators. Python-authored interactive-auth
  streams, connection and address-root update streams, and Python routers are
  unsupported.
- **No access-token reads, by design.** The binding exposes none of the credential-authority calls (`init_auth_substrate_with_authority`, `token_for`, `watch_tokens`): its substrate initialization never mints an authority, so a standalone Python host reads no connection's access token and watches no token changes. Token reads are for a native host that owns the stack and hands a token to another component of its own, such as a live-edit client; see the C++ guide's credential-authority section.

## Process-global auth substrate

The plugin ABI's host callbacks register set-once-per-process; the binding
caches the `(SecretStore, AuthRefreshLock)` pair so multiple stacks built in
one process share one substrate. The first `init_auth_substrate(auth_dir=...)`
call pins the substrate; subsequent stacks may freely vary their
per-stack config (`interactive_auth_capability`,
`credential_cache_durability`, `credential_callback`,
`allow_test_plugins`). Re-initializing with a different `auth_dir` raises
`ovstorage.Error`; only one `auth_dir` per process is supported.

Credential caching is per-Stack and in memory. Omit
`credential_cache_durability` or pass
`CredentialCacheDurability.IN_MEMORY_ONLY`. The exported `PERSISTENT` value is
reserved for a future persistence implementation and is rejected explicitly;
it never silently selects an in-memory cache. There is no persistence seam
underneath it either, so persistent credential caching cannot be built on this
surface from Python.

## Address helpers

`ovstorage.address` exposes ten string-in / string-out functions backed by the
native `ovstorage_plugin::address` contract. There is no address value type, so
the returned strings pass directly to every `address` parameter on the built
stack.

```python
import ovstorage

base = ovstorage.address.parse("s3://Bucket")      # -> "s3://bucket/"
obj = ovstorage.address.join_relative(base, "dir/report 2026.csv")
# -> "s3://bucket/dir/report%202026.csv"
ovstorage.address.key(obj)                          # -> "dir/report 2026.csv"
```

- `parse(address) -> str` - parse and normalize; the parse-and-normalize
  primitive every other function runs on its inputs first.
- `key(address) -> str` - the percent-decoded path, with the leading slash
  removed, as the backend object key. A key that is not valid UTF-8 raises
  `InvalidArgumentError` because Python `str` has no byte-preserving spelling
  for it.
- `is_directory(address) -> bool` - whether the path ends in `/`.
- `to_directory(address) -> str` - the directory form, appending `/` when the
  path lacks one; idempotent.
- `parent_and_name(address) -> tuple[str, str] | None` - the directory-form
  parent and the decoded child name, or `None` for a directory-form address, a
  root path, or an empty name. A child name that is not valid UTF-8 raises
  `InvalidArgumentError`. The parent comes back without the query, so
  `s3://bucket/dir/file.txt?versionId=v1` splits to
  `("s3://bucket/dir/", "file.txt")`.
- `join_relative(address, relative_path) -> str` - append a relative path,
  percent-encoding decoded key data. A leading `/` or a key that cannot be
  represented without changing its path raises `InvalidArgumentError`.
- `is_prefix_of(prefix, address) -> bool` - whether `prefix` covers `address`.
- `strip_prefix(address, prefix) -> str | None` - the still-encoded address
  text after `prefix`, or `None` when `prefix` does not cover `address`.
- `replace_prefix(address, prefix, replacement) -> str` - swap a covering
  `prefix` for `replacement`; a non-covering prefix raises `NoRouteError`.
- `with_query_pair(address, key, value) -> str` - set one query parameter,
  preserving the others; an empty `key` raises `InvalidArgumentError`. It
  re-serializes the whole query as form-urlencoded and then normalizes its
  escapes, so a space becomes `+` and `~` stays literal:
  `s3://b/f?a=x%20y` comes back as `s3://b/f?a=x+y&b=...`.

**Canonicalization.** Addresses are hierarchical RFC 3986 URLs, and relative
references resolve per RFC 3986 §5.2 unchanged, with no pin-specific case
and no per-backend exception (under §5.2.2, a reference with a non-empty
path drops the base's query, a reference with an explicit query replaces it,
and a reference with an empty path and no query — including `""` and a
fragment-only reference such as `"#mesh"` — keeps the base's query only if
the reference also has no scheme and no authority. A network-path reference
(`//other.example`) takes its own query, not the base's; pinning a set of
reads is done in the stack rather than by address resolution).

References resolve by the same rule: `%2F` in the base or reference path is a separator, unreserved escapes decode (`%2e` is a dot, `%43` is `C`), and dot segments are removed the way a browser does, so `%2e/../asset` against `s3://bucket/scenes/` resolves to `s3://bucket/asset`, the node the absolute address `s3://bucket/scenes/%2e/../asset` names. A reference is refused with `InvalidArgument` exactly where the absolute address it spells is: `../../c.usd` against `s3://bucket/a/b.usd` climbs above the root, as `/%43:/../asset` against `file:///C:/work/` climbs above the drive. Resolution never adds an authority: `%2Fevil/y` against `broker:/x` resolves to `broker:/evil/y`.

ovstorage canonicalizes every address on entry (`parse` and `Stack` entry),
so callers do not canonicalize addresses themselves and compare addresses
ovstorage returned rather than ones they computed. Canonicalization is RFC 3986
normalization plus a coarser equivalence, departing from RFC 3986 in one deliberate place: `%2F` in a path is a separator, so `a%2F..%2Fb` names `b` where RFC 3986 keeps one opaque segment:
`parse` lowercases the scheme and host, removes default ports, resolves dot segments the way a browser resolves them, after `%2F` and `%2e` decode (an empty segment is a segment, so `s3://bucket/a//../b` → `s3://bucket/a/b`, `s3://bucket/a%2F..%2Fb` → `s3://bucket/b` and `s3://bucket/a/b/%2e%2e/c/%2e/d` → `s3://bucket/a/c/d`), collapses repeated `/`
separators and treats `%2F` as a separator, canonicalizes path escapes,
strips the fragment, and gives an empty authority path a `/`. For example,
`s3://bucket` becomes
`s3://bucket/`, `omniverse://SERVER` becomes `omniverse://server/`, and
`s3://bucket/%41` becomes `s3://bucket/A`. Opaque spellings such as
`mailto:user@example.com` raise `InvalidArgumentError`. An address whose dot segments climb above its root once `%2F` is decoded to a separator raises `InvalidArgumentError`, however it is spelled (`s3://bucket/a/../../x`, `s3://bucket/a%2F..%2F..%2Fx`, and on `file:` a `..` above a leading drive letter such as `file:///C:/../x`). So does an authority-less path whose dot-segment removal, read the way a URL parser reads it (`%2F` opaque), leaves a leading `//` that parser would take for a host. Every other dot segment normalizes rather than being refused. A named `file:` host must also survive parsing and RFC normalization: `file://srv/C:/x` and `file://srv/%43:/x` are refused rather than selecting a local drive. The result is idempotent, and every other helper parses its
address arguments through the same boundary. Shared test vectors ship at
`test-vectors/addresses.json` in the repository and the release archive.

For non-special hosts, userinfo and queries, escapes normalize per RFC 3986 §6.2.2: unreserved octets (`ALPHA / DIGIT / "-" / "." / "_" / "~"`) decode and remaining escape hex digits uppercase. Userinfo and query letter case, query parameter order, reserved escapes and literal `+` are preserved; `%41lice@` becomes `Alice@`, and `?revision=%41` becomes `?revision=A`. Special-scheme hosts (such as `https:`) use WHATWG domain parsing; raw addresses whose reserved host escapes would be decoded, such as `https://a%2Bb.example/x`, are refused. Malformed percent-escapes in these components are refused with `InvalidArgumentError`, including `s3://%6%32ucket/key` and `s3://%6%31/key`, so another canonicalization cannot decode a newly manufactured host escape.

`key(...)` is the decoded backend path only. It drops the scheme, authority and
query, so `s3://a/x` and `gs://b/x` share the key `x`, as do two addresses that
differ only in `versionId`. Do not use a key as an identity across roots or
versions; use `is_prefix_of` for routing decisions.

**Prefix matching is component- and segment-aligned.** `s3://bucket/foo`
covers itself and `s3://bucket/foo/bar`, but not `s3://bucket/foobar`.
`strip_prefix` and `replace_prefix` use the same native predicate, so their
answers agree with routing. A query-less prefix covers query-bearing addresses.
A query-bearing prefix pins one exact query: `s3://bucket/f?a=1` covers that
address and does not cover `s3://bucket/f?a=1&b=2`,
`s3://bucket/f?a=11`, or the query-less form.

The suffix from `strip_prefix` remains encoded. It is a path below the prefix,
or a `?query` when a query-less prefix covers a query-bearing address. For
example, `strip_prefix("s3://bucket/f?a=1", "s3://bucket/f")` returns `?a=1`.
Decode the result as a file name only when it is a path suffix.

Mind the operand order, which mirrors the native helpers rather than being
uniform: `is_prefix_of` takes the prefix first, while `strip_prefix` and
`replace_prefix` take the address first. Every operand is a `str`, so nothing
catches a transposition at the call site: `is_prefix_of` and `strip_prefix`
quietly return `False` and `None`, and `replace_prefix` raises `NoRouteError`
because the address it was handed does not sit under the prefix. Pass them by
keyword when the order is not obvious at the call site.

`replace_prefix` rebuilds the path with exactly one separator and carries the
address's own trailing slash and query. The trailing-slash spelling of either
prefix does not change the projected node.

**Encoding contract.** `relative_path` is decoded key data. `join_relative`
percent-encodes it with the same native escape set used by canonicalization: a
space becomes `%20`, non-ASCII becomes UTF-8 bytes, `?` becomes `%3F`, `%`
becomes `%25`, and `\` becomes `%5C`. `/` remains the segment separator. Do not
pre-quote the input; doing so encodes the `%` again.

Some backend keys cannot be represented as a canonical URI path. Dot-only
segments would resolve away, and repeated separators would collapse, so
`join_relative` refuses values such as `../x`, `a/../b`, and `a//b` with
`InvalidArgumentError` rather than returning an address for a different key.
An address it returns therefore keeps the decoded key and stays below the base.

`key` and `parent_and_name` decode path text. `strip_prefix` leaves its result
encoded:
`strip_prefix("s3://bucket/dir/foo%20bar.txt", "s3://bucket/dir/")` is
`foo%20bar.txt` while `key` of the same address is `dir/foo bar.txt`.

**Do not use `urllib.parse.urljoin` to build object addresses.** `urljoin`
performs RFC 3986 relative-reference resolution against its base. For `s3`,
`gs`, `azure`, and `omniverse` - absent from `urllib.parse.uses_relative` and
`uses_netloc` - it discards the base entirely and returns the bare relative
string. On the schemes it does handle it drops the base's last segment when the
base has no trailing slash, so `urljoin("file:///tmp/dir", "hello.txt")` is
`file:///tmp/hello.txt`. That is correct for hyperlinks and wrong for object
keys. `join_relative` treats the base as a container either way:
`s3://bucket/dir` and `s3://bucket/dir/` both join `file.txt` to
`s3://bucket/dir/file.txt`.

## Interactive authentication

Set the process capability when constructing the Stack, retain the owning
layer target passed to `Stack.connection(target, request)`, find the native
connection and its id, then drive the returned event stream. The target is a
layer name, not one of the connection's storage addresses. The strings shown
below are the complete `AuthEvent.kind` set:

```python
import time
import webbrowser

import ovstorage


async def authenticate(
    stack: ovstorage.LayerBase, *, target: str, display_name: str
) -> None:
    connections = await stack.list_connections()
    connection = next(c for c in connections if c.display_name == display_name)
    conn_id = connection.id

    stream = await stack.authenticate_connection(
        target, conn_id, auto_open_browser=False
    )
    try:
        async for event in stream:
            if event.kind == "OpenBrowser":
                if (
                    event.expires_at_unix_nanos is not None
                    and time.time_ns() >= event.expires_at_unix_nanos
                ):
                    raise RuntimeError("interactive authentication URL expired")
                assert event.url is not None
                webbrowser.open(event.url)
            elif event.kind == "DeviceCode":
                assert event.user_code is not None
                assert event.verification_url is not None
                print(f"Open {event.verification_url}")
                print(f"Enter code: {event.user_code}")
                # The layer polls the provider; keep consuming events as they arrive.
            elif event.kind == "Progress":
                print(event.message or "Authentication in progress")
            elif event.kind == "Succeeded":
                if event.oauth_access_token is not None:
                    credentials = {
                        "oauth": ovstorage.SecretValue.oauth_token(
                            event.oauth_access_token,
                            event.oauth_refresh_token,
                        )
                    }
                    await stack.update_connection_credentials(
                        target, conn_id, credentials
                    )
                return
            elif event.kind == "Failed":
                raise RuntimeError(f"{event.error_code}: {event.message}")
            elif event.kind == "Cancelled":
                return
    except ovstorage.Error as error:
        # A backend may raise while pulling instead of emitting "Failed".
        raise RuntimeError(f"authentication stream failed: {error}") from error
    finally:
        # This also abandons and cancels a flow if the host exits early.
        await stream.aclose()


composer = ovstorage.Stack(
    root="routes",
    interactive_auth_capability=ovstorage.InteractiveAuthCapability.BROWSER,
)
# Add the native layer named "test" and its connection before building
# the Stack.
built = await composer.build()
await authenticate(built, target="test", display_name="My connection")
```

This host opens the URL from each `OpenBrowser` event, so it passes
`auto_open_browser=False`. The event is emitted either way; setting the flag to
`True` permits the native layer to open the browser but does not guarantee that
it will. In that mode, render the emitted URL as a fallback while avoiding an
unconditional second `webbrowser.open` that could duplicate an automatic
launch. Check `expires_at_unix_nanos` before using an authentication URL. For a
device-code flow, display `user_code` and `verification_url`, then keep
consuming events as they arrive. The optional `interval_seconds` reports the
provider polling cadence used by the layer; it is not an instruction to delay
stream pulls. Await `stream.aclose()` to abandon a flow; dropping the stream
also requests cancellation. Authentication failures may arrive as `"Failed"`
events. A backend may instead return a stream-level error after startup;
pulling then raises a typed `ovstorage.Error` and cancels the stream.

### Session tokens for companion APIs

There is deliberately no token accessor on `Connection`. A general getter
would expose ambient cached credentials unrelated to the caller's action.
Instead, tokens reach the host only as `AuthEvent.oauth_access_token` and
`AuthEvent.oauth_refresh_token` on the terminal `"Succeeded"` event of an
interactive flow that the host itself drove.

Both properties are `None` unless the layer chose to return the optional
credential bundle represented natively by
`AuthEvent::Succeeded { credentials: Option<SecretBundle> }`. Delegated alias
flows scrub that bundle so credentials cannot be re-applied to an alias whose
backend mapping changed during the flow. When a bundle is returned, the host
must wrap it as the connection's `"oauth"` `SecretValue` and re-apply it with
`update_connection_credentials(target, connection_id, credentials)`, as in the
example above.

## Hand a built layer to other code

`LayerBase.export_handle()` mints a raw `OvStoragePlugin_LayerHandle`, the
`{state, vtable}` pair declared in `ovstorage_plugin.h`, for code outside this
binding: native code that drives the vtable directly, the C sources'
`ovstorage_import_handle`, or `LayerBase.import_handle(...)` in this or another
copy of the binding. Each call mints one owned reference to the layer. A
second consumer needs a second `export_handle()` call; the vtable has no clone
slot. For a built Stack, the reference also keeps the Stack's credential state
alive, so the handle stays usable after the Python `LayerBase` object is
gone.

### Check the plugin ABI first

The vtable of every exported handle carries `abi_version`, and an importer
accepts only the version it was built for. `ovstorage.plugin_abi_version()`
returns this binding's version as an `int`: the `OVSTORAGE_PLUGIN_ABI_VERSION`
of the `ovstorage_plugin.h` it was built from, and the value
`ovstorage_get_plugin_abi_version()` returns in the C sources. Compare it with the
consumer's version before handing a handle over. `LayerBase.import_handle(...)`
refuses a handle with a different version with `IncompatibleTypeError` and
releases it through its `drop` slot. A handle whose vtable is NULL or smaller
than this binding's `OvStoragePlugin_LayerVTableV1` is refused with
`InvalidArgumentError` or `IncompatibleTypeError` and is not released, because
its `drop` slot cannot be trusted.

### The two handle forms

`export_handle()` returns one of two Python objects. Both hold the same
heap-allocated `OvStoragePlugin_LayerHandle` struct.

| | `export_handle()` (int form) | `export_handle(capsule=True)` (capsule form) |
|---|---|---|
| Python value | `int`: the address of the struct | `PyCapsule` named `"ovstorage.LayerHandle"` |
| Who can consume it | Native code, `ovstorage_import_handle`, or `LayerBase.import_handle` | `LayerBase.import_handle` only |
| Consuming it | The consumer copies `{state, vtable}` out of the struct (`LayerBase.import_handle` then sets both fields to NULL); the struct stays allocated | `LayerBase.import_handle` takes the struct out of the capsule and frees it |
| Consuming it twice | `LayerBase.import_handle` raises `InvalidArgumentError` | `LayerBase.import_handle` raises `InvalidArgumentError` |
| Never consumed | The reference leaks | The capsule's destructor releases the reference through the vtable `drop` slot and frees the struct when the capsule is collected |
| Freeing the struct | The exporting Python code, after the consumer has taken the pair | The capsule or `import_handle`; nothing for the caller to do |

**The capsule form** is the leak-safe choice when the receiver is another
copy of this binding, because a capsule nobody imports still releases its
reference. The capsule's name is `"ovstorage.LayerHandle"`, and
`LayerBase.import_handle` raises `InvalidArgumentError` for a capsule with any
other name. The pointer stored in the capsule is private to the binding:
native code does not read it or take the handle out of it. Hand native code
the int form instead.

**The int form** is the one native code consumes. The receiver reads the
`OvStoragePlugin_LayerHandle` at the address and takes ownership of the
`{state, vtable}` pair. A native receiver must copy the pair and set both
fields of the struct to NULL before it does anything that can fail, as
`LayerBase.import_handle` does. Only then does a second import of the same
address fail with `InvalidArgumentError` instead of taking a reference twice.
This matters even when the receiver goes on to call `ovstorage_import_handle`:
that function takes the pair by value, and when it returns an error such as
`IncompatibleType` it has already dropped the handle, so a receiver that had
left the fields set would leave a dropped reference behind for the next
import. From then on the receiver owns one reference: it releases it
by calling `vtable->drop(state)` exactly once, after every call it started on
the handle has completed, or by passing the pair to `ovstorage_import_handle`,
which takes that obligation over. The struct at the address remains the
exporter's to free. Once the receiver has taken the pair, the Python code that
exported it frees the struct with `ovstorage.free_exported_handle(address)`,
which frees only the struct and never calls `drop`. Call it exactly once per
exported int, and only after the pair has been taken. An int that is never
consumed leaks its reference: if the hand-off fails before the receiver takes
the pair, import the int back with `LayerBase.import_handle(address)` and drop
the result, then free the struct. The name `ovstorage.ovstorage._free_exported_handle`
from 0.5.0-rc.2 and earlier is kept as an alias.

A Python helper that hands a Stack to native code wraps all of this, so its
callers never see the int:

```python
# built = await stack.build()
handle = built.export_handle()
try:
    native_consumer.take(handle)  # takes the {state, vtable} pair, or raises first
except BaseException:
    # Nothing took the pair, so this interpreter still owns the reference.
    ovstorage.LayerBase.import_handle(handle)
    raise
finally:
    ovstorage.free_exported_handle(handle)
```

A consumer that can fail after taking the pair must release the pair itself
(`vtable->drop(state)` or `ovstorage_import_handle`), not report the failure
in a way that sends the helper down the re-import path. The re-import is safe
only because the receiver set the struct's fields to NULL when it took the pair
(see above): a second import of the same int then raises
`InvalidArgumentError` instead of taking the reference twice.

### Lifetime and threads

The producer is this interpreter, together with any event loop the Stack
captured at `Stack.build(...)` for its Python Layers. It must outlive every
handle it exported and everything derived from one, such as open streams. Do
not let the interpreter finalize while a native consumer still holds a
handle. Unloading the producer while a handle is live is undefined behavior.
Debug builds of the binding emit a `RuntimeWarning` when an exported handle is
still live as the interpreter finalizes.

The consumer may call vtable slots from any thread, concurrently. Operations
on Python Layers run on the loop the Stack captured, not on the calling
thread, so a Stack that native threads will drive should be built with
`loop=` set to an [`OwnedLoop`](#what-you-import)'s loop that stays running
for the life of the handle. Once that loop stops, calls fail with
`NotConfiguredError` rather than hanging.

A consumer that drives the vtable directly also follows the plugin ABI's
ownership rules for the values it passes and receives: every buffer a request
owns is allocated on the ABI heap, and a slot takes ownership of the request it
is handed. The
[allocator contract](../plugin-development/README.md#allocator-contract)
states the rule.

## Type marshaling

The binding is deliberately thin; type marshaling is the bulk of the binding's
code.

- **Address values.** Python accepts strings and lets Rust `address::parse`
  validate them at the boundary. `ovstorage.address` exposes that same parse
  step, plus the composition and prefix helpers, as free functions over `str`.
- **`ObjectInfo`.** Mirrors the Rust struct. Python `Info` materializes into
  attributes and `dict[str, str]`.
- **`LocalDelegate`.** Wraps a Rust `LocalDelegate`. Python
  `LocalDelegate.__fspath__` returns the path. The path is leased: it remains
  valid while the delegate or its context manager is alive. If callers need a
  durable caller-owned path, copy from `delegate.path` before leaving the
  context. Both `with delegate:` and `delegate.close()` drop the lease
  synchronously and idempotently, so synchronous host cleanup needs no asyncio
  loop:

  ```python
  delegate = asyncio.run(stack.materialize(address))
  try:
      consume_local_path(os.fspath(delegate))
  finally:
      delegate.close()
  ```

  `close()` is also the direct cleanup method inside async code because lease
  release performs no asynchronous work; it is synchronous, so write
  `delegate.close()` rather than awaiting it.
  `async with delegate:` is available when an async context-manager shape is
  convenient.
- **List results.** `list_stream` yields `Info` instances one at a time as
  the backend produces them; `list` and `list_versions` collect them into a
  `Listing` whose `truncated` flag reports when `max_results` stopped the
  collection before the stream ended. There is no continuation token: a
  backend that pages natively follows its own tokens inside the stream.
- **Builder types.** `ConfigValue`, `SecretValue`, and `ConnectionRequest`
  are mutable Python objects. A `ConnectionRequest` is consume-on-use; the
  Rust side stores it in a `Mutex<Option<...>>` so a double-submit raises
  `ovstorage.Error` ("ConnectionRequest already consumed") rather than
  crashing.
- **Compatibility exports.** `AliasRequest` and `SecretBundle` can be constructed,
  but no Python operation accepts them. `authenticate_connection()` returns
  an `AsyncAuthEventStream` that yields usable `AuthEvent` values.

Options marshaling is field-for-field with the plugin ABI. The binding must
not reinterpret absent metadata fields as wildcard strings or sentinel
numbers: an omitted ETag / version / versioned address / size / mtime remains
`None`.
Object deletion uses `delete(address, if_match=None)`. Directory operations are
separate: `create_directory(address)` and `delete_directory(address)` expose
the corresponding native layer slots rather than overloading object deletion.

## Threat model

The binding inherits the Rust library's redaction guarantee: every error that
crosses the binding boundary has already been redacted at the plugin
error-mapping layer; the binding doesn't add its own logging or tracing that
could leak token material. Tracing is configured via the underlying library -
applications that want OTLP / stdout-JSON spans set the env vars or call the
library's `init_tracing` once at startup.

**Plugin loading happens in the host process.** A malicious plugin loaded by
a Python application has the same privileges the application has - there is no
sandbox at the C ABI. This is by design: in-process plugins are documented as
trusted code. Operators who need plugin isolation deploy a per-host broker
over UDS and route the relevant prefix through `broker-client`.

## Conformance posture

- **abi3 wheel compatibility (target).** One `abi3-py310` wheel imports and
  runs against Python 3.10, 3.11, 3.12, 3.13, and 3.14 on every supported
  platform.
- **Read return shape.** Built Stack `read` and `read_bytes` return
  `(bytes, Info)`; `read_stream` returns `(AsyncReadStream, Info)` for chunked
  reads. All three accept an optional `max_bytes` bound. Large or random-access
  reads needing a stable local path use `materialize`; declaration-form `read`
  overrides may produce bounded async byte streams behind the adapter.
- **Async operational surface.** The built stack exposes async `stat`, `read`,
  `read_bytes`, `read_stream`, `write`, `write_stream`, `delete`, `copy`, `rename`,
  `update_metadata`, `check_access`, `materialize`, `list`, `list_stream`,
  `list_versions`, `get_latest_version`, `create_directory`, `delete_directory`,
  `probe`, `watch_directory`, `add_connection`, `replace_connection`,
  `remove_connection`, `update_connection_attributes`, `update_connection_credentials`,
  `list_connections`, `list_address_roots`, `watch_connections`, and
  `watch_address_roots`, all also available on imported handles, plus
  `set_credential` and `refresh_credentials` on its Stack owner (imported
  handles raise `NotConfiguredError` for those two).
- **Stack snapshots.** `list_connections()` and `list_address_roots()` return
  one-shot lists, and `root_info_for(address)` returns the one `AddressRoot`
  that serves an address. `watch_connections()` and `watch_address_roots()` return
  closeable async iterators of complete `list[Connection]` and
  `list[AddressRoot]` snapshots, respectively, with the initial snapshot first.
  Await `aclose()` to signal teardown; dropping the iterator also cancels its
  producer and native subscription.
- **Type stubs.** `.pyi` stubs ship in the wheel; `mypy --strict` and
  `pyright` against a sample program using every public API method type-check
  clean. Drift between the stub and the PyO3 runtime is caught by
  `tests/test_stub_drift.py`, which runs `mypy.stubtest` against the
  installed module.

## See also

- [`library-cpp`](../library-cpp/README.md) - the C ABI + C++ wrapper,
  group-cancel.
- [`library-rust`](../library-rust/README.md) - the underlying Rust layer
  model, retry policy, and etag/version-address model.
- [`GLOSSARY`](../GLOSSARY.md#error-model) - error model and category prefix
  list.
