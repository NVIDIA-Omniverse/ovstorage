<!--
SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0
-->

# Persona: Rust application using `ovstorage`

Rust callers compose an immutable `ovstorage::Stack` and drive it through the
async `Layer` interface. A Stack is a graph of three Layer shapes:

- backend Layers serve one or more address roots;
- wrapper Layers have one `inner` child and add policy or behavior;
- router Layers select one of several children.

Application code should not add a second dispatcher around `Stack`;
composition, canonicalization, and dispatch already live at the Layer boundary.

## Add the crate

```toml
[dependencies]
ovstorage = "0.5"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
url = "2"
```

Workspace users can use `ovstorage = { path = "ovstorage-core/ovstorage" }`.

Retry and redirect following are opt-in wrapper Layers: a Stack that does not
declare a `retry` Layer and a `redirect_follower` Layer has neither behavior.
`file` is a built-in kind, so `register_default_layer_factories` gives you a
`file` backend without a plugin build. Resolved credentials are cached in
memory only; the crate exposes no credential-cache persistence seam.

## Compose a Stack

`StackBuilder` is explicit and one-shot: register the factory for every kind,
declare named Layer instances, attach connections, choose a root, then call
`build().await`. The built Stack is immutable and implements `Layer`.

The plugin-free factory is available through
`ovstorage::layers::register_default_layer_factories`: it registers exactly
the `file` backend, which is built in. Everything else, including every
wrapper, must be declared.
Routers and public wrappers come from ABI-v2 plugins loaded
with `load_layer_plugin` or `load_layer_plugins_from_dir`; register each
returned `LoadedLayerFactory` on the builder according to its variant.

```rust
use ovstorage::{LayerSpec, Stack};

let builder = ovstorage::layers::register_default_layer_factories(
    Stack::builder("files"),
)
.layer(LayerSpec::backend(
    "files",
    ovstorage::layers::FILE_BACKEND_KIND,
));

// Add a LayerConnectionRequest targeting "files", then build:
// let stack = builder.connection(connection).build().await?;
```

Connections carry backend config and credentials separately from graph shape.
Use `Stack::builder(root).product_identity(Some("Kit".into()),
Some("107.1".into()))` to declare the application identity before building.
The declaration reaches configured and runtime connections, probes and supported
anonymous fallback clients; see [Product identity](../configuration.md#product-identity).

Use `Stack::builder(root).persistence_id("<component-id>")` to give each Stack
a durable credential-key discriminator. It propagates to configured and runtime
connections and probes only for backend kinds whose config schema declares
`persistence_id`. An explicit per-connection value, including `""`, blocks
stack-level injection. `StackBuilder::connection_config_defaults` applies
only to kinds whose registered backend factory declares every default key.
For those kinds, a default `persistence_id`, including an empty string, takes
precedence over the stack-level value. Kinds exposed solely by attached
handles receive no host defaults, so they can still receive the stack-level
value.

When a Stack is attached inside another Stack, eligible connection and probe
requests that lack `persistence_id` inherit the outer Stack's value first.
The attached Stack preserves that key, so its own stack-level value does not
replace the outer value. To retain distinct component IDs, leave the outer
Stack's value unset or supply the intended per-connection value explicitly.
This applies to requests traversing the outer Stack; it does not change
connections already created in an inner Stack or requests sent directly to it.

If an inner Stack supplies `persistence_id` through
`connection_config_defaults`, it rejects connections and probes carrying
an outer-injected or explicit value with `InvalidArgument`, even if the
values match or are empty. To use the inner default, leave the outer value
unset and omit the per-connection key.

For connections that inherit it, adding or changing the stack-level value
changes the stored credential key and requires signing in again.

An explicit per-connection `persistence_id` and a host default for that key
are mutually exclusive:
using both rejects the connection with `InvalidArgument`, even if their
values match or are empty. This check applies even when the backend kind
is ineligible for the default.

An empty stack-level value means unset. `StackBuilder::persistence_id` accepts
the string without validation; `build()` applies the shared
`validate_persistence_id` rule and rejects surrounding whitespace with
`InvalidArgument` rather than trimming it.

For deployment configuration, prefer the shared `[ovstorage]` TOML schema in
[`../configuration.md`](../configuration.md). `StackConfig` parses that schema
and `stack_config_to_spec` resolves named kinds against loaded factories.
TOML has no stack-level `persistence_id` setting; configured stacks set it
per connection in each `[ovstorage.connections.config]` table.

## Load plugins

Storage plugins are ABI-v2 Layer plugins. Rust hosts initialize the process
auth substrate, load only trusted cdylibs, and register their advertised
factories before building:

```rust
use ovstorage::{LoadedLayerFactory, Stack};

ovstorage::init_auth_substrate(None)?;
let factories = unsafe {
    ovstorage::load_layer_plugin("./plugins/libovstorage_plugin_http.so", false)?
};

let mut builder = Stack::builder("root");
for factory in factories {
    builder = match factory {
        LoadedLayerFactory::Backend(f) => builder.backend_factory(f),
        LoadedLayerFactory::Wrapper(f) => builder.wrapper_factory(f),
        LoadedLayerFactory::Router(f) => builder.router_factory(f),
    };
}
```

Plugin loading is unsafe because opening a shared library runs platform loader
hooks. The host permanently pins a successfully loaded plugin for process
lifetime. `test_only` manifests are rejected unless the load call explicitly
sets `allow_test_plugins = true`.

### Reading access tokens

The host that owns a stack can read the access tokens its connections hold, to hand one to a component that talks to the same realm without a second sign-in. Create the auth substrate with `ovstorage::init_auth_substrate_with_authority` instead of `init_auth_substrate`; it returns `Ok(Some(CredentialAuthority))` from the call that creates the substrate and `Ok(None)` whenever one already exists, so at most one authority exists per process.

```rust
use ovstorage::{CredentialAuthority, TokenSelector};

let authority: CredentialAuthority = ovstorage::init_auth_substrate_with_authority(None)?
    .expect("this process creates the substrate");
// ... load plugins, build `stack: Arc<Stack>` ...
let token = authority
    .token_for(&*stack, &TokenSelector {
        realm: Some("nucleus:server.example.com".into()),
        ..Default::default()
    }, None)
    .await?;
let mut changes = authority.watch_tokens(stack.clone(), None).await?;
```

`token_for` selects a connection by `owning_target` and `connection_id` or by realm and answers `AuthRequired`, `Unsupported`, `NotFound`, or `Conflict` (`AmbiguousRealm`) as the C API does. `watch_tokens` yields `TokenChanged` events (`Rotated` or `Revoked`, with a per-connection `generation`) and carries no token bytes. `Layer::current_access_token` is the layer-level read the authority drives; `Connection::realm` holds each connection's normalized realm (`ovstorage::normalize_realm`). The Python binding exposes none of this.

### Co-tenants and isolation

Components loading plugins in one process share one auth substrate and one
keyring namespace. Distinct stack-level `persistence_id` values separate durable
credential keys for these in-process co-tenants: isolation lives in the key,
and this is credential hygiene, not a security boundary. A real trust boundary
requires process separation. The
[ovstorage broker](../plugin-storage/plugin-broker.md) provides a process
boundary, but is **not recommended for new deployments**. There is no
recommended broker-based path for new deployments. Existing deployments can
use the [broker operator guide](../broker-operator/README.md).

## Layer operations

`Layer` is the authoritative typed interface. Every async operation accepts a
`Request<T>` plus an optional `CancellationToken`. The request's `Extensions`
bag carries request facts such as principal identity; it is not an instruction
channel.

The operational groups are:

- object I/O: `stat`, `read`, `write`, `write_stream`, `delete`, `copy`,
  `rename`, `materialize`, metadata and directory operations;
- enumeration and change notification: `list_stream`, `list_versions`,
  `get_latest_version`, `watch_directory`;
- introspection: `root_info_for`, `list_kinds`, `list_address_roots`. On a
  `Stack`, `root_info_for_address` takes the address as a string and reads it
  as written, and `root_info_for_cached` / `root_info_for_address_cached` answer
  from memory or decline (`None`), in which case the asynchronous lookup has
  the answer. A root with services always declines there: its stamp takes
  the connection listing, which only the asynchronous lookup reads;
- connection lifecycle: add, remove, update, list, and authenticate.

Wrappers return `inner_layer()` and inherit delegation defaults for operations
they do not intercept. Backends and routers implement the slots they support;
unsupported optional behavior returns `ErrorCode::Unsupported`.

### Ergonomic calls

`ovstorage::ext::LayerExt` provides URL-plus-options helpers over any Layer,
including `Stack`: `read_bytes`, `read_stream`, `list_stream`, `list_collect`
(the intentionally retained buffered convenience; it collects with a bound and
reports `truncated` rather than passing a prefix off as the whole listing), and ergonomic
forms of stat/write/delete/copy/rename/materialize.

```rust
use ovstorage::ext::LayerExt as _;
use ovstorage::{ReadOptions, Url};

let address = Url::parse("file:///data/scene.usd")?;
let (bytes, info) = stack.read_bytes(address, ReadOptions::default(), None).await?;
```

Some helper names intentionally overlap typed `Layer` methods. Where both
traits are in scope, use UFCS (`LayerExt::stat(...)` or `Layer::stat(...)`) to
select the intended form.

### Metadata cost knobs and versioned addresses

Set `StatOptions::fields` or `ListOptions::fields` to the metadata your caller reads, for example `InfoFields::SIZE | InfoFields::ETAG`. The default is `InfoFields::empty()` (a plain request). Use `InfoFields::all()` to request the union of all named fields. Backends may also return fields they have on hand. For a one-level listing, the root's `list_entry_fields` declares the fields covered for every file. If another requested field is absent, name it in a stat. A successful stat resolves every field you name. If a stat names `CHECKSUMS`, including through `InfoFields::all()`, an empty checksum set means the object has no digest. The stat returns an error when access to a required digest is denied.

With `versioned_address` set, a
versioning backend returns the pinned address for every object it versions;
an absent `versioned_address` under the flag means the backend does not
version this object.

Set `StatOptions::versioned_address` or `ListOptions::versioned_address` to
ask, and read `ObjectInfo::versioned_address: Option<Url>`: the backend's own
pin spelling for the version the `ObjectInfo` describes (S3 `?versionId=`,
Azure `?versionid=`, GCS `?generation=`, Hugging Face `?revision=`, Nucleus
`?<branch>&<checkpoint>`, the Omniverse Storage Service's `resource_address`
verbatim), projected into your namespace like every other address.
`list_versions` and `get_latest_version` return it equal to `address`;
directory entries carry `None`. A pin is not an identity: a read at it serves
these bytes for as long as the backend retains the version, a mutation
through it is refused with `InvalidArgument`, and it grants nothing the
unpinned address does not.

A `write` or `copy` result may carry, in `WriteResult::info`, the pin of the
version that operation created; the S3, Azure and GCS backends fill it.
`None` there means only that the result supplies no known pin. It does not
establish that the object is unversioned or that versioning is off, and a
later `stat` reports the version current at that time, which another writer
may have created.

## Address and routing contract

Addresses are hierarchical RFC 3986 URLs. Relative references resolve per
RFC 3986 §5.2 unchanged, with no pin-specific case and no per-backend
exception: under §5.2.2, a reference with a non-empty path drops the base's
query, a reference with an explicit query replaces it, and a reference with
an empty path and no query (including `""` and a fragment-only reference
such as `"#mesh"`) keeps the base's query only if the reference also has no
scheme and no authority. A network-path reference (`//other.example`) takes
its own query, not the base's. A child reference with a non-empty path
writes a version pin such as `?versionId=`, `?revision=` or `?&3` itself
when it wants one, and pinning a set of reads is done in the stack rather
than by address resolution.

References resolve by the same rule: `%2F` in the base or reference path is a separator, unreserved escapes decode (`%2e` is a dot, `%43` is `C`), and dot segments are removed the way a browser does, so `%2e/../asset` against `s3://bucket/scenes/` resolves to `s3://bucket/asset`, the node the absolute address `s3://bucket/scenes/%2e/../asset` names. A reference is refused with `InvalidArgument` exactly where the absolute address it spells is: `../../c.usd` against `s3://bucket/a/b.usd` climbs above the root, as `/%43:/../asset` against `file:///C:/work/` climbs above the drive. Resolution never adds an authority: `%2Fevil/y` against `broker:/x` resolves to `broker:/evil/y`.

ovstorage canonicalizes every address on entry (`address::parse` and `Stack`
entry), so callers do not canonicalize addresses themselves, and callers
compare addresses ovstorage returned (`ObjectInfo.address`,
`ObjectInfo.versioned_address`, `RootInfo.address_root`) rather than ones
they computed. Build addresses from strings with `address::parse`: it reads the path as written. A `Url` from `Url::parse` handed straight to `Stack` has already lost its spelling, because the parser resolves literal dot segments itself, spending a `..` on a whole segment before a `%2F` in it can separate and discarding a `..` above the root: `Url::parse("s3://b/a/b%2Fc/../d")` is already `s3://b/a/d`, where `address::parse` gives `s3://b/a/b/d`, and `Url::parse("s3://b/a/../../x")` is already `s3://b/x`, which `address::parse` refuses. `Stack` canonicalizes what it is handed, so a `Url` that `address::parse` returned re-enters unchanged. Canonicalization is RFC 3986 normalization plus a coarser
equivalence, departing from RFC 3986 in one deliberate place: `%2F` in a path is a separator, so `a%2F..%2Fb` names `b` where RFC 3986 keeps one opaque segment:

- **Additional equivalences:** scheme and host are lowercased (a non-ASCII
  host is IDN-punycoded for `http`, `https`, `ws`, `wss`, `ftp` and `file`,
  and percent-encoded for every other scheme), default ports are stripped,
  an empty path under an authority gains `/`, and the fragment is dropped;
  in the path, percent-escapes are decoded (on `http` and `https`, only unreserved escapes and `%2F` decode, and every other escape such as `%2B` stays escaped with uppercase hex, because the origin may give the two spellings different meanings), runs of `/` collapse to one
  (`a//b` → `a/b`), `%2F` is treated as a segment separator (`a%2Fb` →
  `a/b`), dot segments are resolved the way a browser resolves them, after `%2F` and `%2e` decode (an empty segment is a segment, so `a//../b` → `a/b`, `a%2F..%2Fb` → `b` and `s3://b/a/b/%2e%2e/c/%2e/d` → `s3://b/a/c/d`), and the decoded
  bytes are re-encoded once. The trailing
  slash is never added or removed (`x` and `x/` name one node for host-side
  routing, authorization, caching and alias projection, while preserving the
  caller's spelling for the backend).
- **Refused inputs (`InvalidArgument`):** an opaque URL (such as `mailto:user@example.com`); an address whose dot segments climb above its root once `%2F` is decoded to a separator, however it is spelled (`s3://b/a/../../x`, `s3://b/a%2F..%2F..%2Fx`, and on `file:` a `..` above a leading drive letter such as `file:///C:/../x`); and an authority-less path whose dot-segment removal, read the way a URL parser reads it (`%2F` opaque), leaves a leading `//` that parser would take for a host (`file:/work/..//srv/x`). Every other dot segment normalizes rather than being refused. A named `file:` host must also survive parsing and RFC normalization: `file://srv/C:/x` and `file://srv/%43:/x` are refused rather than selecting a local drive.

For non-special hosts, userinfo and queries, escapes normalize per RFC 3986 §6.2.2: unreserved octets (`ALPHA / DIGIT / "-" / "." / "_" / "~"`) decode and remaining escape hex digits uppercase. Userinfo and query letter case, query parameter order, reserved escapes and literal `+` are preserved; `%41lice@` becomes `Alice@`, and `?revision=%41` becomes `?revision=A`. Special-scheme hosts (such as `https:`) use WHATWG domain parsing; raw addresses whose reserved host escapes would be decoded, such as `https://a%2Bb.example/x`, are refused. Malformed percent-escapes in these components are refused with `InvalidArgument`, including `s3://%6%32ucket/key` and `s3://%6%31/key`, so another canonicalization cannot decode a newly manufactured host escape.

The shared test vectors for reference resolution, canonicalization and refused
inputs ship at `test-vectors/addresses.json` in the repository and the release
archive.

The Stack boundary canonicalizes every address-bearing request before the root
Layer sees it. Routers match canonical address roots; aliases and caches can
therefore use canonical URLs as stable keys. Result addresses remain
caller-facing unless an operation's contract explicitly returns another
address.

`RootInfo.capabilities` advertises optional behavior for a route — metadata
patching, directory watches, versioning, conditional writes, server-side copy
and rename. The bits are **hints, and the two answers are not symmetric**:
`false` is actionable (the operation is known to be unavailable, so skip it or
grey it out in a UI), while `true` means only "not known to be impossible."
An advertised operation can still return `Unsupported` — the deployment behind
a protocol may not implement it, a policy Layer may intercept the slot, or the
specific arguments may fall outside what the backend supports. Check
capabilities to avoid round-trips that cannot succeed; still handle
`Unsupported` from the ones you attempt.

For `copy` and `rename` the bits separate three questions. `supports_copy` /
`supports_rename` answer **availability** — whether the operation can be
attempted at all — and are what you want when deciding whether to offer the
action. `supports_server_side_copy` / `supports_server_side_rename` answer
**mechanism**: the backend moves the bytes itself, so there is no egress
through this process and native metadata and checksums survive. Reach for the
mechanism bits only when optimizing; a stack configured with the
`copy_rename_fallback` Layer serves `copy` and `rename` even where the backend
offers neither, by reading the source and writing the destination (and deleting
the source, for `rename`), carrying your `if_source` and `if_dest`
preconditions onto both halves. It carries source user metadata when the
destination kind advertises `supports_user_metadata`, after filtering reserved
host/provenance keys, but does not preserve other backend-native metadata or
checksums. An emulated conditional copy validates `if_source` at read time
only, so a concurrent source change can occur before the destination commits;
that path is not source-atomic like a native conditional copy. With
`[ovstorage.content_cache]` set, an emulated `rename` from a cache-eligible
source pins itself to a freshly fetched source etag and can return
`Unsupported`, `PreconditionFailed`, or `CommitAmbiguous` where it otherwise
would not; see
[Content cache](../configuration.md#content-cache-usd-content-cache) for the
routing, retry budget, and outcomes.

`supports_server_side_*` and `supports_atomic_rename` describe what the backend
does when it handles the operation itself. Whether any particular call takes
that path is decided per request — a backend can rename most objects
server-side and decline the one carrying a precondition it cannot express — so
those bits are not lowered when a `copy_rename_fallback` Layer is composed, and
a successful call may still have been emulated. The Layer emits a `tracing`
event each time it emulates; watch that if you need to know whether a given
transfer stayed on the server or a given rename was atomic.

## Errors, cancellation, and streaming

All operations return the closed `ovstorage::ErrorCode` taxonomy. Retry is a
wrapper policy, not implicit behavior of `Stack`; include a `retry` Layer when
the deployment wants it. Cancellation is cooperative through
`tokio_util::sync::CancellationToken`.

For `list_stream`, the retry Layer budgets stream opening and first-item
establishment separately. Both phases use `max_attempts`, with the initially
opened stream counting as the first attempt of the second phase; at most
`2 * max_attempts - 1` inner stream opens occur. The first-item phase starts
only when the consumer polls, and no retry occurs after an item is delivered.

A host that wraps these async operations in a blocking call asks
`ovstorage::is_runtime_thread()` before it blocks, and fails the call instead of
waiting when the answer is `true`. It is `true` on the threads ovstorage starts
to drive exported Layers and plugin slots, bridge plugin streams, fan out
watches and commit authentication, and on any thread while a plugin's call into
the host is in progress: a slot completion, a host callback such as a log
record or a secret-store lookup, a pull or release of a stream the host handed
out, or a `list_kinds` or `invalidate_cached_metadata_subtree` call on a Layer
the host exported. When it returns `false`, the calling thread is not one
ovstorage needs to deliver a completion. The marker does not cover executors
the host owns: an async runtime worker or event-loop thread of the host answers
`false`, yet blocking it still stalls an operation that needs work on that
executor, such as a host Layer, a credential provider or a waker the host's
runtime has to poll. Do not block a thread of any executor the operation
depends on. It is a thread-local read, cheap enough to call before every wait.

On Unix, every thread ovstorage starts, including the OTLP exporter threads behind `init_tracing`, and every thread those threads start, blocks `SIGHUP`, `SIGINT`, `SIGQUIT`, `SIGTERM`, `SIGUSR1`, `SIGUSR2`, `SIGALRM` and `SIGWINCH`, so the kernel delivers a process-directed signal (Ctrl-C, a supervisor's termination request) to one of the host's own threads. A signal sent to one particular ovstorage thread stays pending there. Synchronous fault signals, the profiling timers and real-time signals are not blocked. Windows has no per-thread signal mask and needs none: console control handlers run on a thread the system creates for each event.

Use `LayerExt::read_stream` for bounded-memory reads. `read_bytes` buffers and
enforces `ReadOptions.max_bytes`. `Body::Stream` stays streaming through the
Layer and plugin seams and is not replayable by retry wrappers after
consumption.

## Built-in composition

The common direct-mode chain is:

```text
alias -> copy_rename_fallback -> redirect_follower -> retry -> router -> backends
```

Byte and metadata caches are optional wrappers and belong where the deployment
wants their semantics. The exact graph is configuration, not a hidden default.
See [configuration](../configuration.md) for a complete TOML example.

Concurrent successful `watch_directory` calls are independent logical
subscriptions: each sees all eligible events from the point it returns. On a
competing-consumer backend (where each notification is delivered to exactly one
reader), the backend self-coalesces overlapping subscriptions on one connection
via the SDK `WatchCoalescer` so every subscriber still receives every event. A
subscription always starts from "now": the backend owns reconnection, holding
any reconnect token privately, and emits `Lapsed` when continuity could not be
kept so the caller relists.

There is no `read_raw` operation. A `read` returns whatever the backend
produces — including a `ReadResult::Redirect` — unless a `redirect_follower`
wrapper above the backend resolves it first. To get the raw, unfollowed
redirect (for example, to hand a pre-signed URL straight to a caller), compose
the Stack without a `redirect_follower` on that path, or configure the wrapper
with `follow_reads = false`; the backend `Redirect` then surfaces to the caller
unchanged. This is how the REST gateway runs — `follow_reads = false`,
surfacing redirects as HTTP 307. One exception: a redirect whose credential
authorizes more than the redirected request is followed locally and returned as
a `Stream` even under `follow_reads = false`, because that credential may not
cross the host boundary. What decides that is the minting backend's own
declaration of what its credential authorizes — an account-scoped signature and
an object-scoped one are indistinguishable on the wire, so it cannot be
inferred from the redirect. A host that means to disclose such redirects
anyway sets `disclose_redirect_credentials` on the layer, which defaults to
refusing.

An address no root covers answers `NoRoute`: no configured route matches the
address and no anonymous fallback is granted for its scheme. A library host
that wants public `s3://`, `gs://` or `azure://` addresses no connection serves
to be readable anyway grants the fallback per scheme by setting
`anonymous_fallback = ["s3"]` on that backend layer directly, as it sets
`disclose_redirect_credentials`; the broker and REST gateway stamp the key from
their own top-level setting instead. The same key with `["http", "https"]` on
the `http` layer makes an unrouted public `http://` or `https://` URL readable
the same way, fetched from its own origin with no credential and no redirect
followed; only a library host can grant it. A granted read attaches no
credential of any kind, every mutation through it answers `Unsupported`, and the layer
publishes one hidden `s3:///` root (`gs:///`, `azure:///`) that
`list_address_roots` reports with `visible: false` and `ovstorage doctor`
shows. See [configuration](../configuration.md) for the key, its bounds and
what a fallback refuses.

## Related references

- [Rust caller routing notes](AGENTS.md)
- [Configuration](../configuration.md)
- [Storage plugin behavior](../plugin-storage/README.md)
- [Plugin development](../plugin-development/README.md)
- [Glossary](../GLOSSARY.md)
