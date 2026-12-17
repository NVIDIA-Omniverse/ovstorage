# Storage plugin guide

> "I'm implementing or reviewing an ovstorage storage Layer."

Start with [CONFORMANCE.md](CONFORMANCE.md). It is the method-level behavioral
contract. Use [plugin-development](../plugin-development/README.md) for the ABI,
type vocabulary, ownership, build, and loading rules.

## Architecture

A storage plugin is an ABI-v2 Layer plugin — "v2" is the plugin ABI *family*,
whose version number is 30 in the current source tree and 15 in ovstorage
0.2.1, with a family floor of 5. It is unrelated to the ovstorage package
version.

It implements:

- `BackendFactory`, whose synchronous `descriptor` identifies the kind and whose
  asynchronous `create_backend` constructs a configured `LayerHandle`;
- `Layer`, the uniform operational surface for object I/O, connection lifecycle,
  and root/kind/connection introspection;
- `ovstorage_layer_plugin!(backend, Constructor)` to emit the manifest and init
  symbols for a Rust cdylib.

Object and connection operations take a typed `Request<T>` envelope plus an
optional cancellation token. `Request::extensions` carries host facts such as
the caller principal. It is not a policy instruction channel.

The host builds a `Stack` from backends, wrappers, and a router. Storage plugins
do not implement cross-backend routing, aliases, retries, caches, redirect
execution, or copy/rename fallback unless the plugin itself is a wrapper/router
kind dedicated to that responsibility. A connection-owning backend still
selects its own provider client through an internal `RouteTable`.

## Descriptor and runtime state

`LayerKindDescriptor` contains kind-wide facts:

- `kind`, `layer_type`, display name, description, and icon;
- configuration and credential schemas;
- supported credential methods;
- `accepts_connections`.

It must not contain connection- or URL-specific capabilities. A Layer returns
those through `root_info_for` and `list_address_roots`. `RootInfo.capabilities`
is the effective capability set for that root and must remain truthful for the
connection lifetime.

`LayerConfig` is the Stack-entry configuration supplied to the factory. Runtime
connections are managed through the Layer connection slots:
`add_connection`, `remove_connection`, `authenticate_connection`,
`update_connection_credentials`, and `list_connections`.

For the implementation pattern behind these types and slots, see
[Connection plumbing](connection-plumbing.md).

## Object operations

The backend Layer implements the supported subset of:

- `stat`, `read`, `write`, `write_stream`, `write_redirect`, and
  `continue_write`;
- `delete`, `copy`, `rename`, `list`, `list_versions`, and
  `get_latest_version`;
- `create_directory`, `delete_directory`, `update_metadata`, and
  `check_access`;
- `watch_directory`.

Unimplemented optional slots return `Unsupported`. Advertise the corresponding
capability only when the implementation honors the complete contract in
[CONFORMANCE.md](CONFORMANCE.md).

That list is exhaustive for a backend Layer. The vtable carries one further
object slot, `materialize`, which a backend leaves at its trait default: local
availability is produced by the host wrapper Layers composed above the backend
— the redirect follower stages a `read` into a local file, and the byte cache
serves and pins under a lease one it already holds, delegating downward on a
miss — so it is a property of the composed Stack rather than of a backend, and
there is no capability bit for it. [OWNERSHIP.md](OWNERSHIP.md) is the registry
of which Layer owns which concern.

## Streaming

Large reads return `ReadResult::Stream`; streaming writes consume
`Body::Stream`. Do not drain either side into one object-sized buffer. Plugins
with a streaming seam add `tests/streaming_invariant.rs` using
`ovstorage_plugin_test::streaming::assert_streaming_invariants`.

### Bridging to an async SDK

`BodyStream` is a **synchronous `Iterator<Item = Result<Vec<u8>>>`**, not a
`futures::Stream`. `next_chunk()` can block, including across the plugin ABI.
Do not call it on an async executor worker. Move it to a dedicated OS thread
and feed the async client through a bounded channel. `spawn_blocking` retains
Tokio runtime context: an upstream synchronous host callback that calls
`Handle::block_on` can panic there. `std::thread` severs that context:

<!-- body-pump:start -->
```rust
use ovstorage_plugin::{BodyStream, Error, ErrorCode, Result};
use tokio::sync::{mpsc, oneshot};

type PumpOutput = (mpsc::Receiver<Result<Vec<u8>>>, oneshot::Receiver<()>);

fn pump_body(body: BodyStream) -> Result<PumpOutput> {
    let (tx, rx) = mpsc::channel(2);
    let (done, pump) = oneshot::channel();
    std::thread::Builder::new()
        .name("upload-body-pump".into())
        .spawn(move || {
            let mut body = body;
            while !tx.is_closed() {
                let Some(chunk) = body.next_chunk() else {
                    break;
                };
                let failed = chunk.is_err();
                if tx.blocking_send(chunk).is_err() || failed {
                    break;
                }
            }
            let _ = done.send(());
        })
        .map_err(|err| {
            Error::new(
                ErrorCode::Internal,
                format!("body pump spawn failed: {err}"),
            )
        })?;
    Ok((rx, pump))
}
```
<!-- body-pump:end -->

Wrap the receiver for the SDK's async stream (for example, with
`tokio_stream::wrappers::ReceiverStream`). Preserve each chunk's error rather
than treating it as EOF. After consuming the stream, await `pump`; map a
closed completion channel to `Internal` instead of reporting a successful
truncated upload if the producer panics.
Drop the receiver on cancellation or SDK failure so a backpressured pump exits.
The iterator's producer must itself honor cancellation/deadlines: the OS
thread cannot be interrupted while stuck inside `next_chunk()`.
The queue bounds **chunk count**, not bytes; producers must bound chunk size
as well. Do not collect the receiver into a whole-object buffer.

This pump and its error/drop tests compile in
`ovstorage-core/examples/plugin-rust/tests/docs.rs`; that test also pins the
snippet to the compiled implementation. Downloads use the separate async
`ReadStream` type in `ReadResult::Stream`; an async client can feed that stream
directly without the upload iterator pump.

`ReadResult::LocalDelegate` is valid only for a leased path local to the current
host. A broker converts it to bytes/streaming at the service boundary. Redirect
results carry short-lived scoped requests for the host redirect Layer to
execute.

## Addresses and versions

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
entry), so callers and plugins do not canonicalize addresses themselves, and
callers compare addresses ovstorage returned (`ObjectInfo.address`,
`ObjectInfo.versioned_address`, `RootInfo.address_root`) rather than ones
they computed. Canonicalization is RFC 3986 normalization plus a coarser
equivalence, departing from RFC 3986 in one deliberate place: `%2F` in a path is a separator, so `a%2F..%2Fb` names `b` where RFC 3986 keeps one opaque segment:

- **Coarser equivalences:** scheme and host are lowercased (a non-ASCII host
  is IDN-punycoded for `http`, `https`, `ws`, `wss`, `ftp` and `file`, and
  percent-encoded for every other scheme), default ports are stripped, an
  empty path under an authority becomes `/`, and the fragment is dropped; in
  the path, percent-escapes are decoded (on `http` and `https`, only unreserved escapes and `%2F` decode, and every other escape such as `%2B` stays escaped with uppercase hex, because the origin may give the two spellings different meanings), runs of `/` collapse to one (`a//b`
  → `a/b`), `%2F` is treated as a segment separator (`a%2Fb` → `a/b`), dot segments are resolved the way a browser resolves them, after `%2F` and `%2e` decode (an empty segment is a segment, so `a//../b` → `a/b`, `a%2F..%2Fb` → `b` and `s3://b/a/b/%2e%2e/c/%2e/d` → `s3://b/a/c/d`), and the
  decoded bytes are re-encoded once. Trailing punctuation and Unicode bytes
  inside a segment survive untouched, and two keys differing only in those
  bytes stay two keys.
- **Refused inputs (`InvalidArgument`):** an opaque URL (such as `mailto:user@example.com`); an address whose dot segments climb above its root once `%2F` is decoded to a separator, however it is spelled (`s3://b/a/../../x`, `s3://b/a%2F..%2F..%2Fx`, and on `file:` a `..` above a leading drive letter such as `file:///C:/../x`); and an authority-less path whose dot-segment removal, read the way a URL parser reads it (`%2F` opaque), leaves a leading `//` that parser would take for a host (`file:/work/..//srv/x`). Every other dot segment normalizes rather than being refused. A named `file:` host must also survive parsing and RFC normalization: `file://srv/C:/x` and `file://srv/%43:/x` are refused rather than selecting a local drive.

For non-special hosts, userinfo and queries, escapes normalize per RFC 3986 §6.2.2: unreserved octets (`ALPHA / DIGIT / "-" / "." / "_" / "~"`) decode and remaining escape hex digits uppercase. Userinfo and query letter case, query parameter order, reserved escapes and literal `+` are preserved; `%41lice@` becomes `Alice@`, and `?revision=%41` becomes `?revision=A`. Special-scheme hosts (such as `https:`) use WHATWG domain parsing; raw addresses whose reserved host escapes would be decoded, such as `https://a%2Bb.example/x`, are refused. Malformed percent-escapes in these components are refused with `InvalidArgument`, including `s3://%6%32ucket/key` and `s3://%6%31/key`, so another canonicalization cannot decode a newly manufactured host escape.

The shared test vectors for reference resolution, canonicalization and refused
inputs ship at `test-vectors/addresses.json` in the repository and the release
archive.

**The trailing slash is never added or removed.** `docs` and `docs/` name one
node, and every host-side comparison knows that, but on a flat store they may be
two objects — so the caller's spelling reaches you unchanged and the choice
stays yours. A directory-facing slot (`list`, `watch_directory`,
`create_directory`, `delete_directory`) must therefore **derive its own
directory key** rather than assume a trailing slash is present. See
[CONFORMANCE.md § Trailing slash conventions](CONFORMANCE.md).

Returned object addresses stay inside the resolved request prefix. The host
projects them back into the caller namespace. Version-aware plugins return
version-pinned addresses and never silently drop a caller-supplied pin on a
mutation. Under the `versioned_address` cost flag they also report each
object's pin as `ObjectInfo.versioned_address`; the per-backend table in
[CONFORMANCE.md](CONFORMANCE.md) states what that costs on each store.

An address that no connection serves returns `NoRoute` by default.
An operator can grant the **anonymous fallback** for the address's scheme with
`anonymous_fallback = ["s3"]` (or `["gs"]`, `["azure"]`, and on a direct
library host's `http` layer `["http", "https"]`) on that kind's layer table,
or `anonymous_fallback_schemes` on a broker or REST gateway, which stamps the
same key. A granted backend publishes one hidden scheme root per granted
scheme (`s3:///`, `gs:///`, `azure:///`, `http://anonymous-fallback.invalid/`,
`https://anonymous-fallback.invalid/`); the shared route table consults it
only after every prefix has missed and only for an address whose query carries
no credential; and the backend attempts the address anonymously and
read-only, refusing a cloud instance-metadata host before any socket opens.
The placement follows the ownership registry's information test: the backend
owns reaching the node anonymously — the scheme root, the per-bucket or
per-origin client, the read-only refusal and the instance-metadata refusal —
and the host owns whether that is permitted, which is why the grant is layer
configuration and authorization is evaluated before routing. The
`anonymous_fallback` sections of [configuration.md](../configuration.md) have
the keys and the host rules; the `Router` routing row and the owning-backend
row for the per-scheme anonymous fallback in [OWNERSHIP.md](OWNERSHIP.md)
record the placement; and each cloud plugin's own **Anonymous fallback**
section ([S3](plugin-s3.md), [GCS](plugin-gcs.md), [Azure](plugin-azure.md))
states what its fallback reaches and refuses, as the [HTTP](plugin-http.md)
plugin's routing section does for `http` and `https`.

An address whose only route is an anonymous fallback is **held** while any connection in the stack is settling: an add or replacement is in flight, a connection is parked awaiting authentication with no roots published, or a credential update forwarded through the `Router` is in flight on a connection that lists no addresses (an update can resume a parked connection as anonymous and discover its roots before it returns). A connection set shows a connection as `Authenticated` (in its listings, on its stream and in the rows its operations return) only once the session hook of its last `Authenticated` commit has ended; until then it shows the state it had before the first of those commits, and a hook that fails parks the connection in the same step that ends the hold. So an authenticated connection with no roots has nothing left to publish and holds nothing. A connection's roots are unknown until it publishes them, so the address may be one it is about to serve. When the connection settles the operation routes again, by the route table in force at that moment: to that connection if it published a root that serves the address, otherwise to the fallback. A failed add, a removal, a refused credential (`AuthFailed`) and roots that do not match all settle it. The hold has no time bound of its own, including for a connection parked because its backend could not be reached: it ends when the connection settles, which the host can force by removing the connection, or when the operation's own cancellation ends it as `Cancelled`, never answered anonymously. An address a published root serves, an address on a signed-in fallback and an address nothing routes are never held. `root_info_for` is held exactly like the operations it describes, so a layer that decides from the route's description (the auth layer's case rule for denies, the alias layer's precedence check) decides from the same settled route table the operation is dispatched by. Route lookups are split by freshness. `root_info_for` is held and its answer is current. `root_info_for_cached` never waits: it answers from the table as published, which may not be current, and may decline; the `Router` answers it on both routing tiers, so an address only the anonymous fallback routes gets the fallback's root there even while the held lookup would wait. A caller that must not wait uses `root_info_for_cached` and falls back to the held lookup only when it declines: the alias layer finding the connection a sign-in, credential update or token request delegates to (its precedence probes included, through stacked aliases), the host's `authenticate_upstream_for_address`, the broker's upstream sign-in and the CLI's incumbent check, since the hold may be waiting for that very sign-in, and the metadata cache deciding whether a parent's listing could answer a stat at all. The `Router` decides this from the marker on the fallback root (`org.omniverse.ovstorage/scheme-fallback = "anonymous"`), so it applies to every layer that grants an anonymous fallback, in-tree or loaded. When every connection the `Router` knows of is authenticated and listing its addresses, nothing is in flight, and nothing the `Router` observes (a table publish, an add or removal, a sign-in's outcome) has happened since every child answered a listing, the fallback answers at once; otherwise the decision waits for one shared listing of the children's connections, an in-memory read that starts no update thread. A held operation is re-evaluated on every change and on a backstop timer that backs off from 50 ms to 5 s and that changes do not delay; every wait in a decision wakes on that timer, and the listing a decision waits for is fixed when it asks, so a slow child cannot keep moving it. While one is held the `Router` also watches the children's connection streams, and listings a host asks the `Router` for (`list_connections`) add to the same records; they run under the caller's context, which a child may filter, so they remove nothing and never count as a complete listing. A child whose listing fails keeps the state it was last seen in, one never seen holds nothing, and one that does not answer in time is listed in the background from then on without delaying decisions. A connection that a child creates and parks on its own while nothing is held, with no root change and no listing through the `Router`, gives the `Router` nothing to observe; a read in that window is answered by the fallback, as it is without the hold.

Nucleus offers a read-only counterpart (`signed_in_fallback = ["omniverse"]`)
that uses the host's interactive sign-in flow, backs off reads for 60 seconds
after a refused, failed or cancelled sign-in, and yields to an explicit
connection for the host. See [Nucleus signed-in fallback](plugin-nucleus.md#signed-in-fallback)
for the session limit and per-minute build budget.

## Credentials and secrets

Declare credential fields in the descriptor and mark secrets with
`secret = true`. Use `SecretBytes`; never log or persist plaintext outside the
host credential substrate. Authentication is driven through
`authenticate_connection`, which returns an auth-event stream appropriate to
the host's interactive capability — or `Unsupported`, when the backend has no
interactive flow at all, in which case nothing ran and the connection's state
is unchanged.

### Environment references and descriptor defaults

`CredentialField.default` is host-facing schema metadata, not a request to
read a plugin process environment. The Rust host transports it verbatim and
does not inject absent credentials from descriptor defaults. A host that
chooses to offer a default such as `${HF_TOKEN}` must explicitly select that
value before constructing the credential bundle.

For TOML `[connections.credentials]` and CLI session credentials, the Rust
host expands strict `${NAME}` references when converting strings into a
`ConnectionRequest` (`to_connection_request`), **not at TOML deserialization**.
The grammar is `${[A-Za-z_][A-Za-z0-9_]*}`; literal prefix/suffix text is allowed,
expansion is single-pass, and a missing or non-Unicode variable returns
`NotConfigured`. `${env:NAME}` and `${VAR:-default}` pass through literally.
Each successful substitution emits an INFO event, `expanded credential
environment reference`, with the variable name only; neither the value nor
surrounding credential text is logged. Configure a tracing subscriber to see it.

Writing `${NAME}` in a configured credential is the opt-in to environment
lookup; there is no separate switch or escaping syntax for a literal strict
reference on this path. Programmatic `SecretBundle` values are already resolved
bytes and are not expanded, so use them when literal `${NAME}` bytes are
required. Keep environment expansion in the host; plugins consume the supplied
bundle and must not silently source ambient SDK credentials.

Connection errors use the shared `ErrorCode` mapping. In particular,
authentication-required, invalid credentials, denied access, missing
configuration, and unsupported flows must remain distinguishable.

The first-party cloud plugins intentionally expose narrower credential sources
than their provider SDKs. The
[credential-provider matrix and host-bridge recipes](credential-providers.md)
state which S3, GCS, and Azure ambient identities are accepted, bridgeable, or
not representable by the current bundle.

## Build and export

Rust plugins build as `cdylib` and invoke:

```rust,ignore
ovstorage_plugin::ovstorage_layer_plugin!(backend, MyLayerFactory::default);
```

The loader requires an exact match on the host's Layer ABI version rather than
a compatible range. The current source tree expects 30; ovstorage 0.2.1
expects 15. A cdylib declaring anything else is refused at load with
`IncompatibleType`. `test_only` is available only for controlled conformance
fixtures:

```rust,ignore
ovstorage_plugin::ovstorage_layer_plugin!(backend, TestLayerFactory::default, test_only);
```

## Verification

Before review:

1. Run the plugin's unit/integration tests and its streaming invariant when
   applicable.
2. Load the release cdylib through the real host loader.
3. Run the capability-selected contracts in [CONFORMANCE.md](CONFORMANCE.md).
4. Run repository `make verify` and the affected workspace tests.
5. Confirm cancellation and provider deadlines on every blocking/network path.

New plugins add `tests/conformance_scenarios.rs`: a registry-as-spec sweep
that iterates `ovstorage_plugin_test::ScenarioRegistry::with_defaults()` and
drives every scenario the plugin's advertised capabilities support against
scripted local fixtures (`ScriptedHttpServer` for HTTP-shaped backends), so
no test touches a real network. Scenarios gated out by `required_profile` /
`required_capabilities` are reported as explicit skips naming the missing
capability, never silently omitted, and the sweep's whole outcome map — every
reported name with the outcome it must produce, skip reasons included — is
pinned with `ovstorage_plugin_test::ScenarioOutcomeMap` so lost coverage fails
loudly. Each first-party provider crate's
`tests/conformance_scenarios.rs` is a working example. The sweep runs under
`make test` automatically via `cargo test --workspace`.

The in-tree `ovstorage-plugin-test` crate is a deterministic host-boundary
fixture, not a vendor-plugin template. Its export crate marks the cdylib
`test_only = true`.

## Backend references

- [file](plugin-file.md) — built-in local filesystem Layer.
- [HTTP](plugin-http.md) — HTTP/HTTPS reads, anonymous or authenticated, with
  broker-scoped upstream OAuth.
- [services client](plugin-services-client.md) — Omniverse Storage Service.
- [S3](plugin-s3.md) — AWS S3 and compatible services.
- [GCS](plugin-gcs.md) — Google Cloud Storage.
- [Azure](plugin-azure.md) — Azure Blob Storage and ADLS Gen2.
- [Hugging Face Hub](plugin-huggingface.md) — Hugging Face Hub repositories
  (reads, plus writes — inline, Git LFS, or a streamed body through the
  Hub's Xet content store — deletes, renames and LFS-file
  copies as Hub commits on a tokened branch connection) and Storage Buckets (reads, plus writes,
  streamed or not, through the Hub's Xet content store, and deletes, copies
  and renames through its batch API on a tokened connection, and change
  watching over the Hub's live-follow stream).
- [OpenDAL](plugin-opendal.md) — OpenDAL-backed services.
- [Nucleus](plugin-nucleus.md) — Omniverse Nucleus.
- [test plugin](plugin-test.md) — deterministic conformance fixture.

## Review rules

- Keep capability declarations exact.
- Preserve error codes across SDK/provider mappings.
- Enforce write preconditions before publishing bytes.
- A write creates its path: create missing ancestors on real-directory
  backends; never make the caller do it.
- Keep streams bounded and cancellation-aware.
- Never hand-author the C vtable for a Rust plugin.
- Treat plugins as trusted in-process code; there is no sandbox or hot reload.
