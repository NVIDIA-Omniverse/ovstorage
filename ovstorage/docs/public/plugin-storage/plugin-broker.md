# Broker storage plugin (kind `broker`)

> **Not recommended for new deployments.** This plugin is only useful against an
> `ovstorage-broker` daemon, which has not had enough validation for us to
> recommend building on it yet. This document is not linked from the backend
> index for that reason. It is maintained for deployments that already exist.

The `broker` plugin: a first-party `Backend` implementation that forwards
every Layer ABI call across the host ↔ broker gRPC
protocol to a configured upstream `ovstorage-broker` daemon. Lives in
`ovstorage-remote/ovstorage-plugin-broker/` and compiles as a
cdylib loaded through the C ABI declared by `ovstorage-plugin`. The
broker hop adds per-call authorization, broker-side metadata + byte
caching, and a credential boundary that keeps long-lived cloud secrets
off the calling host — subject to what the upstream backend puts in a
redirect, which the Threat model below sets out. From the Layer's
perspective `broker` is an ordinary plugin that happens to talk gRPC
to a broker instead of HTTPS
to a cloud — the same `.so` is loaded by the library (the canonical
Brokered topology) or by `ovstorage-broker` itself (chained brokers).

Operators who don't run a broker simply don't install the plugin;
everything is gated by which `.so` files are present in the plugin
directory.

## Public surface

- **Schemes**: none of its own. The plugin advertises no scheme prefix.
  Stack address roots come from the broker-published root snapshot
  (`ListAddressRoots`) through `Layer::list_address_roots` and its
  server-streaming `WatchAddressRoots` subscription; operators wire
  whatever route prefixes the broker publishes (typically `s3://`,
  `gs://`, `azure://`, `omniverse://`, `file://`, … depending on the
  upstream broker's configured routes).
- **Descriptor**: `kind = "broker"`, `display_name = "ovstorage broker"`,
  `supports_runtime_add = true`. Kind-wide `Capabilities::empty()` — the
  authoritative capability profile lives per-`AddressRoot` returned by
  the broker (`pb::AddressRoot.capabilities` mirrors the upstream
  plugin's per-route profile field-by-field, so the library advertises
  accurate `supports_recursive_list`, `supports_version_listing`,
  `supports_watch_directory`, `version_list_order`,
  `watch_directory_kinds`, `redirect_size_threshold`, etc. for each
  brokered route; the one exception is an ingested scheme fallback root,
  which is lowered to its read side whatever the wire asserted — see
  [Capability bits](#capability-bits)). A listing is one server-streaming
  `List` RPC: the daemon drives the upstream stream and any continuation it
  needs on its own stack, and the client forwards entries frame by frame, so
  nothing is re-paginated or re-requested on the client side.
- **Config keys** (see the `BackendFactory::descriptor()` block in
  `src/lib.rs`):
  - `address` (**required**, `Text`): broker discovery / gRPC address. Accepts: an absolute path (Unix domain socket); `pipe:NAME` (Windows named pipe); `https://host` (HTTPS discovery — fetches `/api/v2/services`, falling back to `/api/v1/services`); `http://host` (plaintext-HTTP discovery); `grpc+tls://host:port` / `grpc+tcp://host:port` (direct gRPC, skipping discovery); or bare `host[:port]` (`http` for a local host, `https` otherwise). A plaintext address (`http://`, `grpc+tcp://`) to a host that is not local is refused unless `allow_plaintext_credentials` is set, and signing in over a plaintext link needs it for any host but loopback; see [Credentials over a cleartext link](#credentials-over-a-cleartext-link). Endpoint aliases: `http://` → `grpc+tcp://`; `https://` → `grpc+tls://`. UDS / npipe channels are platform-gated to OSes that support them.
  - `allow_plaintext_credentials` (optional, bool, default `false`): permits `http://` and `grpc+tcp://` beyond loopback on the paths that carry a credential, and beyond local hosts on the discovery path. See [Credentials over a cleartext link](#credentials-over-a-cleartext-link).
  - `oidc_client_name` (optional, default `"default"`): selects an
    entry from the broker's published `auth-config.clients.<name>`.
    Deployments that publish auth-config under a non-default key set
    this to match.
  - `persistence_id` (optional): durable account discriminator for the
    connection's stored credential. Set it when two connections point
    at one broker address and OIDC client but are meant for different
    accounts; give each its own value (`alice-work`, `ci-runner`). It
    is a durable key, not a label — choose it once and leave it, since
    changing it moves the connection to a fresh credential and requires
    signing in again. It is deliberately separate from `display_name`,
    so renaming a connection never disturbs its credential.
- **Credential methods** (see `BackendFactory::descriptor().credential_methods`):
  - **`client_credentials`** (advanced) — OIDC client credentials.
    Binds `client_id` and `client_secret`. Only valid against a
    discovery address (not direct gRPC endpoints): the plugin fetches
    `/api/v1/auth-config`, follows the `openid_configuration` URL, and
    drives a non-interactive client-credentials grant against the
    discovered IdP. Suited for service accounts and headless
    deployments.

  Interactive flows are requested through `Layer::authenticate_connection`.
  The host signals which mode is
  available through the `x-ov-iauth: browser|headless|none` gRPC
  metadata header attached by the broker-client SDK on every RPC. The
  broker reads this on its streaming `Auth` RPC, threads the parsed
  `InteractiveAuthCapability` into `RequestContext`, and forwards to
  `OAuthCredentialProvider::build_flow(backend, capability)`. The production
  broker-client's automatic remote TCP tier-3 path supports
  device-capable providers. A remote `Browser` request is downgraded to RFC 8628
  device flow when the bound provider supports it, because the client's browser
  cannot reach a PKCE listener on the daemon's loopback interface. A PKCE-only
  provider requires external client tooling to complete PKCE and invoke
  `RegisterCredential` explicitly with the resulting token. An explicit
  `Headless` request against that provider returns `Unsupported`
  rather than treating its authorization endpoint as a device endpoint.
  Absent or malformed values default to `Browser`; `None` causes the broker
  to emit a terminal `Failed { AuthRequired }` envelope without ever
  opening a browser tab or device prompt (the fail-fast shape render
  workers and CI hosts need). For daemon-driven device flow, the daemon
  persists the upstream access and refresh tokens before emitting success;
  token bytes never cross the `Auth` response stream.

## Discovery and auth

Connection setup is two-stage. The plugin first runs services discovery over HTTPS (or HTTP for a local host, or a non-local one the connection opted into; see [Credentials over a cleartext link](#credentials-over-a-cleartext-link)) without an `Authorization` header, exactly as Client Library 2 does: it fetches `<address>/api/v2/services`, and if that request fails for any reason (401/403 included) or its document is unusable, it falls back once to `<address>/api/v1/services`. The parser and fallback are shared with the Omniverse Storage Service plugin (`ovstorage_plugin::service_discovery`). The broker serves the schema-version 2 document, the same format the content-services discovery serves:

```json
{
  "schema-version": 2,
  "services": [
    { "name": "acme-broker",
      "grpc": { "url": "grpc+tls://broker.acme:8443",
                "endpoints": [ { "service": "ovstorage.v2.BrokerService" } ] } },
    { "name": "acme-rest",
      "rest": { "url": "https://rest.acme/v1", "endpoints": [] } }
  ]
}
```

`schema-version` is optional: a document without it is read as the version of the path it was served at. The plugin connects to the gRPC `url` of the first entry whose `endpoints` list the broker service; any advertised version of `ovstorage.<version>.BrokerService` matches. The document's other services are the connection's associated services (see [Services on roots](#services-on-roots)); `broker-client` itself only talks to the broker. A schema-version 1 document never names the broker service, so it cannot satisfy discovery. A document that is unusable or advertises no broker service fails `instantiate` with `NotConfigured`.

Every failure below describes the `/api/v1/services` attempt, since a failed v2 probe always falls back. If `/api/v1/services` returns `401`, the plugin fetches
`<address>/api/v1/auth-config`, follows the published
`openid_configuration` URL to the standard OIDC discovery doc, reads
`authorization_endpoint` / `token_endpoint` /
`device_authorization_endpoint`, and drives whichever flow the host's
`InteractiveAuthCapability` allows. `403` from the services endpoint is
final and surfaces as `PermissionDenied` without re-auth. `404` / `410`
surface as `NotConfigured`; `408` / `429` / `5xx` and other non-2xx
status codes surface as `BrokerUnavailable`. JSON parse failures and
schema-class violations surface as `NotConfigured`.

Direct-endpoint addresses (`grpc+tcp://`, `grpc+tls://`, `unix:/...`,
`npipe:/...`) skip discovery — the channel opens against the address
directly without fetching either discovery document.

Every HTTP request the plugin makes (discovery, auth-config, the OpenID document, the token grants, and the interactive flows' code exchange and device polling) follows redirects under one rule: a hop keeps its scheme, so an HTTPS chain stays on HTTPS and an HTTP chain never changes scheme, and every hop must pass the credential rule (see [Credentials over a cleartext link](#credentials-over-a-cleartext-link)), whatever the request is for. The chain is capped at 5 hops. A refused redirect fails the request with the refusal in the message: `BrokerUnavailable` for discovery, `Transient` for the auth requests, and a failed interactive flow. Certificate validation goes through the system trust store; there is no certificate pinning by design (modern CAs rotate frequently; pinning creates operational burden without commensurate security gain when TLS is already authenticated against system roots).

Once authenticated, the cached `tonic::transport::Channel` carries
`Authorization: Bearer <access_token>` on every RPC via an
`AuthorizationInterceptor` reading from the live `DiscoveryState`.
Token rotation (refresh, re-login, hot rotation via
`update_credentials`) reaches the live channel without rebuilding it.
That bearer authenticates the plugin to the broker and nothing else: it
is **never** forwarded to a redirect target. A redirect target carries
whatever authentication the upstream backend put on it, which for most
backends is a signature in the URL query. Azure's OAuth mode is the
exception and puts a storage-account bearer in the redirect's request
headers — see [the Azure plugin's redirect credential
scope](plugin-azure.md#redirect-credential-scope).

### Credentials over a cleartext link

Every endpoint this plugin contacts carries a credential or decides where one goes: the discovery document names the broker endpoint, the auth-config names the OpenID document, the OpenID document names the token and authorization endpoints, the token endpoint receives a client secret or refresh token, and the broker endpoint receives the bearer on every RPC. A plaintext hop in that chain discloses the credential, or lets whoever can rewrite the link choose where it is sent. Each endpoint is judged by one of two rules, and `allow_plaintext_credentials = true` lifts both:

- `https://`, `grpc+tls://`, `unix:` and `npipe:` are always accepted. `grpc://` is too: it selects TLS for any host that is not local.
- **Credential paths** — the auth-config URL, the OpenID document URL, every endpoint the OpenID document names, the token endpoint for all three grants, and a broker channel when a bearer rides on it: `http://` and `grpc+tcp://` are accepted without the opt-in only for **loopback**, meaning a loopback IP literal (IPv4-mapped included) or the name `localhost` exactly.
- **Discovery path** — the credential-free services document fetch and the broker address it yields, and the configured `address`: `http://` and `grpc+tcp://` are accepted without the opt-in for any **local** host: `localhost`, a `.local` name, or a loopback, private (RFC 1918, `fc00::/7`) or link-local address. A bare `host[:port]` address infers `http` only for such a host. A URL carrying userinfo (`user:pass@`) is sent as `Authorization: Basic`, so it is judged by the credential rule instead.

The credential rule is narrower because a secret seen on a private network can still be replayed anywhere its audience is accepted, which is the same reading the [Omniverse Storage Service plugin](plugin-services-client.md#credentials-over-a-cleartext-link) gives the key. The discovery rule is broader because the document itself discloses nothing, and every credential that follows from it is judged by the credential rule.

So a broker at `http://10.0.0.5:8080` is discovered without the opt-in, but a connection that signs in to it needs `allow_plaintext_credentials = true`. Because the plugin fetches the auth-config at bring-up to learn whether the broker requires sign-in, that includes an anonymous connection to a plaintext broker on a private host. For the same reason, a broker endpoint named by a discovery document fetched over plaintext from a host that is not loopback receives no bearer without the opt-in, even over TLS: whoever could rewrite that document chose the endpoint.

Only a literal boolean `true` opts in; a string or any other value reads as no. A refused address fails the connection when it is built (`InvalidArgument`, naming the key). A refused auth request fails with `InvalidArgument` before anything is sent; a refused OpenID endpoint fails the document, so no grant or interactive flow starts against it. On a plaintext broker channel the refusal is per RPC and only when a bearer would be attached, surfacing as `Unsupported`. Redirect hops are judged by the credential rule: the discovery rule trusts a host because the operator named it, and a redirect target is named by whoever answered.

```toml
[[ovstorage.connections]]
backend_kind = "broker"

[ovstorage.connections.config]
address = "http://10.0.0.5:8080"
allow_plaintext_credentials = true          # required to sign in over plaintext
```

Set the key only where the link is trusted end to end by something outside this plugin (a service mesh with mTLS, or an encrypted underlay), and where you accept that the credentials are readable by whatever sits between. Prefer HTTPS wherever the deployment can terminate TLS. Services the discovery document lists for roots follow their own rule (below), which this key does not change.

## Services on roots

A broker publishes its associated services, such as the Live Edit service, only through its discovery document; `AddressRoot` carries none. The plugin puts the document's services on every root the connection publishes, so `RootInfo::services` is the same list on each of them:

- Each fully-qualified name in an entry's gRPC `endpoints` becomes one entry with `transport = "grpc"`, `kind` = that name and `endpoint` = the entry's gRPC `url`. The broker service itself (`ovstorage.<version>.BrokerService`) is omitted: it is the connection.
- An entry with a REST `url` and no gRPC block becomes one entry with `transport = "http"`, `kind` = the entry's `name` and `endpoint` = that URL.
- `tls` follows the endpoint's scheme: `https`, `grpcs` and `grpc+tls` are `Required`; `grpc` is `Default` (TLS except on loopback); `http` and `grpc+tcp` are `Plaintext`, accepted only for a loopback or local host, the rule the plugin applies to the broker endpoint itself when `allow_plaintext_credentials` is not set (the key does not extend to these services). An endpoint with another scheme, a plaintext scheme on a remote host, or no host is left off with a WARN.
- A root carries at most one entry per `(transport, kind)`. The first in document order wins; each later one is left off with a WARN.
- Every entry's `source` is `Discovered`, and `services_refreshed_at_unix_nanos` is when the document was fetched. The plugin fetches the document when it opens its channel and again each time its root watcher opens the broker's `WatchAddressRoots` stream; the snapshot that opens the stream republishes every root with the fresh list.

A direct-endpoint connection fetches no document, so its roots carry no services and `services_refreshed_at_unix_nanos` is 0.

ovstorage stamps the realm of the broker connection on every entry (see [Publishing a root's services](../plugin-development/README.md#publishing-a-roots-services)). The discovery document is fetched without a credential, so the binding between those services and the broker's realm rests on the configured broker `address`: whoever controls that origin, or what its redirects reach under the rules above, chooses the services the connection's sign-in is offered to. Configure the broker address over HTTPS for any remote broker.

The broker operator lists the services under `[[discovery.services]]`; see the [broker operator guide](../broker-operator/README.md).

## Precondition shape

The broker wire forwards each precondition field verbatim to the
upstream backend:

- `ReadOptions::if_match` / `DeleteOptions::if_match` /
  `UpdateMetadataOptions::if_match` — opaque etag string.
- `WriteOptions::if_dest` — the `IfDestExists` tagged union
  (`Overwrite` / `Fail` / `MatchEtag(etag)`).
- `CopyOptions` / `RenameOptions` — `if_source: Option<String>`
  (source-side etag) and `if_dest: IfDestExists`
  (destination-side precondition).

The plugin does no precondition validation of its own. A caller
talking to a brokered `s3://corp-prod/` route sees the same
`IfDestExists::MatchEtag` etag semantics it would see in Direct mode —
the broker daemon dispatches into the same in-process `s3` plugin,
and any backend-specific refusal surfaces back through the wire with
the original message preserved.

Object metadata is transparent too: the broker preserves the upstream etag
strength declaration and `versioned_address` rather than reclassifying
them, and forwards both `versioned_address` cost flags untouched; the
downstream plugin decides what they cost.

## Layer-to-RPC mapping

| Layer method | Broker RPC |
|---|---|
| `list_address_roots` (snapshot) | `ListAddressRoots` — unary; populates `RootInfo.capabilities` |
| `list_address_roots` (updates) | `WatchAddressRoots` — server-streaming `Snapshot` / `Added` / `Removed` (broker emits one initial `Snapshot` from its current route table; ongoing delta emission requires a runtime-mutable broker route table, which the daemon does not implement today) |
| `stat` | `Stat` — unary; `fields` and `versioned_address` forwarded |
| `read` (inline / stream) | `Read` — server-streaming. Wire shapes: `info, body, body, ...` (byte branch) or standalone `redirect` (`ReadResult::Redirect` for the host to follow). The `info, redirect` bridging shape is allowed by proto for forward compat; `broker-client` tolerates it but the broker does not emit it |
| `write` / `write_stream` | `Write` — bidirectional-streaming. First frame `WriteOpen` (dest, `size_hint?`, user metadata, `if_dest`); subsequent `chunk` frames. The proto can carry a `WriteRedirectBatch` on this stream, but the daemon does not emit one: `Broker::write` drives the redirect loop through its own in-stack follower and returns a terminal `WriteResult` on every success path. Client-driven redirects arrive on the `WriteRedirect` RPC below instead |
| `write_redirect` (body-less) | `WriteRedirect` — unary entry point that returns the first `WriteRedirectBatch` without opening a bidi stream. Plugin forwards `size_hint = None` faithfully — `Broker::write_redirect` applies no size policy of its own and passes the request down its stack, leaving the accept-or-refuse decision to the upstream plugin; contrasts with `nucleus` which refuses `None` because LFT multipart needs total length |
| `continue_write` | `ContinueWrite` — unary; carries each subsequent `WriteRedirectBatch` / `RedirectResultBatch` exchange for multipart uploads (S3 Initiate / Parts / Complete) |
| `delete` | `Delete` — unary |
| `list_stream` | `List` — server-streaming frames of `ObjectInfo`; `recursive`, `fields` and `versioned_address` forwarded faithfully (no plugin-side refusal). The daemon follows any upstream continuation on its own stack; the client decodes one frame at a time and the open-time token ends the stream between entries |
| `list_versions` | `ListVersions` — server-streaming frames of `ObjectInfo`, same shape as `List` |
| `get_latest_version` | `GetLatestVersion` — unary |
| `create_directory` | `CreateDirectory` — unary |
| `delete_directory` | `DeleteDirectory` — unary |
| `copy` | `Copy` — unary; `if_source` (etag) and `if_dest` (IfDestExists) forwarded |
| `rename` | `Rename` — unary; `if_source` (etag) and `if_dest` (IfDestExists) forwarded |
| `update_metadata` | `UpdateMetadata` — unary |
| `check_access` | `CheckAccess` — unary; broker intersects backend permission with broker authz decisions for requested ops |
| `watch_directory` | `WatchDirectory` — server-streaming `ChangeEvent { Opened \| Object \| Lapsed }` |

The plugin coalesces logical watches through one SDK `WatchCoalescer` owned by
the broker connection. The key is the connection's current credential-identity generation
plus the canonical resolved prefix (connection identity is implicit in the
per-instance coalescer). An identity-changing credential update cancels and
replaces that registry before the new principal can subscribe, so it must open
a freshly authorized broker request. Subscribers with the same key share one
recursive, metadata-inclusive upstream gRPC stream;
the dispatcher filters this superset by each subscriber's prefix, recursion,
and metadata options. Each subscription emits `Opened` after the broker stream
is established and before object changes. Object and upstream `Lapsed` events
fan out unchanged. A subscription starts from the point of establishment; the
daemon owns reconnection to the upstream backend and reports `Lapsed` when
continuity could not be kept.

`Auth` (server-streaming) and `RegisterCredential` (unary) handle the
broker's per-user upstream-OAuth flow. The daemon drives device flow and
persists its resolved token in the principal's `secret_tokens` row +
`SecretStore` before `Auth` emits success. `RegisterCredential` is the
explicit external-registration surface for a remote PKCE-only provider; it is
outside the production broker-client's automatic authentication flow. Client
tooling performs PKCE where its browser can reach the loopback callback, then
calls the authenticated RPC once with the resulting token. Neither RPC returns
upstream credential bytes.

## Streaming guarantees

The host dispatcher owns the redirect follower and the cache population
path. When the broker returns `ReadResult::Redirect`, the host's
in-process HTTPS client executes that request directly and bytes flow
cloud ↔ host without re-entering the broker. The request is usually
pre-signed; for a backend that authenticates through a header instead
it is that header the follower replays. When the broker returns
`ReadResult::Stream`, the gRPC server-stream wire
forwards each `body` chunk through the plugin and into the dispatcher
without an intermediate `Vec<u8>` drain.

`Write` streams are propagated chunk-by-chunk through the bidi RPC.
The `broker-client` plugin's `StreamingChunkRequests` records a
chunk-pull error into a shared `Arc<Mutex<Option<Error>>>` and fires a
oneshot `cancel_tx` before parking on `pending()`; the transport's
`write` races the bidi future against `cancel_rx` in a
`tokio::select!`, drops the in-flight RPC future on signal, which
propagates RST_STREAM(CANCEL) through tonic's HTTP/2 layer. The broker
server distinguishes that from a graceful EOF (`stream.message().await
-> Ok(None)` commits; `Err(status)` with `status.code() == Cancelled`
aborts), so a backend-side chunk-pull error aborts the upload at the
broker rather than committing a truncated body.

Range reads on `Read` are forwarded faithfully: `ReadOptions::range` is
not refused at the plugin boundary. Inverted ranges
(`start > end_inclusive`) are caught at the Layer boundary before any
wire call and return `InvalidArgument` (see Enforcement below).

## ACL semantics

The broker daemon owns authorization. Its outermost `builtin-auth` Layer
evaluates each request against the configured TOML policy before dispatching
to a backend. Policy is written over the *incoming caller-facing address* —
not the resolved physical target — so aliases remain explicit policy
boundaries and the policy language stays human-readable.

The `broker-client` plugin never runs policy checks of its own. It
forwards every Layer call faithfully and surfaces the broker daemon's
authz decisions back to the host as typed errors:

- `Allow` → call proceeds; the response carries the broker's
  `audit_id` and `policy_epoch` in the redirect envelope (when one is
  emitted) or in the response's tracing fields.
- `Deny` → `PermissionDenied` with the policy rule id folded into the
  error message as a stable, audit-safe explanation.
- Policy error → typed error per `ErrorCode`; broker fails closed and
  the backend is not called.

`list` and `watch_directory` apply per-item / per-event filtering in the auth
Layer; filtered-out entries and events are simply omitted, with no `Lapsed`
synthesis for authorization drops.

`check_access` intersects backend permission with broker authz
decisions for the requested ops — a backend-permitted op the broker
denies surfaces as denied in the union; a backend-denied op the broker
would allow surfaces as denied.

## Capability bits

The kind-wide descriptor advertises `Capabilities::empty()`. The
authoritative per-route capability profile comes from the broker on
`ListAddressRoots` (and `WatchAddressRoots` updates), mirroring the
upstream plugin's profile field-by-field. Routes whose prefix isn't in
the published roots default to `Capabilities::empty()` (conservative —
the host treats unknown brokered routes as supporting nothing until
the broker publishes them explicitly).

Discovery also carries each root's `case_insensitive` setting through
`AddressRoot` to the client's `RootInfo`. Client routing honours that setting
for snapshots and updates. An omitted field from an older broker defaults
to exact matching.

Per-route fields the broker forwards intact:
`supports_if_match_write`, `supports_no_overwrite_write`,
`writes_are_atomic`, `supports_copy`, `supports_rename`,
`supports_server_side_copy`, `supports_server_side_rename`,
`supports_atomic_rename`,
`has_real_directories`, `supports_list`, `supports_recursive_list`,
`wants_list_backed_stat`, `populates_subdirectory_metadata`,
`supports_version_listing`,
`version_list_order`, `populates_effective_permissions_on_stat`,
`supports_access_check`, `supports_watch_directory`,
`watch_directory_kinds`,
`watch_directory_max_lag`, `redirect_size_threshold`,
`supports_native_metadata_patch`, `supports_metadata_rewrite_emulation`.

One root is not mirrored field-by-field. A scheme fallback root the
broker advertises (`s3:///`, `gs:///`, `azure:///`, marked
`org.omniverse.ovstorage/scheme-fallback = "anonymous"` in its
`user_metadata`) is ingested only when this layer's own table grants the
scheme — `anonymous_fallback = ["s3"]` under `[ovstorage.layers.broker]`;
see "Anonymous fallback" in [`../configuration.md`](../configuration.md)
— and it leaves ingestion read-only whatever capability bits the wire
asserted: write, write_stream, write_redirect, delete, create_directory,
delete_directory, copy, rename, native metadata patch and every
watch_directory bit are false; list, list_stream (still forced equal to
list), recursive list, version listing, access check and the shape facts
are kept. Every mutating slot and `watch_directory` on an address that
root answers is refused locally, before any request reaches the broker,
with `Unsupported`, `this address is reached through the anonymous
s3:// fallback, which is read-only`, and the next action `add a
connection for s3://bucket/ with credentials to modify it`. The root
named is the address's origin rather than a bucket or container node
root, because this layer routes for every scheme the broker serves and
knows none of their node shapes; the caller's path, query and userinfo
never reach the message. `copy` and `rename` are refused when either the
source or the destination is fallback-routed. Lowering at projection is
what lets a host that gates on capabilities never reach the slot, the
same as against the cloud layer's own root.

## Enforcement

- **Unsupported directory watches refused up front.** `watch_directory`
  returns `Unsupported` from the call itself when the selected root's
  `supports_watch_directory` capability is false, before opening an
  upstream watch. Errors discovered during the gRPC open or subsequent
  delivery remain stream items.
- **Inverted byte ranges refused.** `ReadOptions::range` with
  `end_inclusive < start` returns `InvalidArgument` at the plugin
  boundary before any wire call. The broker daemon would reject this
  too (the gateway-side range follower can't satisfy `end < start`),
  but catching at the plugin boundary saves a round-trip and gives a
  precise diagnostic rather than a downstream `Internal` from
  whichever upstream backend the broker dispatches to.
- **`write_redirect` with `size_hint = None` forwarded faithfully.**
  `Broker::write_redirect` accepts `Option<u64>` and forwards the
  unknown-size request through the Stack to the upstream backend, which
  emits the redirect batch (the broker holds the backend credentials but
  never mints a redirect itself — the plugin does, in the broker
  process); an emitted `WriteRedirect` can carry the body via
  `body_source` rather than a known `Content-Length`. Refusing here
  would deny a path the wire fully supports. (Contrasts with
  `nucleus`'s `write_redirect` refusal, which is grounded in LFT
  multipart needing total length to compute part offsets — the broker
  wire is not multipart.)
- **Precondition fields forwarded faithfully.** `if_match` etag,
  `if_source` etag, and `if_dest` (`Overwrite` / `Fail` /
  `MatchEtag(etag)`) cross the wire intact; the upstream plugin
  applies any backend-specific refusal.
- **Stat and list forward the requested `fields`.** The daemon passes the
  caller's `fields`, `versioned_address` and `recursive` options unchanged to
  the downstream listing. The broker also forwards the upstream root's declared
  `list_entry_fields` and `stat_fields`. The wire keeps `full_metadata` as a
  legacy mirror. A nonempty mask sets it to true so an older broker handles
  the request as a full-metadata call. A true mirror with a zero or absent
  mask requests `SIZE`, `MTIME`, `ETAG`, `PERMISSIONS` and `MODIFIED_BY`.
  An upstream peer that omits the capability masks declares empty sets.
- **No `filter_map(Result::ok)`.** Stream-path error propagation is
  explicit; chunk errors surface through `Body::Stream` end-of-stream
  errors, not silent drops.
- **Auth delegated to broker daemon.** plugin-broker holds no
  background credential-refresh task of its own. Streaming `Auth` carries
  daemon-driven prompts and terminal state; unary `RegisterCredential`
  accepts a client-completed PKCE result — that round-trip is the only
  credential surface the plugin participates in. OAuth refresh, secret-store
  persistence, and policy enforcement live broker-side.

## Threat model

In Brokered mode the library holds redirects forwarded by the broker
plus its own bearer token to the broker. **A compromised library
process can exfiltrate those redirects for as long as the credential
inside them keeps working.**

How long that is depends on the upstream backend and its auth mode, and
the broker does not bound it: there is no broker-side redirect TTL, and
`expires_at` on the redirect envelope is the backend's own statement of
when it wants the redirect re-minted, not a lifetime the broker
enforces. There is no policy key that caps the window; the control
operators have is the redirect-disclosure control described below,
which bounds who receives a redirect rather than how long it lives.
When the backend
scoped a fresh signature into the URL — S3's
presigned requests, GCS's V4-signed reads, Azure under Shared Key, all
of which default to five minutes — the exfiltrated capability is one
object for that window, and the sentence above is the whole story. GCS
resumable session URLs are equally narrow but live longer.

When the backend put a broader credential in the redirect instead,
neither the narrowness nor the short window holds.
**Azure is the case to know about**: under an operator-supplied SAS the
redirect carries that SAS verbatim, and under Entra OAuth a write
redirect carries the storage-account bearer. See
[the Azure plugin's redirect credential
scope](plugin-azure.md#redirect-credential-scope) for what each mode
discloses and how to configure around it.

The host redirect follower will not let a *read* redirect whose
credential authorizes more than the redirected request leave the process
that minted it. It follows such a redirect locally and returns a stream
instead — including where the redirect is larger than
`follow_reads_max_bytes`, since that cap decides what is worth following
into a cache, not what is readable. The reference broker configuration
sets the cap to 1 MiB, and a broker pointed at an Entra OAuth Azure
connection serves reads of any size, proxying them rather than handing
over the storage-account bearer.

What decides "authorizes more than the redirected request" is the
minting backend's declaration, not an inspection. An operator-minted
account-scoped SAS and a per-object signature are the same shape on the
wire, so nothing in the redirect distinguishes them. Header inspection
is used only as a one-way demotion: a backend declaring a request-scoped
credential that also attaches a header this host cannot account for as
inert is treated as connection-scoped, so the failure direction is a
proxied transfer rather than a disclosure.

Two things about the shape of that protection are worth knowing. The
graceful half lives in the `redirect_follower` layer, so a hand-written
broker graph that omits the layer does not get the local-fetch fallback
— but the guarantee itself is applied again at the broker's own
out-edge, which no graph can compose away. And **the write path is
governed too**, by the same operator key with the same value: a refused
write redirect returns `Unsupported` and the client proxies the body
through the broker, which streams it to the plugin without a broker
cumulative size cap (the backend's own inline-write limits still apply).

Per-byte broker-side enforcement is intentionally not a feature
— there is no provider-portable way to make an already-issued S3 /
STS / SAS / GCS credential refuse the (N+1)-th read by itself.
Deployments that need per-byte enforcement run a forward proxy in
front of the cloud.

The bearer token the plugin carries to the broker is a short-lived
OIDC access token; refresh tokens (when the OIDC server issues them)
are persisted to the secret store through the shared
`ovstorage_plugin::oauth_secret_store` helper, which writes them with the
host's `secret_put` callback. The Rust host backs that callback with
`SecretStore`; a host that supplies its own callbacks decides where the
bytes land, so secret-store persistence is a property of the host, not of
this plugin.

### Stored credentials are shared by persistence_id

The broker address, the OIDC client, and `persistence_id` select the durable
key `<broker address>#<client>@<persistence_id>`. Its `oauth_pair` record
contains the refresh token, access token, their available expirations, and a
generation, written atomically as one unit. Its `sign_in_generation` marks the
first generation of a sign-in: refresh rotations preserve it, while a new
interactive sign-in or explicit credential replacement advances it.

Set distinct, stable `persistence_id` values for two components of one
application that do not know about each other — for example, two plugins
of one host application, each with its own Stack and account.

The shared `validate_persistence_id` rule rejects surrounding whitespace
with `InvalidArgument` at connection creation; it does not trim the value.

Set the value once per Stack with Rust `StackBuilder::persistence_id`,
Python `Stack(persistence_id=...)`, C `ovstorage_set_stack_persistence_id`,
or C++ `Stack::set_persistence_id`.
For stacks loaded from TOML, set `persistence_id` per connection in each
`[ovstorage.connections.config]` table. Python `Stack.from_config()` does
not accept a stack-level `persistence_id` option.

The Stack supplies the stack-level value to connections
whose backend kind declares `persistence_id`; an explicit per-connection
value, including an empty string, takes precedence over the stack-level value.
See the [eligibility and precedence rules](plugin-services-client.md#stored-credentials-are-shared-by-persistence_id)
for host-specific limits on stack-level propagation.
Adding or changing the effective `persistence_id` changes the stored
credential key, so existing connections must sign in again.
Any refresh token under the previous key remains stored; the connection
using the new key does not reference it. The host application or operator
that manages the secret store is responsible for removing unused entries;
changing `persistence_id` does not delete them.

The secret store is the source of truth. At each refresh wake, the connection
re-reads its durable record under the host's cross-process refresh lock:

- **Unchanged:** use the current refresh token when a grant is due.
- **Changed:** adopt the stored credential and its expirations. A usable access
  token can serve requests immediately. If the stored access cannot be used,
  a working connection keeps its current access and remembers a rotated refresh
  credential only when the sign-in generation is unchanged. A new sign-in
  generation requires a grant before adopting the new credential, even while
  the current access still works. Within one sign-in, it grants when its access
  needs refreshing, after a 401, or while parked.
- **Gone:** stop using the removed refresh token. If the access-token expiry is
  known, keep serving until that deadline, then wait for a new sign-in. Without
  a known expiry, the token can keep serving until the server rejects it;
  deletion alone sets no client-side deadline.
- **Read failed:** preserve the in-memory credential and retry later; a failed
  read does not mean the record is gone.

A refresh writes the complete record atomically only if the stored generation
still matches the one it read. A connection with no stored record writes only
if the key is still absent. This compare-and-swap is emulated with a read and
write under the existing host refresh lock, without a plugin ABI extension.
A conflict preserves the peer's record; the connection adopts that record
instead of overwriting it. A completed interactive sign-in publishes the
chosen credential unconditionally under the same lock.

Adoption performs no account identity check. A process restarting with this
key also resumes whichever credential the store holds; a running connection
uses the same rule. For connections to the same endpoint and client,
`persistence_id` is the only account separator and the credential-sharing
boundary. Giving two different accounts the same `persistence_id` is an
operator configuration error: either connection can adopt the other's account.
Use distinct, stable values for accounts that must stay separate.

This applies across processes as well as across Stacks. A daemon and a CLI
sharing the same durable key converge on whatever credential the store holds.
If another process removes it, a connection with a known access-token expiry
keeps serving until that deadline, then waits for a new sign-in. Without a known
expiry, it can keep serving until the server rejects the token. The timer keeps
checking the store, parks at most once per episode, and never latches
`AuthFailed` or permanently fails the connection. A later stored credential can
resume it. A parked connection with a stable key observes the store every
`min_refresh_delay` (30 seconds by default), including before its first stored
credential. An authenticated connection without a known access-token expiry
uses this cadence only after it has held a stored credential.
An unchanged record on these observation wakes does not trigger a grant.
A working connection also observes a changed refresh-only record from the same
sign-in without granting or writing another generation. A new sign-in generation
triggers adoption on the next observation wake, so a shared daemon follows a
CLI's account change without waiting for a 401.

If a connection has never held a stored credential, its first sign-in can
succeed only in memory when persistence fails. Without a known access expiry,
this authenticated state has no store-observation or persistence-retry timer,
even with persistence debt. It does not automatically discover a peer sign-in.
After restoring storage, sign in again to establish a stored credential; a
successful recovery triggered by a backend authentication error can also
persist it. After a restart, another sign-in is needed if the store contains no
usable credential.

Upgrading from the legacy single-field layout requires one interactive sign-in.
The legacy `refresh_token` and `identity_binding` fields are never read or
migrated into the stored pair. Writing the new pair during sign-in leaves
these fields in place under the same key; a later durable delete or purge
removes them.

A real trust boundary requires process separation. The broker provides a
process boundary but is
[not recommended for new deployments](#broker-storage-plugin-kind-broker).
There is no recommended broker-based path for new deployments. Existing
deployments can use the [broker operator guide](../broker-operator/README.md),
with separate `ovstorage-broker` deployments for separate trust scopes.
`persistence_id` provides credential hygiene within an application, not
isolation from code sharing its process.

If the secret store remains unavailable through the bounded write retries,
the connection keeps the refreshed credential in memory and records persistence
debt. `secret persist failed after all retries` warns that the store does not
hold the successor. A later successful durable write clears the debt. A
conditional-write conflict instead adopts the peer's record and is not a
store failure.

`connection torn down with outstanding credential persist-debt` warns that the
connection ended before its successor was stored or its durable credential was
successfully deleted. A restart can encounter a spent refresh token in that
case; use an interactive sign-in to establish a fresh credential. A hard crash
can leave the same condition without a teardown warning.

### Token reads by the stack owner

A broker connection reached through discovery reports the realm `discovery:<broker origin>/` in `Connection.realm`; the realm rests on the configured broker origin. A direct endpoint reports none. The stack owner's credential authority (`ovstorage_get_access_token`, `ovstorage::CredentialAuthority::token_for`) reads the connection's current OIDC access token, refreshing it first inside the refresh skew, and `ovstorage_watch_tokens` reports `Rotated` and `Revoked` changes as the connection signs in, refreshes, takes new credentials, parks, or is removed. A static token file is not an access token the plugin manages, so a read answers `Unsupported`; a parked connection answers `AuthRequired`. The broker daemon's authorization layer refuses token reads.

### Signing out

Signing out has two host-facing operations:

1. **Drop the local session:** drop or close the Stack. Nothing durable
   changes; another connection can resume the stored credential.
2. **Forget the stored credential on this machine:** call
   `remove_connection`. The credential may remain stored if another live
   connection in the same connection set shares its stable id, or if the
   durable delete fails; the latter failure is recorded but does not make
   removal fail. When deletion runs and succeeds, the stored credential is
   gone from this machine. This does not revoke tokens already issued: they
   remain valid at the identity provider until they expire, and
   other processes on this machine may keep serving until their access tokens
   expire or the server rejects them. To invalidate credentials at the
   provider, use its revocation or account tools.

Deletion retains the non-secret `oauth_pair_generation` entry under the same
key. This generation watermark prevents a later sign-in from reusing a deleted
pair's generation, so a stale refresh cannot overwrite it. Keep the watermark
when cleaning up secret-store entries. If deletion encounters an unreadable
generation, it retains an exhausted watermark and future writes to that key
fail closed with `CredentialUnavailable` (`OAuth pair generation exhausted`).
Interactive sign-in can still succeed and serve requests from memory, but its
credential is not saved; restarting requires another sign-in. The logs report
`broker: interactive refresh-token persist failed; durable store not updated (memory authoritative)`
on target `ovstorage.broker.auth`, and
`interactive credential reconciliation failed` on target `ovstorage.connection`.
After removing the corrupt credential, choose a new `persistence_id` and sign in
again to resume durable storage.

### Redirect authentication and transport trust

A `Redirect` carries whatever authentication the upstream backend put
on it — usually a signature in the URL query, but a header for Azure
under Entra OAuth and for Nucleus LFT. The plugin never forwards the
broker bearer token to those targets.

The plugin does not pin certificates and does not accept operator
overrides for the gRPC endpoint, OIDC issuer, or client ID —
drift between an operator override and the broker's advertised state is
a class of bug the no-overrides commitment refuses by construction.
Operators with stricter trust postures deploy custom CAs into the
system trust store.

TLS termination, mTLS client-cert validation, and listener authn
(peer credentials, signed or trusted-proxy JWT, forwarded headers, and
mTLS) all live on the broker daemon; plugin-broker is
the client side and authenticates with whatever the broker's listener
mode requires. Broker operator concerns — listener authn mode
selection, TLS cert provisioning, policy management, observability —
are owned by the [broker-operator persona](../broker-operator/README.md).

## Cancellation contract

This plugin's Layer methods accept `cancel: Option<CancellationToken>`.
The Layer ABI propagates the host token across the cdylib boundary,
but this plugin does **not** yet select on it inside gRPC client
futures, discovery fetches, or the mpsc-backed streaming bridges;
cancellation there relies on dropping futures and closing streams.
Plugins SHOULD also bound work with an internal deadline. Brokered
routes inherit this property — a
`Layer::read` call against a wedged upstream backend pins the
caller's outer timeout rather than the host's `CancellationToken`.
