# Nucleus plugin (`nucleus`)

The `nucleus` plugin: a first-party `Backend` implementation against
NVIDIA Omniverse Nucleus, the content-collaboration server for the
Omniverse platform. Lives in
`ovstorage-nucleus/ovstorage-plugin-nucleus/` and compiles as
a cdylib loaded through the C ABI declared by `ovstorage-plugin`. The
plugin speaks Nucleus's native `omni1` protocol directly — there is
no third-party Nucleus SDK in the stack. Discovery and auth flow
over Nucleus's short-lived **SOWS** WebSocket transport; the
long-lived storage `Connection` socket uses **ConnLib** framing.
Bulk-bytes payloads ride a separate **LFT** (Large File Transfer)
HTTP side-channel rather than the WebSocket control channel. The
`omni1` IDL at `ovstorage-nucleus/nucleus-client/omni1.idl.ts`
is the source of truth for wire shapes; the
`nucleus-{auth,client,codegen,discovery,transport}` support crates
compile the IDL into typed Rust clients.

## Public surface

- **Schemes**: `omniverse://server[:port]/path`. The path is
  canonicalized like every other scheme's — escapes decoded, dot
  segments resolved, runs of `/` collapsed — so the server never sees a
  spelling ovstorage would resolve differently.
- **Descriptor**: `kind = "nucleus"`,
  `display_name = "Nucleus"`,
  `supports_runtime_add = true`.
- **Config keys** (see `nucleus_config_schema()` in `src/config.rs`):
  - `server` (**required**, `Text`, `host[:port]`): the Nucleus
    server. Validated by the plugin and lowercased into the
    canonical root.
  - `endpoint` (optional, `Url`): SOWS discovery override for
    production session establishment.
  - `prefix` (optional, `Text`, default `/`): Nucleus path prefix
    scoping which paths this backend instance serves. Write the path
    literally: it is a bare, decoded path rather than a URL, so `%`, a
    space, `?` and `#` are ordinary bytes in a folder name and a prefix
    containing them loads. It is
    compared against the path a request resolves to, so a spelling
    that normalizes to a different path — a doubled separator, a dot
    segment — names a scope no request can reach; such a prefix is
    refused at connection creation with the path it resolves to in the
    message, rather than accepted into a connection that answers
    `NoRoute` for everything beneath it.
  - `use_lft` (optional, `Bool`, default `true`): gates the LFT
    redirect path and the `LftClient`-backed bulk-bytes branches.
  - `persistence_id` (optional, `Text`): durable account
    discriminator. Set it when two connections point at one server
    but are meant for different accounts, and give each its own
    value (`alice-work`, `ci-runner`). This includes two components of
    one application that do not know about each other, such as two plugins
    of one host application with separate Stacks. It is a durable key, not a
    label — choose it once and leave it, since changing it moves the
    connection to a fresh credential and requires signing in again.
    The shared `validate_persistence_id` rule rejects surrounding whitespace
    with `InvalidArgument` at connection creation; it does not trim the value.
  A hash of the backend kind, non-secret config (excluding product
  metadata), and `display_name` forms the stable connection identity used
  for refresh-token persistence, and
  `persistence_id` is the discriminator to reach for when separating
  same-server SSO connections.

  <a id="configuration-change-caveat"></a>

  Note the Nucleus-specific caveat: because the stable identity hashes
  the non-secret config (excluding product metadata) *and* `display_name`,
  any change to those hashed values
  moves this connection to a fresh secret-store entry and orphans the old
  one — renaming a connection, adding `persistence_id` to an existing
  connection, or setting `persistence_id = ""` on a connection whose
  config omitted the key all cost one interactive sign-in. (The
  `omniverse-storage-service` and `broker` plugins key only on the
  endpoint, OIDC client, and `persistence_id`, so a rename is free
  there.) Choose these values when the connection is created.
  The host application or operator that manages the secret store is
  responsible for removing unused entries; changing these values does
  not delete them.
- **Credential methods.** Nucleus's auth shape predates the unified
  OAuth model used by the Omniverse Storage Service and the
  cloud backends; the descriptor exposes four user-selectable
  credential methods (see `nucleus_credential_methods()` and
  `nucleus_credential_schema()` in `src/config.rs`):
  - **`access_token`** — an already-issued Nucleus access token. The plugin
    passes it directly to ConnLib `Connection::authorize_token` without a
    SOWS credential exchange. The caller supplies a replacement when the
    token expires.
  - **`sso`** — Single sign-on (browser). Recommended. Binds no
    credential fields; the user authenticates by opening a URL in
    their browser and nothing secret is stored in connection
    config. See the Discovery and auth section below for the
    nonce-subscription mechanics.
  - **`userpass`** — Username and password. Binds the `username`
    and `password` credential fields; drives the omni1
    `Credentials::auth` flow. For service accounts and headless
    deployments.
  - **`api_token`** — API token. Binds a single `api_token`
    credential field; drives `Tokens::auth_with_api_token`. Takes
    precedence over `username` / `password` and is the recommended
    automation path. The `Auth` envelope's `username` field is
    recorded as the authenticated principal.

  Successful authentication via `sso` yields a refresh token stored in an
  atomic `oauth_pair` record through the host's `secret_put` callback.
  A later connection can resume it when its derived key is unchanged
  (see the caveat above) and the host's store retains the record.

  SSO (`SSO::*`) and DeviceFlow (`DeviceFlow::*`) are declared as
  target / deferred flows in the experiment surface; they are not
  wired today.

## Discovery and auth

Connection setup is two-stage. The plugin first opens a short-lived
SOWS transport against the configured `server` (or the `endpoint`
override) and queries Nucleus's discovery surface
(`DiscoverySearch::find`) for the three interfaces it speaks: the
auth-side `Credentials` and `Tokens`, plus the storage-side
`Connection` interface that hosts the path / asset / object /
versioning / mount methods (the `omni1.idl.ts` shape). Each query
returns a transport descriptor; the plugin opens one transport
connection per interface. `Profiles`, `SSO`, `DeviceFlow`, and
`ServerFeatures` are not queried today — those flows are not wired.

The auth handshake (`handshake::{establish_access_token,
establish_api_token, establish_username_password, establish_interactive_auth}`)
returns
an `Auth` envelope
`{ status, access_token, refresh_token, username, profile, nonce }`.
For `access_token`, discovery queries only the storage-side `Connection`
interface: the supplied token is already an access token, so the plugin does
not query `Credentials` or `Tokens`, and passes it unchanged to
`Connection::authorize_token`. The other methods discover the auth-side
interfaces as needed, then the plugin opens the long-lived storage
`Connection` socket over ConnLib framing and calls
`Connection::authorize_token(token, version, client_capabilities)`.
Connection discovery and authorization both send Client Library 2's 42
minimum capabilities, raising only `subscribe_list` to level 1 so watches
can receive checkpoint-change events and entries can carry an optional
`checkpoint_count`.
The response (`Auth`) carries a `connection_id` (echoed on every
LFT request as `X-OV-Connection-ID`), an optional
`connection_id_signature` (sent as `Connection-Token` /
`Connection-Signature`), a ConnLib session token (sent as
`Authorization-Token` on LFT), `lft_address`, `lft_threshold`,
`multipart_chunk_size`, `max_chunk_size`, `max_in_flight_requests`,
and `super_user`. The plugin captures these for the connection's
lifetime.

Cold-start interactive auth (`establish_interactive_auth`, used by
the `sso` credential method) registers a one-shot login intent via
`Tokens::subscribe`, receives a server-generated `nonce`, and
surfaces `AuthEvent::OpenBrowser` with the Nucleus login URL
annotated `?nonce=<nonce>` so the host UI can open it. The second
response on the same subscription carries the authentication
result. `Progress`, `Succeeded`, `Failed`, and `Cancelled` ride the
same `AuthEvent` stream the host already consumes. The plugin
never touches raw passwords or 2FA challenges on this path.
At connection registration, `ConnectionSet` loads the `oauth_pair` record
for the durable key and adopts its refresh token without an account identity
check. Warm continuation rediscovers
`tokens_url` from scratch and defers to `refresh_session` for the
refresh-token grant. The set serializes load, one-time-token rotation,
and successor persistence under the stable identity's cross-process
lock; the per-shared token-generation epoch additionally collapses
concurrent in-process recovery calls.
Caller-supplied `access_token` sessions do not have a refresh-token grant;
when the data path reports `AuthExpired`, provide a replacement
`access_token` through the connection credential update flow.

## Signed-in fallback

By default an `omniverse://<host>/path` address that no connection serves
returns `NoRoute`. A direct host can grant its Nucleus layer read-only
access to unconfigured servers. An omitted or empty grant keeps the fallback
off. The only accepted scheme is `omniverse`.

```toml
[ovstorage.layers.nucleus]
signed_in_fallback = ["omniverse"]
signed_in_fallback_max_sessions = 64       # default, 1 to 100000
signed_in_fallback_mints_per_minute = 120  # default, 1 to 1000000
```

The layer publishes a hidden `omniverse:///` root with the marker
`org.omniverse.ovstorage/scheme-fallback = "signed-in"` in its
`user_metadata`. After every configured prefix misses, the shared route
table uses this root for eligible addresses, including in `root_info_for`.
Reads can use a checkpoint address returned by `list_versions` or
`get_latest_version`. The signed-in route accepts `?&N`, `?checkpoint=N`,
`?N` and `?branch&N`, where `N` is an unsigned checkpoint number.
A fallback address with a username or
password returns `InvalidArgument` before the layer looks up a session.

The first read registers one connection for the host, even when several
reads arrive together. It appears in `list_connections` as
`Nucleus <host> (signed-in fallback)` with `visible = false`.
The layer resumes a stored sign-in for that server when its credential
key matches. Otherwise the read returns `AuthRequired` with the connection
ID. The host passes that ID and its interactive capability to
`authenticate_connection`, consumes the sign-in events, and retries the
read after success, just as for a configured connection. Browser and
headless (device-code-capable) hosts both receive the Nucleus login URL.
A host without interactive capability sees `AuthRequired`.
If the server rejects an existing session, the read returns `AuthRequired`
for an unauthenticated session or `AuthExpired` when silent refresh cannot
recover an expired token. Both errors give the host the connection ID for
`authenticate_connection`.

Only sign-in outcomes from a live fallback connection update the server's backoff. After a refused, failed or cancelled sign-in on that connection, reads for the server return `CredentialUnavailable` for 60 seconds without contacting the server. Dropping an unfinished sign-in stream counts as cancellation. LRU eviction preserves the deadline, and the error gives the remaining wait. The host can explicitly sign in during that interval. The read is refused for want of a credential, so the backoff answers with an authentication code rather than an outage code: a `byte_cache` placed directly over the Nucleus layer passes the error through instead of serving content it cached for the server, and a retry layer does not repeat the read. A `metadata_cache` between the `byte_cache` and the Nucleus layer can answer the `byte_cache`'s `stat` from a row it kept while the connection was signed in, and the `byte_cache` then serves the body it holds. The backoff error carries no connection ID, and unlike `AuthRequired` and `AuthExpired` it does not ask the host to sign in. The hidden connection's `last_attempt` keeps the error of the refused, failed or cancelled attempt.

Even after sign-in, mutations and `watch_directory` return
`Unsupported` with a next action naming the server root (`omniverse://<host>/`).
`check_access` denies every requested write, delete and metadata update,
even when the server ACL permits it. When the server supplies an ACL,
stat and list report only the read permission it grants. An LFT redirect must
match the scheme, host and port of the session's LFT endpoint. The endpoint must
use the addressed Nucleus host, but its port may differ from the Nucleus port.
Redirects require HTTPS unless Nucleus discovery treats that host as local.
Even for a local host, an HTTP LFT origin requires a cleartext (`ws`) session.
The fallback refuses redirects to instance-metadata hosts, including link-local
addresses, even when they match the session's LFT origin.
A fallback read returns `PermissionDenied` for a redirect outside these rules.
Adding an explicit connection for that host takes over the route and retires
the hidden connection.
If the credential store fails to delete a stored sign-in during explicit
removal, `remove_connection` still reports success. A later read of that
server can resume the surviving sign-in.

The layer reports registration, auth updates and retirement through the
usual connection events. After each failed or cancelled interactive sign-in,
including a terminal stream error, the hidden connection reports `AwaitingAuth`.
Its `Updated` event carries the latest attempt in `last_attempt`, even after
repeated failures. If the credential-store lock prevents a sign-in from
committing, reads return `AuthRequired` with the connection ID after the
backoff expires. A successful sign-in enables reads again.

At the session limit the layer retires the least recently used connection.
If a read needs sign-in and its session has been retired, it returns a
retryable `Transient` error. Retry the read to resolve the current connection.
The per-minute budget counts new session build attempts. Once exhausted,
new builds return retryable `ResourceExhausted` while resident sessions
remain available. Before building a session, the layer checks the server
and its normalized discovery URL for a literal instance-metadata host and
returns `PermissionDenied` on a match. The same check applies to the
`Credentials`, `Tokens` and `Connection` URLs advertised by discovery and
to the browser login URL after hostname substitution. Service URLs require
`wss` and the login URL requires `https`. Destinations that Nucleus discovery
classifies as local, such as loopback addresses, may use `ws` and `http`
respectively. When resuming a stored sign-in, the plugin checks the destinations
before sending the server's refresh token. A metadata or TLS refusal records a
`PreconditionFailed` attempt and preserves the stored sign-in. IP addresses
obtained through DNS resolution are outside this check.

All `signed_in_fallback*` keys belong on the layer. A connection request
that carries one returns `InvalidArgument` naming the key.

## URL handling

Nucleus URLs follow `omniverse://<server>[:<port>]/<path>`. The
configured `server` is authoritative; the connection-registration
path rejects a route whose URL authority contradicts it. Literal
`..`, `.` and doubled slashes never reach the server: canonicalization
resolves them before the plugin is called, so such a path names the
node it resolves to rather than reaching the server to be judged
there. A path whose
bytes are not valid UTF-8 has no omni1 wire spelling and is rejected
with `InvalidArgument`.

An address written with a fragment names the node without it. The
plugin does not reject one: canonicalization strips the fragment
before the plugin is called, so any such check could not fire.

Checkpoint pins use Nucleus's native query form
`?<branch>&<checkpoint>`. Branch support never shipped in practice,
so the common spelling is an empty branch plus checkpoint — for
example `foo.usd?&3` parses into
`PathAtVersion { path: "foo.usd", branch: None, checkpoint: Some(3) }`.
The pin keeps its RFC-canonical spelling through route translation,
whether the caller typed it or got it back from `list_versions`. Each `list_versions` item, and the item `get_latest_version` returns, also carries the checkpoint's message verbatim (including an empty string) under the `checkpoint.message` system-metadata key when present; when the checkpoint has no message, the key is absent. On a checkpoint-pinned address the message is optional: when `get_checkpoints` fails or does not list the pinned checkpoint, `get_latest_version` still returns the version, without the key. A `list_versions` item then has `system_metadata` `None`; a `get_latest_version` item keeps any [stat-derived keys](#system-metadata).

Branch names in `?branch&N` selectors are UTF-8 text percent-encoded once (including literal `%` and `&`) and percent-decoded once for the Nucleus wire; literal `+` is not a space. For a saved pin whose branch name contains literal percent-escape text, use `%25` for the literal percent: `?release%252Bfix&7` selects `release%2Bfix`, whereas `?release%2Bfix&7` selects `release+fix`.

`ObjectInfo.versioned_address` uses the same form. A `stat` or `list` with
`versioned_address` set costs one `get_checkpoints` plus one `stat2` at the
newest checkpoint per file (per file entry, on `list`) and reports the file
pinned at that checkpoint with that checkpoint's own facts, so a save landing
between the two calls cannot leave the pin naming newer bytes than the etag
and size describe; a `stat` of an address that already carries a
`?branch&checkpoint` pin echoes its canonical query without either call. Folders, and files
with no checkpoints, answer `None` and keep their head facts.

Mutating ops — `write`, `write_stream`, `write_redirect`, `delete`,
`copy(destination)`, `rename(both endpoints)`, `update_metadata`,
`create_directory`, and `delete_directory` — refuse any URL that
pins a checkpoint with `InvalidArgument` rather than silently
dropping the pin and writing to head. Read-side ops (`stat`, `read`,
`list_versions`) honour the checkpoint pin on the wire.

## System metadata

`ObjectInfo.system_metadata` carries server facts that have no typed
field. Every value is a string. When an item has none of these keys,
`system_metadata` is `None`.

| Key | Source | Carried by |
|---|---|---|
| `created` | `Stat2Result.created`, as the server spells it | items built from a `stat2`: `stat`, a `list` file entry pinned through `versioned_address`, `get_latest_version` |
| `created_by` | `Stat2Result.created_by` | same |
| `modified` | `Stat2Result.modified`, as the server spells it | same |
| `modified_by` | `Stat2Result.modified_by` | same |
| `locked_by` | `Stat2Result.locked_by` | same |
| `lock_owner` | `Stat2Result.lock_owner` | same |
| `lock_etag` | `Stat2Result.lock_etag` | same |
| `lock_time` | `Stat2Result.lock_time` (`uint64`), in decimal | same |
| `lock_duration` | `Stat2Result.lock_duration` (`float`), in decimal | same |
| `checkpoint.message` | `Checkpoint.message` from `get_checkpoints`, verbatim, including an empty string | `list_versions` items and `get_latest_version` |

Each key is present only when the server reports its field. `modified_by`
also fills `ObjectInfo.modified_by`, which falls back to `created_by` when
the server reports only that. A `list` entry keeps its `list2` facts and
carries none of these keys unless `versioned_address` pins it to a
checkpoint.

## Precondition shape

The only mutating omni1 method that carries a per-path conditional
is `update_asset`, whose conditional field is an **etag** — not a
checkpoint number. The other mutating IDL structs (`delete2`,
`copy2`, `rename2`, `update_metadata`'s wire shape) carry no
per-path conditional at all.

The plugin maps the Layer precondition fields onto the wire:

- `WriteOptions::if_dest = IfDestExists::MatchEtag(etag)` →
  `update_asset`'s etag conditional. The etag value is opaque to
  the Layer — Nucleus uses its own ETag string format.
- `WriteOptions::if_dest = IfDestExists::Fail` → create-only
  semantics (`create_asset` rather than `update_asset`).
- `ReadOptions::if_match` (etag) → checked by the plugin, not sent. omni1 has no read precondition: `read_asset_version`'s `etag` argument is a history cursor, and a cursor naming the current version returns no content. The plugin reads without one and compares the pin with the etag of the content frame it returns, before any byte or LFT redirect is handed out. A mismatch returns `PreconditionFailed` carrying that etag in `ErrorContext::Identity`. A pin is enforced only where the answer reports an etag: an answer without one (an entry under a mount) offers nothing to compare, so the read is served, the rule the http plugin and the redirect follower apply to a response without an `ETag`.
- `DeleteOptions::if_match`, `UpdateMetadataOptions::if_match`,
  `CopyOptions::{if_source,if_dest}`,
  `RenameOptions::{if_source,if_dest}` → `Unsupported` (the
  underlying omni1 RPCs carry no conditional fields).

omni1 etags are `Strong` in object metadata. The server mints every etag from one server-wide counter, kept in its metadata database, when an asset's content changes, so within one history of that database an etag is never issued again for other bytes: a copy or rename carries the etag along with identical content, and restoring a checkpoint as the current version mints a new one. Equal etags at one address therefore name the same bytes, which is what the byte cache keys content on, so Nucleus reads fill it and are served from it. `stat`, `list`, `read`, `get_latest_version` and `write` results report an etag this way. An empty etag, there or in a `watch_directory` event, is reported as no etag. Entries under a mount (S3-backed virtual folders) carry no etag on `stat`, `list` or `read`; they report none, and the byte cache does not store them.

The guarantee does not survive a reset of that database. Restoring the server's metadata from a snapshot, or reinstalling the server at the same address, restarts the counter, so an etag minted afterwards can repeat one minted before for other bytes, and a byte cache that kept content under the earlier etag serves that content as current. After either, clear the byte caches of the server's clients.

A purged or older checkpoint surfaces as `NotFound`. A stale etag on `update_asset` returns Nucleus's `InvalidETag`, which the plugin maps to `PreconditionFailed`, the code a refused read pin returns too; `ObjectModified` is reserved for a change detected after bytes begin to flow. The read-side checkpoint pin is part of the resolved address, not `if_match` — it is preserved through the URL.

## Layer-to-omni1 mapping

| Layer method | omni1 RPC |
|---|---|
| `instantiate` | (no remote call; validates the connection config, deferred auth/authorize to first data-path call) |
| `stat` | `Connection::stat2(PathAtVersion)` → `Stat2Result` (`size`, `etag`, `transaction_id`, `hash_*`, `acl`, lock state, checkpoint flag). Without a trailing slash, the plugin probes the file spelling first and tries the folder spelling only if the file probe fails. A file takes one `stat2` round trip, and a folder or missing path takes two sequential round trips. With a trailing slash, the plugin probes the folder spelling once. With `StatOptions::versioned_address` set, one `get_checkpoints` plus one `stat2` at the newest checkpoint add `versioned_address` (`?<branch>&<newest checkpoint_id>`) for a file and report that checkpoint's facts; a `?branch&checkpoint` pin is echoed without either call; folders and files without checkpoints answer `None`. |
| `read` (asset, inline) | `Connection::read_asset_version(PathAtVersion)`, never with the `etag` cursor — the `OK` frame's inline `content` for sub-threshold payloads. The server closes every successful answer with a `Latest` frame that carries no content; an answer that opens with it holds no content frame and returns `Transient`, never an empty read. An empty asset is an `OK` frame without content. The plugin reads only the first frame, as the Client Library does; omni1 delta updates are not written, so that frame is the asset's content. |
| `read` (asset, LFT) | `Connection::read_asset_version` returns `uri_redirection` → `ReadResult::Redirect` with connection headers on the session's own LFT origin (`connection`), or only the configured `User-Agent` off-origin (`unspecified`). A `wss` session refuses a read to its own HTTP LFT origin. |
| `write` / `write_stream` (asset, inline) | `Connection::create_asset` / `update_asset(PathAtBranch, content?, content_id?, ...)` with bytes inline; a write without an etag precondition creates missing ancestors via `create_directory` first (tracked per connection) |
| `write_redirect` + `continue_write` | LFT presigned-PUT: `LftClient::generate_upload` mints one `WriteRedirect` per call; `continue_write` finalises via `create_asset` / `update_asset` with `content_id` set; for a write without an etag precondition, both the mint and the finalize create missing ancestors via `create_directory` first (tracked per connection) |
| `delete` | `Connection::delete2(PathAtVersion[])` — batched on the wire, single-path through the Layer; non-recursive |
| `list` | `Connection::list2(path, branches?, path_types?, show_hidden?)` → `List2Response.entries[]`; one-level only. With `ListOptions::versioned_address` set, one `get_checkpoints` plus one `stat2` per file entry (2N round-trips) fill `versioned_address` and replace the entry's facts with the pinned checkpoint's; folders answer `None`. |
| `list_versions` | `Connection::get_checkpoints(PathAtBranch)` → `Checkpoint[]` (`checkpoint_id: uint64`, `message`); newest-first; `versioned_address` equals each item's own address; each item carries the checkpoint's `message` verbatim as `checkpoint.message` system metadata (including an empty string); the key is absent when the checkpoint has no message |
| `get_latest_version` | Unpinned: one `get_checkpoints` to choose the most recent checkpoint, then one `stat2` at it; `Unsupported` when no checkpoints. Pinned: one `stat2` at the requested checkpoint, then one `get_checkpoints` for its message, whose failure leaves the key absent. `versioned_address` equals the returned address; the item carries that checkpoint's `message` as `checkpoint.message` system metadata exactly as `list_versions` does, beside the `stat2`-derived keys |
| `create_directory` | `Connection::create_directory(PathAtBranch)`, always issued for a requested target other than the root, which always exists; creates missing ancestors and is idempotent: the target's `ALREADY_EXISTS` is confirmed by one `stat2` and stays `AlreadyExists` when the node is a file |
| `delete_directory` | `Connection::delete2` of an empty directory; non-recursive (recursive returns `Unsupported`; the host walks) |
| `copy` | `Connection::copy2(PathsToCopy[])` — single-pair; on `NotFound`, confirms the source with `stat2`, then creates missing ancestors of the destination via `create_directory` and re-issues the pair once |
| `rename` | `Connection::rename2(PathsToRename[])` — single-pair, atomic per pair; on `NotFound`, confirms the source with `stat2`, then creates missing ancestors of the destination via `create_directory` and re-issues the pair once |
| `update_metadata` | `Unsupported` — omni1 has no caller-owned key/value metadata surface |
| `check_access` | `Connection::get_acl_resolved` filtered to the authenticated principal captured from `Connection::authorize_token` |
| `watch_directory` | `Connection::subscribe_list(PathAtBranch)` — one-level; iterator pumped on a dedicated OS thread |
| `address_roots` | static `vec![config.root]` (no `get_mount_info` integration) |

The plugin uses the v2 / asset / object methods exclusively, never
the deprecated single-arg variants. Single-address watches
(`subscribe_read_asset` / `subscribe_read_object`), omni-object
reads/writes (`create_object` / `update_object`), content-addressed
write fast-paths (`*_with_hash`), and `get_mount_info`-driven
dynamic address roots are not wired today.

The directory verbs — `create_directory`, `delete_directory`, `list`
and `watch_directory` — append a trailing `/` to the resolved path
before it goes on the wire, because `x` and `x/` name one node to the
Layer but not to omni1. Without it,
`delete_directory("omniverse://srv/docs")` would target the **file**
`/docs` rather than the folder `/docs/`, and a slashless `list` could
return a sibling named `docsx` among its entries.

### Missing ancestors

A write creates its path. Before a write's `create_asset` — on the
inline path, at the LFT mint in `write_redirect`, and at the finalize
in `continue_write` — the plugin ensures the destination's parent
folder exists with omni1 `create_directory`. It walks upward
deepest-first only when the server answers `NOT_EXIST`, never above
the connection's configured `prefix` and never to the root;
`ALREADY_EXISTS` on an ancestor is treated as success. A
per-connection fixed-capacity set (4096 entries, cleared wholesale
when full; no LRU, no TTL) records the directories this connection
knows to be folders, so the ancestor call is issued once per
directory rather than once per file. A folder the walk created is
remembered at once; a parent that answered `ALREADY_EXISTS` — a node
of any type — is remembered only once a write beneath it succeeds, so
a file-shaped path is asked about again rather than trusted. A folder
this connection deletes or renames away is forgotten, together with
everything beneath it. Concurrent writers into one
fresh tree each issue the ancestor call; it is idempotent and there
is no in-flight de-duplication. `IfDestExists::MatchEtag` writes skip
ancestor handling on every write path, because the target must exist
for the etag to match.

The ancestor call is a precursor, not a precondition. If the server
refuses it for any reason other than a missing level — a principal
that may write assets but not create folders, a transport fault — the
write proceeds, nothing is remembered, and the server's answer to the
write itself is what the caller sees. A write therefore never requires
folder-create rights on a parent that already exists. The one
exception is a level the server reports missing that the walk cannot
create, above the `prefix` or the root itself: the write would answer
the same `NotFound`, so it surfaces before the body is sent.

The set can go stale when another client removes a directory. If the
commit answers `NotFound` and the parent had been answered from the
set, the plugin forgets the entry, re-ensures the ancestors live, and
retries the commit once: the folder exists after the re-ensure whether
this writer created it or another writer racing on the same stale
entry did, and the server does not say which. A `NotFound` unrelated to
the ancestors therefore costs one re-send, on this path only. When the
parent was confirmed live in the same call there is no retry. The
re-ensure is a recovery attempt, not the operation the caller asked
for: if it fails, the commit's own error is returned unchanged. The
wire call borrows the body, so the retry holds no second copy of it.

`copy2` and `rename2` carry no body, so their destination folder is
created lazily: the pair is issued first, and only a `NotFound` answer
triggers the same forget, re-ensure and single re-issue. Because omni1
answers one `NotFound` for a missing source and a missing destination
folder alike, the source is first probed with `stat2` in both
spellings; a missing source the probe can confirm surfaces as that
`NotFound` with nothing
created. A copy or rename that fails for any other reason leaves no
folder behind.

The public `create_directory` verb is recursive and idempotent: it
always issues the RPC for the requested target and creates missing
ancestors. An `ALREADY_EXISTS` answer for the target itself is
confirmed with one `stat2` in the directory spelling; a folder is the
idempotent success and is remembered, while a file at that path keeps
the server's `AlreadyExists` and is never remembered as a folder. The
root always exists, so `create_directory` on it succeeds with no RPC.

## Streaming guarantees

An LFT redirect declares the omni1 etag from its `read_asset_version` frame as
`ObjectInfo.etag` with `Strong` strength, so the byte cache stores the object
as it does for inline reads. When the caller supplies that etag as `if_match`,
the plugin checks it before returning the redirect, and the follower checks
it again before exposing bytes.

The LFT HTTP response carries neither `ETag` nor `Last-Modified`. The follower
uses the declared strong omni1 etag to resume after a mid-stream failure and
to fetch eligible reads in parallel ranged parts. A re-minted redirect must
declare the same strong etag or the read fails with `ObjectModified`. See
the [configuration guide](../configuration.md) for `parallel_read_part_bytes`
and `parallel_read_max_in_flight`.

For an entry under a mount, the redirect has no omni1 etag. Without a
validator, the follower serves the read as one stream, cannot resume it, and
has no etag against which to check a caller's pin.

`write_redirect` emits one `WriteRedirect` per LFT part, all of them
against the single upload URL minted by `LftClient::generate_upload`.
The part count is `ceil(size / part_size)`, so a body no larger than
one part collapses to a single redirect and a zero-length body still
emits one. The part size is the server-advertised
`multipart_chunk_size` from the `Auth` envelope (5 MiB when the
server omits it), clamped down to 20 MiB when a deployment advertises
more, since the LFT server's per-PUT cap is 24 MiB. Each part carries
its own `Content-Start`, from which the server derives
`part_number = Content-Start / Multipart-Chunk-Size + 1`.
`continue_write` collects the captured responses and commits via
`create_asset` / `update_asset`.
Above-threshold true streaming via `write_stream` returns
`ErrorCode::Unsupported`, pointing the host at `write_redirect`;
the host materialises the body to memory or local file before
issuing the redirect. The non-LFT path drains the stream into memory,
bounded by
`clamp(the server's LFT threshold or 16 MiB, at most 64 MiB)`; a body
over that bound is refused rather than allocated in full.
True streaming PUTs through the LFT client
require `Body::Stream` propagation through `reqwest::Body`, which is
target work.

Range reads are not wired yet. The omni1 read methods themselves
have no range parameter, and this plugin currently rejects
`ReadOptions::range` with `Unsupported` before issuing the read.
Range-aware LFT downloads are target work once the redirect follower
can reliably carry `Range:` through that path.

LFT URLs and headers are bearer credentials for the redirect's
lifetime. The plugin marks their expiry, redacts URLs and auth
headers in errors / tracing, and never copies them into
`ObjectInfo`, cache metadata, or durable route state.

## Redirect credential scope

For a read, the plugin compares the server's `uri_redirection` with the
session's LFT endpoint by scheme, host and effective port. A match authorizes
the connection headers and the redirect declares `connection`. On an explicit
connection, a redirect to any other origin (a CDN, a presigned S3 URL or an
HTTP mount) carries only `User-Agent` when configured. It declares
`unspecified` because the server chooses the URL and may embed a signature
whose scope the plugin cannot determine.

A cleartext (`ws`) Nucleus session may use its own HTTP LFT origin. If a TLS
(`wss`) session receives a read redirect to its own HTTP LFT origin, the
plugin refuses the read before issuing the redirect. The `PermissionDenied`
message names the destination host and asks the operator to serve LFT over HTTPS.

This downgrade check applies only to reads. If a `wss` session advertises an
HTTP LFT endpoint, the plugin sends the connection headers in cleartext on
the upload setup POST to `/content/`. Each write-part PUT to that endpoint
also carries the connection headers. Serve LFT over HTTPS to protect them.

Same-origin reads and every part of a `write_redirect` batch declare
`connection`. Their `LftClient::auth_headers()` include the configured
`User-Agent` and the following session headers as available:

- `X-OV-Connection-ID` — the Nucleus `connection_id`;
- `Authorization-Token` — the ConnLib session token;
- `Connection-Token` / `Connection-Signature` — when the server issued a
  `connection_id_signature`;
- `Authorization: Bearer <access token>` — the account's Nucleus access
  token;
- `X-OV-Username` — the authenticated principal.

Write parts add `Content-ID`, `Content-Start`, `Multipart-Chunk-Size`
and `X-OV-URI` on top, which describe the transfer rather than
authorizing it.

A party that receives a `connection` redirect therefore holds the connection's
authentication, not a capability over one asset. That credential names
no path, so it is not confined to the object the redirect points at (the
`X-OV-URI` on a write part addresses the transfer, it does not bound
what the headers authorize); it does not expire
with the redirect, whose 5-minute `expires_at` bounds the URL rather
than the credential; and it lasts as long as the session token and the
access token do. The `connection_id` binding is a real constraint — a
token replayed outside its bound connection context is not directly
usable — but it is a constraint on *where* the credential works, not on
*what* it reaches.

So under a host running the default
`redirect_credential_disclosure = "refuse"`, a Nucleus LFT redirect is
never handed to a caller outside the host process, so a caller that
consumes `write_redirect` results directly is refused unless the host
sets the key to `allow`. On the read path the
host follows the redirect itself and returns the bytes as a stream, so
the read still succeeds; on the write path `write_redirect` is refused
and the body goes through the host instead. Setting the key to `allow`
hands over the server-chosen URL and, for a `connection` redirect,
the session headers. Clients receiving those headers must be as trusted
as the Nucleus account itself.

## ACL semantics

The Nucleus ACL is owned by the server. The plugin maps the
caller-effective ACL into the read-only
`ObjectInfo.effective_permissions` field and uses
`get_acl_resolved` to implement `check_access` when the
authenticated principal is known.

`Stat2Result.acl` carries the calling principal's `PathPermission`
set (`read` / `write` / `admin`). The plugin maps these onto
`EffectivePermissions`:

| `PathPermission` | `EffectivePermissions` |
|---|---|
| `read` | `READ` |
| `write` | READ, WRITE, DELETE, UPDATE_METADATA |
| `admin` | `EffectivePermissions::all()` |

Nucleus's `write` ACL bit grants mutate, delete, and metadata-update
on the object — there is no separate ACL split. When the
authenticated principal cannot be determined, `check_access`
denies all requested ops with `reason = "nucleus principal unknown"`
rather than over-granting via union. Group-based ACL entries are
not folded in because local group membership is not tracked;
superuser routing via `service_resolve_acl` is not wired.
`set_acl_v2` is not exposed through `update_metadata`.

## Capability bits

The backend advertises (true): `supports_if_match_write`,
`supports_no_overwrite_write`, `writes_are_atomic`,
`supports_copy`, `supports_rename`, `supports_server_side_copy`,
`supports_server_side_rename`,
`has_real_directories`, `supports_list`, `wants_list_backed_stat`,
`populates_subdirectory_metadata`, `supports_version_listing`
(with `version_list_order = Some(Newest)`),
`populates_effective_permissions_on_stat`, `supports_access_check`,
`supports_watch_directory`. The `watch_directory_kinds` set covers
`created`, `modified`, `deleted`, and `metadata_changed`.

`list_entry_fields` declares `SIZE`, `MTIME` and `ETAG`: a `list2` entry reports them from the same server record as `stat2`, the modification time in whole seconds on both, so a metadata cache can answer a stat that asks for them from the parent listing. A `list2` entry also reports a transaction id, an ACL and the last writer, but these are not declared: the transaction id is an integer in `list2` and a string in `stat2`, and the ACL and writer are not checked against `stat2` on a live server. A stat that asks for `VERSION`, `PERMISSIONS` or `MODIFIED_BY` reaches `stat2`.

Notably **not** advertised (false): `supports_atomic_rename`
(single-pair copy/rename only, no batch atomicity),
`supports_recursive_list` (omni1 `list2` is one-level only),
`supports_native_metadata_patch` (no caller-owned user-metadata
patch on the wire), `supports_metadata_rewrite_emulation`.
`subscribe_list` streams reset on reconnect; the plugin re-subscribes on
its own and `Lapsed` signals the gap.

`redirect_size_threshold` advertises `DEFAULT_LFT_THRESHOLD_BYTES`
(16 MiB), matching the omni1 buffered-PUT upper bound for typical
deployments; the auth flow does not rewire it from the
server-advertised `lft_threshold` today.

## Enforcement

- **Compound `if_match` refused.** `if_match` is `etag`-only on the
  ops where it applies (`write`, `write_stream`, `write_redirect`,
  `update_metadata`, `copy`, `rename`, `delete`). Compound with
  `size` / `mtime` / `version` returns `Unsupported` at the Layer
  boundary via `require_etag_only_if_match`. `delete` / `copy` /
  `rename` only carry the helper because the omni1 IDL structs
  themselves have no per-path conditional — calling them with any
  `if_match` field populated is also `Unsupported`.
- **Range validation.** Inverted byte ranges
  (`start > end_inclusive`) return `InvalidArgument` at the Layer
  boundary before any wire I/O.
- **`write_redirect` requires a size hint.** A `write_redirect`
  call without a known `size_hint` returns `Unsupported`; the host
  falls back to `write_stream` (which itself returns `Unsupported`
  above the LFT threshold, forcing the host to materialise).
- **`list_stream` refuses `recursive = true`.** The capability is
  advertised as false; the Layer entry point refuses the option with
  `Unsupported` rather than performing a host-side walk under the
  plugin. Nucleus's `list2` answers one level in one response, and the
  stream yields those entries as they are decoded.
- **Read range refused.** `ReadOptions::range` is refused with
  `Unsupported`; range-aware LFT downloads are target work.
- **Copy/rename conditionals refused.** `copy2` and `rename2` have
  no source-side etag slot, so any populated `if_match` is refused
  rather than silently weakened.
- **Token refresh coalesced.** In-process OmniAuth refresh
  coalescing rides on the per-shared
  `refresh_lock: tokio::sync::Mutex<()>` + `cred_epoch: AtomicU64`
  on `NucleusShared`. Concurrent callers observing the same stale
  epoch collapse onto a single `Tokens::refresh` round-trip.
  Background-spawned refresh is **not** used — refresh runs on
  demand under the per-shared mutex when a Layer call returns
  `Expired` / `InvalidToken`.
- **One connection per server, per layer instance.** The published
  root is `omniverse://{server}/` whatever the `prefix`, so a second
  connection naming a server the instance already serves is refused
  with `RouteConflict`, so a config declaring two fails to bring the
  second up.
- **A transport failure during a mutation surfaces as
  `CommitAmbiguous`.** A dropped socket cannot tell the plugin whether
  the server committed, so the mutating verbs report the ambiguity
  instead of an error the caller would read as a clean failure. Callers
  must handle it: re-`stat` the target before deciding to replay.
  Read-side transport failures map to retryable codes.
- **Writes are not auto-retried.** `ConnectionSet::with_recovery`
  drives refresh-and-retry-once for `delete`, `copy`, `rename`,
  `create_directory`, `delete_directory` and the reads, but `write` and
  `write_stream` bypass it: a write consumes its body, so there is
  nothing to replay. An expired credential under a write therefore
  surfaces at the caller rather than being refreshed transparently.

## Threat model

The plugin holds the Nucleus `access_token` in process memory for the lifetime
of the connection.

### Stored credentials are shared by persistence_id

The secret store holds one atomic `oauth_pair` record under
`(backend_kind = "nucleus", connection_id = <stable-request-identity>,
field = "oauth_pair")`. The stable request identity is a SHA-256 hash of a
length-prefixed encoding of backend kind, sorted non-secret config (including
`persistence_id` and excluding product metadata), and `display_name`; it is
separate from the host-minted, process-local `ConnectionId`.
The record contains a refresh token, available expirations, and a generation.
Its `sign_in_generation` marks the first generation of a sign-in: refresh
rotations preserve it, while a new interactive sign-in or explicit credential
replacement advances it.
Nucleus stores an empty access-token field: a new or parked connection completes
a session handshake before serving requests. A working connection keeps its
session while observing refresh rotations within one sign-in, and completes a
new handshake when it observes a peer's new sign-in.

Hostname-only legacy entries are deleted on persist or purge, never adopted.

Set distinct, stable `persistence_id` values for two components of one
application that do not know about each other — for example, two plugins
of one host application, each with its own Stack and account.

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
A stack-level value changes Nucleus's hashed key just like a
per-connection value: first adding it costs one interactive sign-in. See
the [configuration-change caveat](#configuration-change-caveat) above.

The secret store is the source of truth. At each refresh wake, the connection
re-reads its durable record under the host's cross-process refresh lock:

- **Unchanged:** use the current refresh token when a grant is due.
- **Changed:** if the sign-in generation is unchanged, keep a working session
  and remember the rotated refresh credential for the next session refresh. A
  new sign-in generation requires a handshake and adoption of the new session,
  even while the current session still works. A 401 or a parked connection also
  requires a handshake from the stored credential, including when an earlier
  bring-up failed before establishing any session. The stored access-token field
  is empty, so it cannot supply a session directly.
- **Gone:** stop using the removed refresh token. Nucleus supplies no
  client-known access-token expiry, so the current session can keep serving
  until the server rejects it. Deletion alone does not stop the session or set
  a client-side deadline; the connection keeps observing for a new sign-in.
- **Read failed:** preserve the in-memory credential and retry later; a failed
  read does not mean the record is gone.

A refresh writes the complete record atomically only if the stored generation
still matches the one it read. A connection with no stored record writes only
if the key is still absent. This compare-and-swap is emulated with a read and
write under the existing host refresh lock, without a plugin ABI extension.
A conflict preserves the peer's record; the connection adopts that record
instead of overwriting it. It establishes a session from the winning credential
before publishing adoption; a session created for the discarded grant is not
reused. A completed interactive sign-in publishes the chosen credential
unconditionally under the same lock.

Adoption performs no account identity check. A process restarting with this
key also resumes whichever credential the store holds; a running connection
uses the same rule. For connections to the same Nucleus server,
`persistence_id` is the only account separator and the credential-sharing
boundary. Giving two different accounts the same `persistence_id` is an
operator configuration error: either connection can adopt the other's account.
Use distinct, stable values for accounts that must stay separate.

This applies across processes as well as across Stacks. A daemon and a CLI
sharing the same durable key converge on whatever credential the store holds.
If another process removes it, a connection can keep serving through its
current session until the server rejects it. Nucleus supplies no client-known
access-token expiry, so deletion alone does not impose a deadline. The timer
keeps checking the store, parks at most once per episode, and never latches
`AuthFailed` or permanently fails the connection. A later stored credential can
resume it. A parked connection with a stable key observes the store every
`min_refresh_delay` (30 seconds by default), including before its first stored
credential. An authenticated connection without a known access-token expiry
uses this cadence only after it has held a stored credential.
An unchanged record on these observation wakes does not trigger a grant.
A working session also learns a rotated refresh credential from the same sign-in
without a handshake or another generation write. This keeps observing peers from
repeatedly rotating the shared token in response to each other's writes. A new
sign-in generation triggers a handshake on the next observation wake, so a shared
daemon follows a CLI's account change without waiting for a 401.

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
[not recommended for new deployments](plugin-broker.md#broker-storage-plugin-kind-broker).
There is no recommended broker-based path for new deployments. Existing
deployments can use the [broker operator guide](../broker-operator/README.md),
with separate `ovstorage-broker` deployments for separate trust scopes.
`persistence_id` provides credential hygiene within an application, not
isolation from code sharing its process.

### Token reads by the stack owner

Every Nucleus connection reports the realm `nucleus:<server>/` in `Connection.realm`. The stack owner's credential authority (`ovstorage_get_access_token`, `ovstorage::CredentialAuthority::token_for`) reads the connection's current session access token, whichever credential shape established the session, refreshing it first inside the refresh skew; an anonymous connection answers `Unsupported` and a parked one `AuthRequired`. `ovstorage_watch_tokens` reports `Rotated` when a sign-in, a session refresh, or a credential update installs a new session token, and `Revoked` when the connection parks, is removed, or is closed. The refresh token never leaves the plugin.

### Signing out

Signing out has two host-facing operations:

1. **Drop the local session:** drop or close the Stack. Nothing durable
   changes; another connection can resume the stored credential.
2. **Forget the stored credential on this machine:** call
   `remove_connection`. The credential may remain stored if another live
   connection in the same connection set shares its stable id, or if the
   durable delete fails; the latter failure is recorded but does not make
   removal fail. A successful removal therefore does not guarantee that the
   durable credential was deleted. When deletion runs and succeeds, the
   stored credential is gone from this machine. This does not revoke tokens
   already issued: they remain valid at the identity provider until they
   expire. Nucleus supplies no client-known access-token expiry, so other
   processes may keep serving until the server rejects their sessions. To
   invalidate credentials at the provider, use its revocation or account
   tools.

Deletion retains the non-secret `oauth_pair_generation` entry under the same
key. This generation watermark prevents a later sign-in from reusing a deleted
pair's generation, so a stale refresh cannot overwrite it. Keep the watermark
when cleaning up secret-store entries. If deletion encounters an unreadable
generation, it retains an exhausted watermark and future writes to that key
fail closed with `CredentialUnavailable` (`OAuth pair generation exhausted`).
Interactive sign-in can still succeed and serve requests from memory, but its
credential is not saved; restarting requires another sign-in. The logs report
`interactive credential reconciliation failed` on target `ovstorage.connection`
with the generation-exhaustion error. After removing the corrupt credential,
choose a new `persistence_id` and sign in again to resume durable storage.

### LFT side-channel authentication

LFT side-channel HTTP traffic carries the ConnLib session token
bound to the Nucleus `connection_id` via the
`X-OV-Connection-ID` / `Connection-Token` / `Connection-Signature`
headers, so a leaked token outside its bound `connection_id`
context is not directly usable. The plugin marks LFT redirect
expiry, redacts URLs and auth headers in errors and tracing, and
never copies them into `ObjectInfo`, cache metadata, or durable
route state.

In Brokered mode the broker holds the credentials, but an LFT redirect
is not a narrower thing than they are: its headers are the connection's
own authentication, the `Authorization: Bearer <access token>` among
them (see [Redirect credential scope](#redirect-credential-scope)).
`LftClient::auth_headers` emits that header whenever the client holds an
access token, and the plugin's session setup refuses to complete without
one, so on every shipped auth path (`access_token`, `sso`, `userpass`,
`api_token`) the bearer is there. On the `sso` / `userpass` / `api_token`
paths `complete_session` fails with `AuthRequired` if the Tokens interface
returned no `access_token`; on the `access_token` path no Tokens interface
is consulted, and the non-empty bearer is instead guaranteed up front by
`access_token_from_bundle`, which rejects an empty or missing token before
the handshake starts. What keeps those
bytes inside the broker is the host's
`redirect_credential_disclosure` default of `refuse`, which declines to
delegate a redirect declared `connection`. Nucleus
wire-protocol drift is a known risk; the design target is a
per-interface version-range pin that fails connection
establishment with a clear diagnostic when the server is out of
range, plus a conformance suite pinned against a Nucleus reference
deployment in CI. Neither is wired today.

## TLS stack

Both the WebSocket transport (`tokio-tungstenite`) and the LFT
HTTP side-channel (`reqwest`) are built against `rustls` with the
platform's native root certificate store
(`rustls-tls-native-roots` for tungstenite, `rustls-tls` plus the
process's `webpki-roots` / native roots for reqwest). The plugin
does not link `native-tls` / OpenSSL / Secure Transport / SChannel.
Deployments that rely on a private CA chain must install the CA
into the OS trust store the same way they would for any
`rustls`-backed client; per-process CA injection is not exposed
today.
