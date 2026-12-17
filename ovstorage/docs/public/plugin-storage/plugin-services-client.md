# Omniverse Storage Service plugin (kind `omniverse-storage-service`)

The `omniverse-storage-service` plugin: the reference implementation
of the `Backend` Layer contract against the Omniverse Storage Service over Storage API
gRPC + OIDC. Lives in
`ovstorage-services-client/ovstorage-plugin-services-client/`
and compiles against the Storage API (v1alpha) and Notifications API
consumer (v1beta) contracts vendored in
`ovstorage-services-client/ovstorage-services-protos/proto/`. The full API
contracts, conformance material, and service deployment guides are in the
[Omniverse Storage Developer Guide](https://docs.omniverse.nvidia.com/ovstorage/ovstorage-guide/latest/index.html).

**Public surface**

- **Schemes**: not URL-scheme based. Object addresses are resolved
  through the configured service, not a per-scheme prefix. (The
  *connection's own* URL does use its scheme to say whether it names a
  discovery service or a gRPC endpoint — see below.)
- **Descriptor**: `kind = "omniverse-storage-service"`,
  `display_name = "Omniverse Storage"`,
  `supports_runtime_add = true`.
- **Config keys**:
  - `address` (**required**, URL): where the service is. It
    takes either of two forms, told apart by the scheme:
    - **A discovery root** — `https://host`, `http://host`, or a bare
      `host[:port]`. The HTTP root that serves services discovery
      (`/api/v2/services`, falling back to `/api/v1/services`; returns the gRPC endpoints) and `/api/v1/auth-config` (returns
      OIDC client configuration). HTTPS by default; the plugin infers
      `http` only for `localhost`, `.local` hostnames, or IP literals.
    - **A direct gRPC endpoint** — `grpcs://host[:port]` (TLS) or
      `grpc://host[:port]` (plaintext, local hosts only). The storage
      service is dialed at exactly that address and no discovery service
      is contacted. See
      [Connecting straight to a gRPC endpoint](#connecting-straight-to-a-grpc-endpoint).

    A bare `host:port` is always a discovery root, even when the host
    is literally named `grpc` — the direct form requires the `://`
    separator.
  - `notification_address` (optional, URL, direct gRPC only): names the
    notification-consumer gRPC endpoint for
    [directory watching on a direct endpoint](#directory-watching-on-a-direct-endpoint).
  - `oidc_client_name` (optional, string, default `"default"`):
    selects which entry from `auth-config.clients` drives the OIDC
    flow.
  - `allow_plaintext_credentials` (optional, bool, default `false`):
    permits a bearer token to be sent over a `grpc://` endpoint that is
    not loopback. See
    [Credentials over a cleartext link](#credentials-over-a-cleartext-link).
  - `persistence_id` (optional, string): durable account
    discriminator. See
    [Stored credentials are shared by persistence_id](#stored-credentials-are-shared-by-persistence_id).
- **Credential methods.** The descriptor offers three
  `CredentialMethod`s; the UI picks one per connection:
  - **`interactive`** (default; PKCE for browsers, device flow for
    headless). Gathers no credential fields. Cold-start flows are driven by
    `Layer::authenticate_connection` with a Browser or Headless capability;
    the resulting refresh token is offered to the host's
    `secret_put` callback. Whether it is stored at all turns on the
    session having an identifiable account and on no sibling
    connection sharing the derived key; whether a follow-up process
    can warm-continue from it turns additionally on that process
    re-deriving the same key from the discovery URL, the OIDC client
    and `persistence_id`, on what the host backs the callback with, and
    on how long that store keeps an entry. Adding a connection with this
    method while such a stored lineage is still valid warm-continues on
    it — the saved account is reused and no new flow runs; `reauth`
    re-runs the flow explicitly, to sign in again or as a different
    account.
  - **`token`** (pre-issued OIDC token bundle; direct gRPC only). Uses the
    `oauth` secret field for a host-held or host-minted access token. This is
    the credential shape used with a direct gRPC endpoint, where the plugin has
    no sign-in flow to drive. A direct endpoint uses only the access token from
    a programmatically supplied `OAuthToken` bundle. For host bundles supplied
    to discovery connections, see
    [A host-supplied bearer](#a-host-supplied-bearer-and-how-to-rotate-it).
  - **`client_credentials`** (machine-to-machine for service
    identities). Uses the `client_id` and `client_secret` credential
    fields and authenticates to the IDP directly, with no user sign-in.

    The `interactive` and `client_credentials` methods need the OIDC
    endpoints that only a discovery root publishes, so **neither applies to
    a direct gRPC endpoint**. For a direct address, `connect` omits those
    methods and rejects their explicit `--auth` keys; use `token` for an access
    token the host supplies. The plugin takes it from the `oauth` field and
    attaches it, whitespace-trimmed and otherwise unaltered — see
    [A host-supplied bearer](#a-host-supplied-bearer-and-how-to-rotate-it).
    For a discovery URL, `connect` omits `token` from the picker and rejects
    `--auth token` before prompting; use `interactive` or
    `client_credentials` instead.

**Product identity.** A stack-wide product identity (see
`docs/public/configuration.md`, *Product identity*) reaches every request a
connection makes. The sanitized `name/version` token is the `User-Agent` of
the connection's HTTP requests (`/api/v2/services`, `/api/v1/services`, `/api/v1/auth-config`,
the OIDC discovery document and every token grant, including background
refreshes), leads the `user-agent` of every gRPC channel ahead of tonic's own
identification, and leads the `User-Agent` of every read or write redirect
the plugin hands the host to follow. Seeded, runtime and probed connections
all carry it; the stack declaration takes precedence over reserved keys a
caller places in a connection's own config. Without a declared name, HTTP
requests carry no `User-Agent` and gRPC channels send only tonic's.

### Connecting straight to a gRPC endpoint

A deployment that knows its storage gRPC address and runs no discovery
service sets `address` to that address with a `grpc://` or
`grpcs://` scheme:

```toml
address = "grpcs://storage.internal:50051"   # TLS
address = "grpc://localhost:50051"           # plaintext
```

It is also the shortest way to point the plugin at a service running
locally, which is what makes it convenient for a test or CI setup that
brings up a storage service without a discovery service beside it.

Discovery supplies two things — the service endpoints *and* the OIDC
client configuration — and a direct endpoint replaces only the first.
So such a connection can talk to no identity provider, and it says so
rather than pretending otherwise:

- there is no interactive sign-in. `authenticate_connection` answers
  `Unsupported` — the code that means "this backend has no
  authentication flow", as distinct from `AuthRequired`, which means a
  flow exists and could not be driven. It is the same answer the cloud
  backends give.
- there is no `client_credentials` grant and no plugin-driven token
  refresh, for the same reason: both need the OIDC endpoints that only
  `/api/v1/auth-config` names.
- **no credential is stored or read.** Such a connection takes no part
  in the credential store, so it cannot disturb the stored credential
  of a connection that does. That is a consequence rather than a
  policy: the secret store holds OAuth *refresh tokens*, and this mode has
  nowhere to redeem one.
- `watch_directory` is **not advertised unless `notification_address`
  names the notification-consumer gRPC endpoint**. Every other capability
  is served by the `storage` endpoint and is unaffected.

To use OIDC sign-in against such a deployment, configure a discovery
URL instead — the two forms are alternatives, not a pair.

#### Directory watching on a direct endpoint

Set `notification_address` alongside the storage address to enable
directory watching:

```toml
[connections.config]
address = "grpcs://storage.internal:50051"
notification_address = "grpcs://notifications.internal:50052"

[connections.credentials]
oauth = "${OVS_STORAGE_TOKEN}"
```

Every notification subscription carries the same host-supplied bearer
used by the storage endpoint. The notification address uses the same
direct-endpoint validator: it requires a host and a `grpc://` or
`grpcs://` scheme, and refuses userinfo, paths, queries, fragments,
percent-encoded hosts and non-ASCII hosts. `grpcs://` uses TLS;
`grpc://` uses plaintext and is accepted only for the same local/private
hosts as the storage endpoint. Sending credentials to a plaintext
notification endpoint off loopback requires
`allow_plaintext_credentials = true`, even when the storage endpoint
uses TLS. See [Credentials over a cleartext link](#credentials-over-a-cleartext-link).

A discovery URL refuses `notification_address` with a configuration
error because discovery already names the notification-consumer endpoint.
Without the key, a direct connection does not advertise directory
watching; asking its transport for the notification-consumer endpoint
returns `NotConfigured` naming `notification_address`.

On a direct or a discovered connection alike, a watch survives the stream
ends the plugin can recover from: a transient or capacity fault, a clean
close by the service, and the broker cancelling the stream's consumer (an
`Internal` whose message says "The broker cancelled this stream's
consumer"). The plugin re-subscribes with the service's private reconnect
token. When there is no token, or the service refuses it, the plugin
subscribes afresh and yields one `Lapsed` so the host re-lists.
Consecutive losses with no frame in between are retried a bounded number
of times. Any other end, including every other `Internal`, is not retried.

A watch also follows the connection's bearer. Each install of a new
bearer — `update_connection_credentials`, and on a discovery connection
a background refresh — moves every open watch that has received a
message from the service to it, resuming with the service's reconnect
token and yielding no `Lapsed`; a watch that has received nothing yet
moves when its first message arrives. The watch keeps delivering from
its old subscription until the replacement is open. A change the
service hands the old subscription in the moment between the
replacement opening and the old one closing can still be missed, so a
host that must not miss a change re-lists the prefix after it rotates.
If the service refuses to resume, if the new bearer is for another
principal (an interactive sign-in, or client credentials with a
different `client_id`), or if the old bearer is refused before a quiet
watch has moved, the watch yields one `Lapsed` and continues on a fresh
subscription. If the replacement cannot be opened, the watch stays on
the old bearer and re-subscribes on the new one when the old stream
ends. A watch ends with `AuthRequired` only when no new bearer was
installed since it opened.
See [A host-supplied bearer, and how to rotate it](#a-host-supplied-bearer-and-how-to-rotate-it).

An `Err` item is always the **last item of the stream**. On it, a host
should re-open the watch and re-list the prefix. Each such end logs one
WARN on target `ovstorage::services_client` naming the redacted prefix and
the error code. A host that drops the stream itself logs nothing.

### A host-supplied bearer, and how to rotate it

What a direct endpoint *can* do is carry an access token the host
already holds. Choose the `token` credential method and supply it in the
`oauth` credential field; gRPC calls go out with
`authorization: Bearer <token>`. Supply nothing and the connection is
anonymous.

It can be written straight into configuration:

```toml
[connections.config]
address = "grpcs://storage.internal:50051"

[connections.credentials]
oauth = "${OVS_STORAGE_TOKEN}"
```

or handed over programmatically as an OAuth token bundle, in which case
the refresh token is ignored — see below.

On a discovery connection, a host-supplied bundle is also host-owned. The
plugin ignores its refresh token, emitting one WARN per connection with no
secret in the log line. For OAuth-token bundles without client credentials, it
serves the access token as supplied with no expiry reported. It writes nothing
to, reads nothing from, and removes nothing from
the secret store, including while the connection is parked. For an access-only
bundle, a data-path 401 surfaces to the caller; rotate the bundle through
`update_connection_credentials`. A completed interactive sign-in hands the
connection back to the plugin, which stores its own sign-in as usual.
Client-credentials bundles retain their expiry and permit M2M re-grants. For
operations that support recovery, a data-path 401 triggers a
`client_credentials` grant and retries the operation once with the resulting
bearer. Replacing the bundle with an access-only bundle disables those re-grants.

Starting a host credential update during interactive sign-in can cause the
plugin to conservatively refuse that sign-in's persistence with a `Transient` error,
even if the update subsequently fails without changing ownership or the stored
credential. The sign-in's live tokens may already be installed, but its
persistence callback leaves ownership and the stored credential untouched.
Retry sign-in after the update settles to complete the ownership transfer.

An `${...}` reference is resolved when the host reads its configuration,
and an **unset** variable fails that read — which is a startup failure,
not a connection failure, exactly as it is for every other credential in
the file. A variable that is set but **empty** is a different case: it is
treated as a credential that was supplied and cannot be used, so the
connection is refused rather than quietly becoming anonymous.

**What the token itself may contain.** Surrounding whitespace is
removed, so a token read out of a file or a Kubernetes secret works with
the trailing newline it arrives with — a bearer token's alphabet
(RFC 6750 `b64token`) contains no whitespace, so nothing can be lost by
trimming. A token holding a **control character anywhere inside it** is
refused when the credential is accepted, naming the problem, because no
HTTP header value can carry one and the request would fail on every
call. The check runs where the credential is taken, so a malformed token
parks that one connection instead of failing the host at startup. Bytes
outside ASCII are *not* refused: an HTTP header value may carry them.

**This host-driven rotation contract applies to direct gRPC endpoints.**
On a discovery connection, every explicit `update_connection_credentials`
call is a potential account change, even if the host supplies a bearer for
its current account. It re-discovers roots and lapses directory watches
without reusing their reconnect tokens; if discovery fails, the old roots
are withdrawn. Plugin-driven same-identity refreshes preserve continuity.

Because the plugin cannot mint a successor for a direct endpoint,
**rotation is the host's job**, and the standard credential-update call
is how it is done:
`update_connection_credentials` with a fresh `oauth` bundle replaces
the bearer on a **live** connection — no teardown, no re-add. The call
completes only after the connection's address roots are re-listed and
installed, so the `current_addresses` of the connection it returns are
routable as they stand. When both `ListTopLevelAddresses` and the usable
literal-prefix routes from `ListRoutes` are empty, the call fails with
`NotConfigured`, and a discovery error is returned as the call's error
rather than reported as success. On a connection that already routes,
that error arrives after the credential change itself
has been committed: the new bearer is verified and installed (or the
credential removed, for an empty bundle) and the connection is
authenticated (or anonymous) on it; only the root refresh failed, and
the previous routes stay published. Retrying the same call re-lists the
roots; a host must not read the error as the rotation not having
happened. A host that refreshes its own token on a timer simply calls it
again each time.

After `update_connection_credentials` installs the replacement bearer,
every new notification subscription and every watch bridge reconnect
carries it, and every open directory watch moves to it:

- An open watch moves to each newly installed bearer **with no
  `Lapsed`**. It opens a replacement subscription on the new bearer,
  presenting the service's reconnect token, which names the queue the
  old subscription consumes from. Until the replacement is open the
  watch keeps reading and delivering the old subscription; it then takes
  what the old subscription has already received and closes it. A
  change the service hands the old subscription in the moment between
  the replacement opening and the old one closing can still be missed,
  and nothing signals it, so a host that must not miss a change should
  re-list the prefix after it rotates the bearer.
- A watch that has received nothing from the service yet moves when its
  first message arrives. If the old bearer is refused before that, the
  watch re-subscribes on the new bearer and yields one `Lapsed`, because
  nothing shows where the old subscription stopped.
- If the service refuses to resume, the replacement is a fresh
  subscription and the watch yields **one `Lapsed`**, so the host
  re-lists the prefix. The same happens when the new bearer is for
  another principal — an interactive sign-in, an explicit credential update
  on a discovery connection, or client credentials with a different `client_id`
  — because a reconnect token is never offered on
  another principal's bearer. A bearer supplied directly as an access
  token names no principal the plugin can read, so a host that swaps in
  another principal's access token should re-open its watches rather
  than rely on this.
- If the replacement **cannot be opened**, the watch stays on the old
  bearer. When the old stream later ends because that bearer is refused,
  the watch re-subscribes on the new one, within the same bounded retries
  as any other recoverable loss.
- A watch ends with `AuthRequired` **only when no new bearer was
  installed** since its stream opened. Rotating before the old token
  expires is therefore enough to keep a watch alive past that expiry.

Directory watching introduces no OAuth flow, refresh token or
credential-store write; rotation remains host-driven.

To drop the credential, call the same update with a bundle that names no
credential — an **empty** one, or one carrying only blank values under
keys this plugin does not model. The connection becomes anonymous and
stops sending an `authorization` header: it is a removal, not just a
change of reported state.

**Naming a credential field this plugin models is an offer whatever it
carries**, so a bundle carrying a blank `oauth`, or a blank
`client_id` / `client_secret` pair, is refused rather than treated as a
removal. Those are the three fields the credential schema publishes, and
that is the one place this reads presence rather than content. It is
deliberate: the way a blank arrives is an environment reference that
resolved to nothing, or a form submitted with the boxes empty, and
deleting a working bearer because a secret failed to populate is not a
recoverable kind of helpful. The accident belongs to the reference, not
to the field it sits under, which is why the rule covers all three
rather than `oauth` alone.

Anything else that carries something but no usable access token — a
refresh token, a `client_id` / `client_secret` pair, or a populated field
this plugin does not recognise — is a **failed** credential operation and
is refused with `Unsupported` and a message naming what to supply. The
distinction matters because a removal *deletes a working bearer*: if
"nothing I can use" and "nothing at all" were the same case, a mistyped
update would silently drop a live connection's credential and report
success.

A refused update does **not** disturb the bearer already in use: the
refusal happens before anything is cleared, so requests keep working. The
connection is parked to record that the rotation did not take, and it
recovers on the next accepted update — or on its own next bring-up, which
re-uses the credential it still holds.

"All blank" is judged on the shapes a secret can take — a text value, a
token bundle, a file path, a certificate pair — and only for keys outside
the credential schema, since a schema field is an offer by name. A credential that
carries no bytes but still expresses an intent — asking for the host's
ambient system identity, for instance — is a credential this endpoint
cannot use, not an absent one, and is refused rather than treated as a
removal.

Four consequences worth stating, because all four are visible:

- The connection reports **no expiry**, on the connection view and on a
  *Test connection* probe alike. That field's job in ovstorage is to
  schedule a background refresh, and there is no refresh to schedule;
  the party that knows when the token expires is the host that minted
  it.
- A refresh token or a `client_credentials` pair supplied *alongside* a
  usable access token is **not used** — both need the missing token
  endpoint. The token is served from and the rest dropped, with a warning
  once per connection, rather than the whole bundle being refused.
- If the server **rejects** a new bearer, the update reports failure and
  the connection parks. The token it was already serving stays
  installed, because nothing replaces the live one until a candidate has
  been proven — so requests keep working while the rotation is reported
  as having failed. Supplying a token the deployment accepts, through
  the same call, recovers it. There is no other route: this connection
  has no grant to refresh with and no sign-in flow.
- Over `grpc://`, sending the bearer **requires
  `allow_plaintext_credentials = true`** on the connection unless the
  endpoint is loopback. Without it the credential is refused and the
  connection parks, naming the key in the error. See
  [Credentials over a cleartext link](#credentials-over-a-cleartext-link)
  below.

If the server rejects the bearer on an ordinary request, the failure is
surfaced to the caller rather than retried: there is no grant that could
recover it, and the remedy is a fresh token from the host.

### Credentials over a cleartext link

**Scope: this is about a DIRECT connection**, whose storage `address`
or `notification_address` uses `grpc://`. The credential gate applies
to both endpoints: either plaintext endpoint off loopback requires the
opt-in, even if the other uses TLS. A discovery connection is not
covered — see the note at the end of this section.

`grpc://` is plaintext. On a direct endpoint, sending a bearer token over
one is **off by default**, and the operator turns it on per connection:

```toml
[[ovstorage.connections]]
backend_kind = "omniverse-storage-service"

[ovstorage.connections.config]
address = "grpc://storage:50051"
allow_plaintext_credentials = true          # required to send the token

[ovstorage.connections.credentials]
oauth = "${OVS_STORAGE_TOKEN}"
```

(The shorter `[connections.config]` fragments elsewhere on this page show
only the config table; the block above is a whole connection entry, so it
carries the `ovstorage.` prefix a stack file needs.)

Without the key, `obtain` refuses the credential and the connection parks
with a message naming the key. The connection itself is still allowed —
this gates the *credential*, not the address — so an anonymous `grpc://`
connection is unaffected.

With the key, the connection logs one `WARN` naming itself the first time
it sends a token over the cleartext link. It is latched, so an unchanging
configuration is not restated on every operation, and it is not emitted
for a loopback endpoint — the audience is the operator who accepted the
disclosure, not every local development connection.

**Loopback needs no opt-in**, because the packets reach no network.
Loopback here means an IP literal in a loopback range — `127.0.0.0/8`,
`::1`, and the IPv4-mapped form `[::ffff:127.0.0.1]` — or the name
**`localhost` exactly**, with an optional trailing dot.

That name test is deliberately literal, and narrower than "a name that
resolves to loopback". `localhost.localdomain`, a `*.localhost`
subdomain, or a hosts-file entry pointing at `127.0.0.1` all still
require the opt-in: what resolves to loopback on the machine writing the
config is not something this plugin can verify, and the failure direction
is to ask rather than to assume.

**Why this is not covered by the plaintext address rules.** Plaintext
addresses are accepted for private, in-cluster and single-label hosts
(below), on the grounds that such a host cannot be on the public
internet. That reasoning covers the *object bytes*, which are exposed on
the one link they cross. It does not cover an access token: the IDP that
minted it chose its audience, so anyone who can read the link — a
compromised sidecar, a node-level capture agent, a mirrored port — can
replay it anywhere else that audience is accepted. The data is exposed
on one link; the credential is exposed everywhere it is honoured.

Two limits on the loopback exemption, stated because they are the ways it
can be wrong. Loopback traffic crosses no network, but it is still visible
to a process on the same machine holding `CAP_NET_RAW` — a sidecar with
host networking, a shared CI runner. And the exemption for the *name*
`localhost` trusts local resolution: a hosts file or resolver that points
`localhost` somewhere other than 127.0.0.1 sends the token there with no
opt-in, because what a name resolves to is not something this plugin can
check.

**A discovery connection is not gated by this key.** Where discovery
publishes a `grpc://` storage endpoint, the OIDC-minted access token rides
that cleartext channel with neither this refusal nor a warning: the
channel's scheme is not known until the endpoints are fetched, which is
after the credential decision is made. That is a real gap and it is not
closed here — the same reasoning about replay applies to it. Prefer a
discovery service that publishes `grpcs://`.

Prefer `grpcs://` wherever the deployment can terminate TLS. Use
`allow_plaintext_credentials` where the link is trusted end to end by
something outside this plugin — a service mesh with mTLS, or an encrypted
underlay — and where you accept that the token is readable by whatever
sits between.

`grpc://` means **plaintext** and `grpcs://` means **TLS**, following the
standard gRPC name-resolution convention. Because a cleartext link to a
host on the public internet is not a mistake that can be taken back,
**`grpc://` is refused for any host that could be one.** Plaintext is
accepted for:

- `localhost`, and loopback / private / link-local addresses;
- `.local` and `.internal` names;
- **any single-label name** — `storage`, `ovstorage-svc` — which is how
  a service is addressed inside a Docker network or from within a
  Kubernetes namespace. Such a name resolves through a local search
  domain or the container runtime's DNS rather than the public
  hierarchy. (Dotless names are prohibited for new top-level domains
  and refused by mainstream clients, so this is a judgement that the
  in-cluster reading is the intended one — not a guarantee that no such
  public name can exist. If your deployment is an exception, spell the
  address `grpcs://`.);
- names ending in `.internal` (reserved for private use) or `.svc`
  (undelegated). Matched as suffixes only — `evil.svc.example.com` is a
  public host and is refused. The Kubernetes long form
  `svc.namespace.svc.cluster.local` qualifies via `.local`;
- shared address space `100.64.0.0/10` (carrier-grade NAT, and the
  overlay networks built on it such as cluster CNIs and Tailscale);
- IPv4-mapped IPv6 spellings of loopback and private addresses, such as
  `[::ffff:127.0.0.1]`.

A name written with a trailing dot is a root-relative FQDN and is
resolved only through the public root, so it never qualifies under the
single-label rule — `grpc://ai.` is refused. `localhost.` and
`broker.local.` still work, because they qualify on their own terms.

A single label that is all digits, or a `0x`-prefixed hex number, is
refused too: the system resolver reads those as addresses rather than
names, so `grpc://134744072` would reach 8.8.8.8 in cleartext through
the rule meant for `storage`.

Anything else needs `grpcs://`, and the refusal says so.

This matters because the same string means the opposite in the broker
client, which reads `grpc://remote-host` as TLS. Refusing here is what
stops one spelling silently meaning two different things across two
plugins. For the same reason the broker's own `grpc+tls://` and
`grpc+tcp://` spellings are **refused by name** rather than being read
as a discovery URL, which is what they would otherwise become.

A port is optional — the default for the HTTP scheme the value is
rewritten to applies — but give one explicitly: a gRPC service rarely
listens on the HTTP defaults, and the broker plugin requires a port for
its own direct endpoints.

A direct endpoint is an **address and nothing else**. A path, query
string or fragment is refused rather than carried, because the value
becomes the connection's identity and is written to the log — a token
pasted into a query string would otherwise be persisted and printed.
Userinfo (`grpc://user:pw@host`) is refused for the same reason. The
host must be ASCII: supply an internationalized name in its punycode
form (`xn--...`), which is what the gRPC client requires, rather than
having the connection accepted and then fail when the channel is
built.

**This applies to the direct arm only.** A discovery `address` still
takes userinfo, a path, a query and a fragment — it is fetched, not
dialed — so the shared config-address rule that other backends apply to
their route URLs is not applied here. Accepting those components is not
an invitation to authenticate with them: put no secret in a discovery
address, in userinfo or in a query token. Authentication belongs in the
declared credential fields, which are the only ones this plugin treats
as secret.

**Discovery and auth**

Connection setup is two-stage when `address` names a discovery root.
The plugin fetches `{address}/api/v1/auth-config` to learn which OIDC
issuer and client to authenticate against, then runs services discovery to learn the gRPC endpoints, exactly as Client Library 2 does: `{address}/api/v2/services` first, falling back once to `{address}/api/v1/services` when that request fails for any reason (401/403 included) or its document is unusable. A document is read by its `schema-version` (1 or 2), or by the version of the path it was served at when it has none. Each gRPC client resolves its own fully-qualified service (`nvidia.omniverse.storage.fileobject.v1alpha.FileObjectService`, …, `nvidia.omniverse.notifications.consumer.v1beta.EventConsumerService`) against the advertised names, ignoring the version segment; a schema-version 1 `type`/`apis` entry is translated into those names first. Services published at one URL share a gRPC channel. The services fetch is deferred to the first
RPC rather than run while the connection is being assembled, but that
first RPC still happens during connection setup — `instantiate`
discovers the address roots. The issuer's OIDC discovery document
(`/.well-known/openid-configuration`) supplies the auth/token/device
endpoints. A bearer-token interceptor wraps every outgoing gRPC call
with the current access token.

Automatic refresh applies only to a credential the plugin can renew itself: a sign-in the plugin completed (an interactive sign-in, or one continued from the secret store), whose refresh token it redeems against the discovered token endpoint, and a `client_id`/`client_secret` pair, which it re-grants. The background refresh wakes ahead of that credential's expiry. A sign-in whose identity provider issues no refresh token cannot be renewed: the connection reports it with no expiry, serves it until the server rejects it, and then needs a new sign-in. An access token the host supplies is the host's to renew: the connection reports it as `Authenticated` with no expiry, whatever `expires_at` the bundle carries, and schedules nothing on it. The server judges the token, so one whose supplied `expires_at` has passed still works while the server accepts it. When the server rejects it, the call returns `AuthRequired`, and the host rotates it with `update_connection_credentials`.

A deployment that publishes no auth-config (`/api/v1/auth-config` answers 404) is anonymous. A credential supplied for such a connection is ignored, whatever it holds (an access token, a refresh token, or both): the connection comes up `Anonymous` and sends no `authorization` header, and the plugin logs one WARN per connection that names the redacted discovery address and carries no secret. A later credential update on the same connection does not repeat it. An empty credential bundle is the ordinary anonymous case and logs nothing.

During credential validation, an HTTP 401 from `/api/v1/services` (reached after the v2 probe falls back) records
`AuthRequired` and parks the connection as an auth failure in `AwaitingAuth`,
with reason `NeverAuthenticated` at bring-up or `CredentialsRotated` after a
credential update; HTTP 403 records `PermissionDenied` with the same
auth-failure park reasons. Other non-2xx responses and transport failures
remain `Transient` and park with reason `BackendUnreachable` at bring-up.

An operation on an address that no root serves returns `NoRoute`. When
registered connections are parked with no roots in `AwaitingAuth` or
`AuthFailed`, the message can also report fixed auth-state labels, including
before authentication permits discovery of their object addresses. Permission
denial is distinguished from a sign-in failure. The labels reach callers
through the core Router as well and contain no connection identifiers,
endpoint URLs or last-attempt error text. Through the Router, these diagnostics
are best-effort and may be absent when connection snapshots are not promptly
available; the message then remains `no route matches address`. The built-in
authorization layer exposes these labels only to callers allowed to list
connections. When present, the labels let a host distinguish "not signed in"
from "no such root". With no such connection, the message is exactly
`no route matches address`.

The connection's route table combines `ListTopLevelAddresses` (browsable,
`visibility=Visible`) with literal-prefix `ListRoutes` entries
(`visibility=Hidden`, routable but not browsable). A route such as
`https://storage.example/**` installs a hidden server root; explicit folders
from the browse list stay visible below it. An address published by both
sources stays visible, and routes already covered by a published root are
omitted. A principal with grants only inside a root can use typed URLs,
bookmarks, and references without receiving a browsable root. Diagnostics
include hidden roots and their visibility. With permissions enabled, a
Storage Service filters `ListRoutes` per caller under its `list_routes`
operation, so a below-root principal receives a hidden root only when the
deployment grants that action on the root, remapped through
`config.permissions.actionNames` so the grant does not also confer read.

Only patterns ending in `/**` with no other `*` are admitted, through the
same address validation as browsable roots. Other patterns and invalid
prefixes are omitted with an aggregated warning; wildcard routing is not
supported. `Unimplemented` from `ListRoutes` is treated as an empty route
list for compatibility with servers that implement only the browse RPC.
Other discovery errors propagate.

**Explicit credential updates on discovery connections are identity
replacements, including same-account bearer rotations.** The plugin cannot
prove that an opaque host-supplied bearer names the current account, so
`update_connection_credentials` advances the identity generation and
invalidates in-flight discovery and watcher snapshots. Every accepted
replacement:

- re-discovers the roots for the supplied credentials;
- makes each open directory watch yield `Lapsed` and subscribe fresh,
  without the previous principal's reconnect token;
- replaces the refresh token and cached machine credentials, clearing any
  slot absent from the new bundle; and
- withdraws the previous roots and parks the connection as
  `AwaitingAuth/BackendUnreachable` if post-install discovery fails, even
  transiently. The replacement credentials remain installed; retrying the
  update or signing in again retries discovery.

For continuity-preserving discovery renewal, let the plugin's OAuth
refresh-token or client-credentials flow refresh the current identity.
These routine refreshes preserve the identity generation and published
roots, resume directory watches with their reconnect tokens, and retain
cached grant credentials when the refresh response omits them. A host
that instead calls `update_connection_credentials` on a timer accepts the
replacement behavior above on every call. Direct endpoints retain the
[host-driven rotation contract](#a-host-supplied-bearer-and-how-to-rotate-it)
and fence discovery snapshots on bearer changes.

An interactive sign-in's `Succeeded` event carries a connection whose
address roots are discovered and installed in the route table, so a host
may route to them as soon as it observes the event, with no polling of
the root list. If discovery in the post-sign-in session-establishment step
fails or both discovery sources publish no usable roots, the flow reports
`Failed` with that error (`NotConfigured` for an empty address space) and the
connection is parked
`AwaitingAuth` with reason `BackendUnreachable`. This is separate from
credential-validation failures described above: the sign-in's credentials
remain installed, so a later `update_connection_credentials` or `reauth`
retries discovery. A connection that already routes keeps its routes across
a same-identity token refresh; a further interactive sign-in discovers roots
again for the account that signed in, since the roots a deployment publishes
belong to the account that asked. An explicit credential update on a discovery
connection also establishes a new identity and re-discovers its roots.
If that discovery fails, the previous
account's roots are withdrawn rather than kept, so the new bearer is
never sent to roots its account did not publish.

The `grpc` value in the discovery response is interpreted per the
standard gRPC name-resolution scheme: `grpc://host:port` for
plaintext, `grpcs://host:port` for TLS. The plugin rewrites these to
tonic's native `http://` / `https://` internally and accepts those
schemes as direct equivalents. That applies to the values *inside a
discovery response*; an `http(s)` value in `address` itself always
names a discovery service, never a gRPC endpoint. A bare `host:port` (no scheme)
defaults to plaintext for local addresses (`localhost`, `*.local`,
loopback / private IPs) and TLS for everything else, so a public
domain typed without a scheme isn't silently downgraded. The
service deployment guides may use older wording around `http://` vs.
`grpc://`; the rules above are what this client actually applies.

### Associated services on a root

Every root a connection publishes carries the same services list (`RootInfo::services`), derived from the services document the connection's discovery fetched; `services_refreshed_at_unix_nanos` is when that document was fetched. The list is:

| Discovery entry | Published entry |
|---|---|
| Each fully-qualified gRPC service a schema-version 2 entry advertises, other than the storage services | `transport = "grpc"`, `kind` = the service name (the Live Edit service is `nvidia.omniverse.live.v1alpha.LiveService`), `endpoint` = the entry's gRPC URL |
| A schema-version 2 entry with a REST URL and no gRPC service | `transport = "http"`, `kind` = the entry's `name`, `endpoint` = its REST URL |

- The storage services (`FileObjectService`, `FileFolderService`, `VersioningService`, `CapabilitiesService` and `MetadataService` in the `nvidia.omniverse.storage` packages, any version) are the connection itself and are never published; another service an entry advertises beside them is.
- An endpoint is published only when it parses as a URL naming a host, with a valid port if it has one and no userinfo, in a scheme that fits its transport. A gRPC URL is read through the same rule this plugin dials with (the `grpc` value rules above) and names no path, query or fragment; a REST URL is `http://` or `https://`.
- `tls` is how this plugin itself would dial the endpoint: `grpcs://` and `https://` are `Required`, `grpc://` and `http://` are `Plaintext`, and a bare gRPC `host:port` is `Plaintext` for a host the plugin dials in cleartext (localhost, `*.local`, loopback, private and link-local addresses) and `Default` (TLS) for any other.
- Every entry has `source = Discovered` and requests no realm; ovstorage stamps the realm and auth connection from the connection that published the root.
- An entry whose URL is missing or fails the check above, or a REST entry with no name, is dropped with a WARN, and does not claim its `(transport, kind)`. At most one entry per `(transport, kind)` is published: the first in document order wins, and each later one is dropped with a WARN.
- A schema-version 1 document (the `/api/v1/services` fallback) publishes no services: it is translated into the names this plugin dials, so it never yields a Live Edit entry.
- A direct gRPC endpoint has no discovery, so its roots carry an empty list with `services_refreshed_at_unix_nanos = 0`.

The document is fetched once per connection, so roots discovered again later (after a sign-in as another account, for example) carry the same list and refresh time.

### Stored credentials are shared by persistence_id

The discovery URL, the OIDC client, and the connection's `persistence_id`
select one durable key. Its `oauth_pair` record contains the refresh token,
access token, their available expirations, and a generation, written atomically
as one unit. Its `sign_in_generation` marks the first generation of a sign-in:
refresh rotations preserve it, while a new interactive sign-in or explicit
credential replacement advances it.

Only plugin-owned sign-ins — an interactive sign-in or a warm-continue from
the stored row — read, write, or remove that row. A connection serving a
host-supplied bundle neither adopts a stored sign-in nor deletes one, so
removing it leaves another tool's sign-in in place. Supplying a host bundle
to a plugin-owned connection also leaves its earlier stored row untouched.
If verification rejects that update, the parked connection neither adopts nor
removes the earlier row. Pending writes for the plugin's existing sign-in can
still complete until the host replacement commits, preserving any refresh
successor already consumed by the plugin. A completed interactive sign-in
restores the plugin's access to the row.

Set `persistence_id` when two connections point at one discovery URL
and OIDC client but are meant for different accounts — for example a
personal and a service account on one deployment. Give each connection
its own value (`alice-work`, `ci-runner`). It is a durable key, not a
label: choose it once and leave it. Adding or changing the effective
`persistence_id` moves the connection to a fresh credential and requires
signing in again. Any refresh token under the previous key remains stored;
the connection using the new key does not reference it. The host application
or operator that manages the secret store is responsible for removing unused
entries; changing `persistence_id` does not delete them. The key is deliberately
separate from `display_name` so renaming a connection never disturbs its credential.

The shared `validate_persistence_id` rule rejects surrounding whitespace
with `InvalidArgument` at connection creation; it does not trim the value.

This also serves two components of one application that do not know about
each other — for example, two plugins of one host application, each with
its own Stack. Give each component a distinct, stable `persistence_id`.

Set the value once per Stack with Rust `StackBuilder::persistence_id`,
Python `Stack(persistence_id=...)`, C `ovstorage_set_stack_persistence_id`,
or C++ `Stack::set_persistence_id`.
For stacks loaded from TOML, set `persistence_id` per connection in each
`[ovstorage.connections.config]` table. Python `Stack.from_config()` does
not accept a stack-level `persistence_id` option.

Eligibility follows the connection
request's `backend_kind`: its backend schema must declare `persistence_id`,
regardless of the target layer, which may be a wrapper. Rust and Python use
the Rust `StackBuilder` to discover these schemas from registered backend
factories and backend kinds listed by attached layers, including wrappers.
C and C++ copy backend kind names and schema eligibility from each registry
supplied to `ovstorage_add_layer_to_stack`; factories pinned by declared layers
take priority.
A registered backend kind does not need its own layer to receive injection.
A kind outside those copied snapshots receives no injection in C or C++.
An explicit per-connection value,
including an empty string, takes precedence over the stack-level value.
`StackBuilder::connection_config_defaults` applies only to kinds whose
registered backend factory declares every default key. For those kinds, a
default `persistence_id`, including an empty string, takes precedence over
the stack-level value. In Rust and Python, a kind exposed solely by an
attached handle receives no host defaults, so its declared `persistence_id`
can still receive the stack-level value. An explicit per-connection
`persistence_id` and a host default for that key are mutually exclusive:
using both rejects the connection with `InvalidArgument`, even if their
values match or are empty, regardless of backend eligibility.
The kind name for this plugin is `omniverse-storage-service`.

When component Stacks are attached inside an outer Stack, eligible connection
and probe requests that lack `persistence_id` inherit the outer Stack's value
first. The attached Stacks preserve that key, so their distinct stack-level
values do not separate these requests. Leave the outer Stack's value unset
or supply the intended per-connection value explicitly to retain distinct
component IDs. This applies to requests traversing the outer Stack; it does
not change connections already created in an inner Stack or requests sent
directly to it.

If an inner Stack supplies `persistence_id` through
`connection_config_defaults`, it rejects connections and probes carrying
an outer-injected or explicit value with `InvalidArgument`, even if the
values match or are empty. To use the inner default, leave the outer value
unset and omit the per-connection key.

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
[not recommended for new deployments](plugin-broker.md#broker-storage-plugin-kind-broker).
There is no recommended broker-based path for new deployments. Existing
deployments can use the [broker operator guide](../broker-operator/README.md),
with separate `ovstorage-broker` deployments for separate trust scopes.
`persistence_id` provides credential hygiene within an application, not
isolation from code sharing its process.

Because `interactive` gathers no credential fields, cold-start authentication
runs through the plugin's `authenticate(...)` entry point. The host
chooses `InteractiveAuthCapability::Browser` (PKCE with a loopback
redirect) or `Headless` (RFC 8628 device flow). Both surface
`AuthEvent` updates the host can render to the user. The result is
an `OAuthToken` the host installs as the connection's credentials.

### Token reads by the stack owner

A connection reached through discovery reports the realm `discovery:<discovery root>/` in `Connection.realm`; a direct-endpoint connection reports none. The stack owner's credential authority (`ovstorage_get_access_token`, `ovstorage::CredentialAuthority::token_for`) reads the connection's current OIDC access token, refreshing it first when it is inside the connection's refresh skew, and `ovstorage_watch_tokens` reports each change: `Rotated` when a sign-in, refresh, or credential update installs a new access token, and `Revoked` when the connection parks after a rejected refresh, is removed, or is closed. A host-supplied static bearer is not an access token the plugin manages, so a read answers `Unsupported`; a parked connection answers `AuthRequired`. The refresh token never leaves the plugin.

### Signing out

Signing out has two host-facing operations:

1. **Drop the local session:** drop or close the Stack. Nothing durable
   changes; another connection can resume the stored credential.
2. **Forget the stored credential on this machine:** call
   `remove_connection`. It deletes the stored credential only for a
   plugin-owned sign-in. A connection using a host-supplied bundle removes
   nothing. A stored credential from an earlier plugin-owned sign-in is kept
   when the host bundle is supplied and when `remove_connection` runs; remove
   that credential separately from the host's secret store, retaining the
   generation watermark described below. For a plugin-owned connection, the
   credential may remain stored if another live connection in the same
   connection set shares its stable id, or if the durable delete fails; the
   latter failure is recorded but does not make removal fail. A successful
   removal therefore does not guarantee that the
   durable credential was deleted. When deletion runs and succeeds, the
   stored credential is gone from this machine. This does not revoke tokens
   already issued: they remain valid at the identity provider
   until they expire, and other processes on this machine may keep serving
   until their access tokens expire or the server rejects them. To invalidate
   credentials at the provider, use its revocation or account tools.

Deletion retains the non-secret `oauth_pair_generation` entry under the same
key. This generation watermark prevents a later sign-in from reusing a deleted
pair's generation, so a stale refresh cannot overwrite it. Keep the watermark
when cleaning up secret-store entries. If deletion encounters an unreadable
generation, it retains an exhausted watermark and future writes to that key
fail closed with `CredentialUnavailable` (`OAuth pair generation exhausted`).
Interactive sign-in can still succeed and serve requests from memory, but its
credential is not saved; restarting requires another sign-in. The logs report
`interactive refresh-token persist failed; durable store not updated (memory authoritative)`
on target `ovstorage.omniverse_storage_service.auth`, and
`interactive credential reconciliation failed` on target `ovstorage.connection`.
After removing the corrupt credential, choose a new `persistence_id` and sign in
again to resume durable storage.

### Reads under service overload

When the service sheds load, the plugin retries `stat`, `read`, `get_latest_version`, `check_access`, and listings of objects or versions. For either kind of listing, one budget covers opening the stream and receiving its first entry. Once the caller receives an entry, subsequent errors go directly to the caller. The plugin retries only `Transient` (for example, gRPC `UNAVAILABLE` with “reset reason: overflow”) and `ResourceExhausted` (gRPC `RESOURCE_EXHAUSTED`). It returns `DeadlineExceeded` immediately. Writes and all other mutations get one attempt under this policy.

The plugin makes up to five attempts, including the first. If an attempt takes at least 5 s and fails, the plugin returns the error without starting another attempt. Without a server hint, the plugin uses full jitter, choosing a random wait between zero and 100 ms before the first retry and doubling the upper bound for each subsequent retry. These waits total at most 1.5 s. If retries end in an overload error, the caller receives the service’s last error with the attempt count.

The service can set the wait with `grpc-retry-pushback-ms` in milliseconds or, when that header is absent, `Retry-After` in whole seconds or as an HTTP date. The plugin caps each wait at 5 s, for at most 20 s of waiting between attempts. If `grpc-retry-pushback-ms` is negative, exceeds 2,147,483,647, or fails to parse as an integer, retries stop. When a streaming read fails during establishment, a retry hint in the final gRPC status takes precedence over one in the initial response headers.

When a host `retry` layer retries the request, the plugin makes one attempt per call. That layer owns the only retry budget and uses its own backoff. Server pushback does not apply in this configuration. To turn off overload retries, configure that layer with `max_attempts = 1`.

### Precondition shape

The Storage API wire carries opaque `ResourceIdentity` values as
precondition tokens. In this plugin, `encoded_identity` is an etag:
it validates the resource the caller already observed, and it is not
a version address. The Storage API contract defines each ResourceIdentity as a
specific immutable object instance and explicitly marks it suitable as a cache
key. In Layer terms, that promise means one encoded identity is not rebound to
different bytes, including after the original instance becomes unavailable.
The service may mint different identities for the same bytes, but `Strong`
requires only the other direction: equal tokens identify equal bytes. A
non-empty encoded identity is therefore declared `Strong` in object metadata;
that declaration follows the service contract rather than the opaque token's
spelling. Read pins compare with the current address; mutation preconditions
map onto the service's conditional fields:

- `ReadOptions::if_match` — `Option<String>` etag, compared with the identity
  returned by `ReadFromAddress` as soon as its first frame names it, before
  the client waits for a body or redirect frame. A mismatch returns
  `PreconditionFailed` with the observed identity in `new_etag`, even when the
  stream then fails. An answer without an identity returns its bytes without
  enforcing the pin.
  For a redirect, `Read(resource_identity)` binds the transfer to the observed
  immutable version; this RPC alone selects retained versions and does not
  test whether the address still names them.
- `DeleteOptions::if_match` — `Option<String>` etag, forwarded as
  `DeleteRequest.previous_version.encoded_identity`.
- `UpdateMetadataOptions::if_match` — returns `Unsupported`; the Storage API
  metadata service preconditions individual metadata keys rather than
  the whole object identity.
- `WriteOptions::if_dest = IfDestExists::MatchEtag(etag)` — forwarded
  to the Storage API write request's destination identity.
- `WriteOptions::if_dest = IfDestExists::Fail` — returns `Unsupported`
  at the Layer boundary; the Storage API wire has no destination-must-not-exist
  predicate (`supports_no_overwrite_write = false`).
- `CopyOptions::if_source` — `Option<String>` etag, forwarded as
  `CopyRequest.source_resource_identity`. When absent, the plugin
  must `Stat` the source because the Storage API `Copy` RPC requires a
  source identity even for an unconditional copy.
- `CopyOptions::if_dest = IfDestExists::MatchEtag(etag)` — forwarded
  as `CopyRequest.previous_version`. Despite the generic field name,
  the Storage API defines this as the destination's expected current identity;
  the source identity is `CopyRequest.source_resource_identity`.
- `RenameOptions::if_source` — forwarded as
  `MoveRequest.source_previous_version` as an etag precondition.
- `RenameOptions::if_dest = IfDestExists::MatchEtag(etag)` —
  forwarded as `MoveRequest.destination_previous_version` as an etag
  precondition. The Omniverse Storage Service exposes real two-sided
  preconditions on move.

The etag is opaque to the Layer and is used only for optimistic
concurrency. Version selection and version listing use addresses:
Storage API `VersionInfo.resource_address` is the version-pinned address the
plugin returns as `ObjectInfo.address`. If the Omniverse Storage Service refuses
a supplied read or copy source identity, the plugin reports `PreconditionFailed`
with `ErrorContext::Identity { new_etag: None }`; it does not reinterpret
`ResourceIdentity` as an address query parameter.

Under `StatOptions::versioned_address` / `ListOptions::versioned_address`,
`stat`, `list` and `list_stream` obtain a `VersionInfo.resource_address` for
each file through `VersioningService.EnumerateVersions` — one call per object,
per file entry on list, where a failed lookup fails the call. When the request names `USER_METADATA` or `MODIFIED_BY` and has a non-empty identity from `Stat` / `ListStat`, the plugin
selects the version with that same identity, even if enumeration observes a
newer head. If that identity is absent from the version stream, the original
facts and identity metadata are returned without a pin. If neither field is requested, or if there is no observed identity, the newest version is
selected. The selected `VersionInfo.resource_info` supplies the entry's etag,
size and mtime, so the pin, facts and identity-keyed metadata describe the same
version; the address and kind stay the caller's. The pin is returned verbatim
as `ObjectInfo.versioned_address`. An address the service rejects as already
a version address is echoed with the `Stat` facts it already describes; an
object with no versions answers `None`; subfolders answer `None`. With the
flag clear the field is `None`, because `Stat` and `ListStat` carry no version
address.

The Storage API has no folder `Stat`: its S3 backend rejects `x/`, and
the conformance suite requires `NOT_FOUND` for a folder addressed as `x`.
The plugin skips `Stat` for a trailing-slash address and probes with one
`FileFolderService.ListStat` call on the trailing-slash URI, reading at most
one frame before dropping the stream. A slash-less address costs one `Stat`,
plus the same probe only if `Stat` answers `NOT_FOUND`. A successful probe,
including an empty stream, returns `ObjectKind::Directory`; probe `NOT_FOUND`
stays `NotFound`. The returned address keeps the caller's spelling, and a
folder's `versioned_address` is `None`. When the request names `USER_METADATA` or `MODIFIED_BY`, one additional
`MetadataService.GetMetadata` call on the trailing-slash URI runs concurrently
with the folder probe and supplies metadata merged as for files;
`InvalidArgument` or `Unimplemented` means no metadata, as it does for files.

**Version address shape**

`list_versions` calls `VersioningService.EnumerateVersions` with the
resolved `resource_address`. That field is required for the
address-first API; the plugin does not synthesize a version request
from `ResourceIdentity.encoded_identity`, does not fall back to an
encoded-identity token when the address is missing, and does not parse
or rewrite version-pinning query parameters out of the returned URL.
The returned address is used whole, but it is not opaque: the host
canonicalizes it like any other address, so a server that returns a
non-canonical spelling is normalized rather than routed as a distinct
node. Two consequences for a caller: an address that survives may be
spelled differently from what the server sent, so comparing it byte-wise
against a server-side value breaks; and an entry the host cannot
canonicalize is omitted from a listing rather than failing the page it
appeared on. Each streamed version
becomes an `ObjectInfo` whose address is the returned version-pinned
`resource_address`, projected back into caller space by the host.
`versioned_address` on `list_versions` and `get_latest_version` entries is
that same returned `resource_address`, whole.

`get_latest_version` first calls `VersioningService.EnumerateVersions`
and chooses the latest item according to `versions_order`:
`NEWEST_FIRST` selects the first item, `OLDEST_FIRST` selects the last
item, `BY_KEY` selects the item with the greatest `sorting_key`, and
`UNSPECIFIED` returns `Unsupported`. If the service rejects the input
as an invalid version-enumeration address, the plugin treats it as an
already version-pinned resource address, stats that exact address, and
returns it unchanged.

**Layer-to-RPC mapping**

| Layer method | gRPC RPC |
|------------|----------|
| `instantiate` | `CapabilitiesService.ListTopLevelAddresses` (after HTTP service discovery, or directly against a configured gRPC endpoint) |
| `stat` | `FileObjectService.Stat` for a slash-less address; a trailing-slash address skips `Stat`, and it or a `Stat` answering `NOT_FOUND` triggers a one-frame `FileFolderService.ListStat` probe of the trailing-slash address, returning `ObjectKind::Directory` (`NOT_FOUND` stays `NotFound`); plus `VersioningService.EnumerateVersions` for files when `StatOptions::versioned_address` is set; plus, when `fields` includes `USER_METADATA` or `MODIFIED_BY`, `MetadataService.GetMetadata` at the caller's address (in parallel with `Stat`) and at the identity `Stat` returned, merged with the identity's keys winning, or on the trailing-slash URI for a folder |
| `read` | `FileObjectService.ReadFromAddress` (server-stream); chunks → `ReadResult::Stream`, `Redirect` → `ReadResult::Redirect` |
| `write` / `write_stream` | `FileObjectService.Write` (bidi); inline body, single `ResourceInfo` response |
| `write_redirect` + `continue_write` | `FileObjectService.Write` returning `WriteRedirect` (single PUT) or `MultipartUpload` (parts), finalized via `CompleteRedirectUpload` / `CompleteMultipartUpload`; aborts via `AbortMultipartUpload` |
| `delete` | `FileObjectService.Delete` |
| `list` | `FileFolderService.ListStat` (server-stream); plus one `VersioningService.EnumerateVersions` per file entry when `ListOptions::versioned_address` is set; plus, when `fields` includes `USER_METADATA` or `MODIFIED_BY`, two concurrent `MetadataService.GetMetadata` reads per file entry (its address and its identity), merged as for `stat` |
| `list_versions` | `VersioningService.EnumerateVersions` (server-stream; requires `resource_address`); each item's `versioned_address` is its own address |
| `get_latest_version` | `VersioningService.EnumerateVersions` with `versions_order` selection; `FileObjectService.Stat` fallback when the service rejects an already version-pinned address; `versioned_address` is the returned address |
| `create_directory` / `delete_directory` | `FileFolderService.CreateFolder` / `DeleteFolder` |
| `copy` / `rename` | `FileObjectService.Copy` / `Move` |
| `update_metadata` | `MetadataService.UpdateMetadata` (one RPC per key) |
| `check_access` | `FileObjectService.Stat` to resolve the object, then `MetadataService.GetMetadata` for the `acl` user-metadata key at the address and at the identity `Stat` returned, the identity's value winning (list of `read` / `write` / `admin` strings) |
| `watch_directory` | Non-recursive only: `recursive: true` returns `Unsupported` before any request. `EventConsumerService.ConsumeNonDurableEvents` (live bidi stream, `STARTS_WITH_LAZY` prefix filter on `omni.storage.{,dir_}{created,deleted}`); the service reconnect token stays private to this subscription, and a continuity gap emits `Lapsed` so callers relist, except a change missed while a watch moves to a new bearer (see *Directory watching on a direct endpoint*); transient and capacity faults, a clean close and a broker cancel are re-subscribed, and an `Err` item is the stream's last, on which the host re-opens the watch and re-lists |
| `watch_address_roots` | `CapabilitiesService.ListTopLevelAddresses`, single `Snapshot` (no delta feed today) |

**`user_metadata` on a write lands in a second stage, and the object
commits first.** The service's write RPC carries no metadata, so the
plugin writes the object, then issues one
`MetadataService.UpdateMetadata` per key — the same path
`WriteOptions.message` takes under the `x_ov_message` key, outside the
`ovstorage_` namespace. Key names pass to the metadata service
unchanged, so the service's own naming rules apply on top of the
portable subset in
[User-metadata keys](CONFORMANCE.md#user-metadata-keys).

Post-commit annotations (`WriteOptions.user_metadata` and
`WriteOptions.message` after inline write, single-redirect completion,
and multipart completion, plus `CopyOptions.message` and
`RenameOptions.message` after `Copy` and `Move`) are sent to the
committed location the commit RPC returned — on the current wire, the
response's `ResourceIdentity` (`encoded_identity`, standing in for the
committed `ResourceAddress` + etag pair) — rather than the caller's
destination address, which means "latest" and can land on a newer
version if another write commits in between. When a commit response
carries no identity (or an empty `encoded_identity`), the post-commit
stage falls back to the destination resource address, degrading the same
way `stat` and `list` do when `ResourceInfo` carries no identity.

The metadata service keys metadata by the URI it is given: a versioned
location (the identity a commit or `Stat` returns) holds per-version keys,
and the caller's address holds versionless ones. A stat or list requesting `USER_METADATA` or `MODIFIED_BY` therefore reads metadata from both addresses. `stat` sends `GetMetadata` at the caller's
address in parallel with `Stat`, then `GetMetadata` at the identity
`Stat` returned; `list` and `list_stream` send the same two reads per
file entry, concurrently, using the entry's address and identity. The
two results are merged, and on a duplicate key the identity's value wins
over the address's. When there is no identity (or an empty
`encoded_identity`), or it equals the address, only the address's keys
are returned, which is how the post-commit stage degrades too. A folder
`stat` reads only the trailing-slash URI, concurrently with the existence
probe; folders provide no identity. Either read answering
`INVALID_ARGUMENT` or `UNIMPLEMENTED` contributes no keys; other errors
fail the call.

On the Storage API's filesystem reference service (the release bundle's
`filesystem_example`), identity-keyed
and address-keyed metadata are separate stores: a `GetMetadata` at the
plain address returns none of the keys written at an identity, and a new
version's identity starts with none of the previous version's keys. Post-
commit annotations therefore round-trip only through the layered reads
above (`stat` and `list` requesting either metadata field, and `check_access`); a
caller that sends its own `GetMetadata` at the plain address does not see
them, and after an overwrite they stay with the version they were
written for.

`check_access` reads the `acl` key the same way: at the caller's address
and, concurrently, at the identity `Stat` returned, with the identity's
value winning. `update_metadata` (including its read-back) addresses
`MetadataService` with the URI the caller gave, version selector
included. Because version
selectors in Storage API addresses are opaque to the plugin,
`update_metadata` forwards the caller's address as given without a
client-side pinned-address guard, and whether a key is scoped per
version or versionless (including `acl`, `modified_by`, `created_by`,
and `x_ov_message`) belongs to the metadata service rather than the
plugin.

**A caller key that does not land fails the write with
`PartialCompletion`.** The error carries `ErrorContext::Partial` naming
`completed: ObjectData`, `failed: UserMetadata`, the failure's outcome,
and `rollback: RollbackEffect::DestroysRequestedWork` — undoing the
committed stage would destroy the very object the caller asked for — plus
a next-action string describing the remedy. It covers every way the
stage can fail: a metadata service that is unreachable or answers
`Unimplemented`, which takes all the keys with it, and any individual
key's refusal.

The object bytes are durable and correct at that point, so this is **not
retryable and a retry Layer must not replay the write**. What repairs it
depends on why the stage failed, and the outcome in `ErrorContext::Partial`
names which case you are in. A service that was unreachable, or an
individual key it refused, is worth re-applying with `update_metadata`.
An `Unimplemented` answer is not: the deployment does not serve that RPC,
so the same call fails the same way every time. There the choice is to
accept the object without those keys or to route to a deployment whose
metadata service exists — retrying is a loop.

Re-read the keys with a `stat` requesting `USER_METADATA` (the ordinary stat
conversion leaves `user_metadata` unset) to see which landed for the
version it reports. With a returned identity, the keys that landed
belong to that identity, so a `stat` at the bare address shows them only
while the committed version is still the latest. `update_metadata`
patches the address as given: repairing at a bare address changes the
annotation to versionless scope, where it can remain visible after a
later overwrite without identity-keyed metadata. Re-apply keys this way
only if versionless scope is acceptable. External serialization cannot
make a bare-address repair version-exact; version-exact repair requires
the committed version's metadata URI, which the `PartialCompletion`
error does not carry.

Two failures are deliberately not surfaced to the caller. A failure
confined to the reserved `ovstorage_` namespace — `ovstorage_modified_by`
and its neighbours — returns `Ok`, because those keys are the host's, not
the caller's. And a `WriteOptions.message` stash failure is discarded
entirely, because that field is droppable by contract. Both cases still
emit the operator warning, which carries the failed and attempted counts
over the whole map, a sample key, and a flag for whether attribution
itself failed.

Code that treats a non-`Ok` write as "the bytes did not land"
mis-handles `PartialCompletion` — under that code the bytes did land.

This matches the multi-stage durability rule, which requires a plugin
whose durability lands in stages to surface a final-stage failure even
though the earlier stage has committed. This plugin is the in-tree
example of that shape: the object commits first, the caller's keys land
through the metadata service after it, and a failure of that second
stage surfaces as `PartialCompletion` rather than unwinding the bytes.

It is a separate question from the capability-driven silent drop the
plugin contract forbids: this backend *does* support user metadata, and
a plugin whose backend cannot store it must refuse a non-empty map
rather than write without it.

**Streaming guarantees**

`write_stream` is true-streaming: the host's `BodyStream` chunks
reach the gRPC seam one-by-one through a bounded async channel,
never buffered. `Body::LocalFile` reads via async I/O — no
`spawn_blocking` on the I/O path. The streaming-invariant test
drives ≥3 chunks totaling ≥64 MiB at 4 MiB through the bidi seam
and asserts bounded in-flight bytes, preserved chunk count, and
in-order arrival.

Range reads buffer the requested byte range only; the gRPC server's
stream interleaves the body bytes and `Redirect` envelopes, and the
client surfaces `Redirect` as `ReadResult::Redirect` for the host's
in-process redirect follower.

Multipart uploads return `WriteStep::Redirects` whose
`continue_write` points at part endpoints; finalize with
`CompleteMultipartUpload`. Aborts (cancel, error) explicitly call
`AbortMultipartUpload` so the server doesn't accumulate orphaned
parts.

**Redirect credential scope**

Both redirect paths — the `Redirect` frame the read stream interleaves,
and the `WriteRedirect` / `MultipartUpload` the write stream returns —
declare `RedirectScope.credential = unspecified`. Hosts treat that
exactly as `connection`: the redirect is not handed to a caller outside
the host process unless the operator has set
`redirect_credential_disclosure` to `allow`.

That is honest coverage rather than a gap this plugin is expected to
close. The redirect's URL and its `additional_headers` are copied
verbatim out of what the Omniverse Storage Service sent. The service
minted them against whichever cloud it federates to, and the wire says
nothing about their scope — a signature over the one object and an
`Authorization` header carrying the service's own credential arrive in
the same field. Declaring `request` would be a guess, and a wrong guess
in that direction hands out a credential; declaring `unspecified` costs
a proxied transfer instead, which is the failure worth having.

What it means in practice: under the default, a redirect-backed read
still returns its bytes — the host follows the redirect itself and
answers with a stream — while `write_redirect` is refused with
`Unsupported` so the body goes through the host, and a later round of an
already-started redirected write is refused with `PermissionDenied`.
Under `allow`, both are handed to the client with the service's headers
on them.

**ACL semantics**

The `acl` user-metadata key is a `ListValue` of permission tokens.
Mapping:

| Token | Layer ops granted |
|---|---|
| `read` | `read` |
| `write` | `write` + `update_metadata` |
| `admin` | `delete` |

Absent `acl` key or `MetadataService` returning `Unimplemented` →
grant all ops. An `acl` value that is not a list grants nothing;
unknown or non-string entries inside a list are ignored. The actual
RPC returns `PermissionDenied` if the storage server refuses;
`check_access` is a hint, not an authoritative gate.

**Capability bits**

The backend starts from static support for `writes_are_atomic`,
`supports_server_side_copy`, `supports_server_side_rename`,
`supports_atomic_rename`, `supports_write`, `supports_write_stream`,
`supports_write_redirect`, `supports_delete`, `supports_if_match_delete`,
`supports_list`,
`supports_native_metadata_patch`, `supports_version_listing`,
`supports_access_check`, and `supports_watch_directory`. Per
top-level address, it probes `GetFolderMode` to set directory
capabilities and `GetOptimisticLockingSupport` to set
`supports_if_match_write`; if those probes are unimplemented or fail,
the plugin keeps the descriptor defaults.

A connection configured with a direct gRPC endpoint does not advertise
`supports_watch_directory` unless `notification_address` is set.

For a discovery connection or a direct connection with
`notification_address` set, the `watch_directory_kinds` set is
`{created, deleted}` — the Omniverse
Storage Service emits no `modified` or `metadata_changed` events for
non-durable subscriptions, so the backend declares those off to avoid
host dispatch surprise.

`wants_list_backed_stat` is advertised: a `ListStat` entry carries the
same identity fields as a `Stat` answer (the resource identity as a strong
etag, the size and the modification time), so a `metadata_cache` above the
connection may answer a plain object `stat` from the parent folder's listing,
found or missing. The root declares `SIZE`, `MTIME` and `ETAG` in `list_entry_fields`, so a stat that asks for any of them, such as the USD resolver's, can be answered from the listing. `ResourceInfo` makes each of them optional, so an item that lacks one the stat asks for (or is listed without `resource_info` at all) is described by `Stat`. A direct `Stat` resolves these same three fields, including their absence, without an additional metadata request. A cached file entry can answer for requested values the listing supplied. A stat requesting `versioned_address` never fetches a listing, though a cached listing with the same flag can answer a plain field request.
Without the bit, each probe of a missing object costs a `Stat` and then the
trailing-slash `ListStat` folder probe.

Two shapes always reach `Stat`. A path-suffixed version address such as
`dir/scene.usd;2` (any `;` in the object's name, percent-encoded or not)
names a version the folder's listing does not hold, since the listing shows
only the live `scene.usd`; answering from it would report an existing
version as missing. And a `ListStat` item without `resource_info` proves
the object exists but carries no etag, size or modification time, so the
listing does not stand in for its `stat`. The listing still answers absence
for every name it does not hold.

Notably **not** advertised (false): `supports_no_overwrite_write`,
`supports_recursive_list`,
`populates_subdirectory_metadata`,
`populates_effective_permissions_on_stat`,
`supports_metadata_rewrite_emulation`. The recursive-list gap means
the host falls back to repeated one-level listings for subtree
traversal.

Recursive directory watching is **not supported**. A `watch_directory`
with `recursive: true` returns `Unsupported` before any request is
sent: a storage service can refuse the deep-prefix (`STARTS_WITH_GREEDY`)
filter a recursive subscription needs. `Capabilities` has no bit for
recursive watching, so this page is where the limit is advertised;
`supports_watch_directory` covers non-recursive watches only. A host
that needs a subtree watches each directory in it non-recursively.
Those watches cover only the directories they were opened on, so the
host keeps the set current itself:

- **Setup.** Open each directory's watch, the subtree root included,
  before listing that directory, so a change made during setup arrives
  as an event instead of falling between the listing and the watch.
  Reconcile the events seen during setup with the listings.
- **A new subdirectory** arrives as a `Created` event on its parent's
  watch. The event does not say the address is a directory, so the host
  stats it. If it is one, the host opens a watch on it, then lists it to
  catch anything created before that watch opened.
- **A deleted directory.** On a `Deleted` event for a watched directory
  the host drops its watch and the watches of every directory under it.
- **A lapse.** On a `Lapsed` or a final `Err` item the host re-lists the
  subtree and reconciles its watches with what it finds.
- **A failed step**, during setup or afterwards. When a stat, a listing
  or a watch open finds the directory gone (`NotFound`) or not a
  directory, the host drops it from the set and goes on with the rest.
  Any other failure of one of those steps is recovered by retrying the
  step with backoff, or by re-listing the parent as on `Lapsed`. Each
  failed step on each address has its own bound, which its retries and
  re-lists both count against. It resets only when that same step on
  that same address succeeds, so neither a successful re-list nor a
  success elsewhere in the subtree starts it over. The bound belongs to
  the address for the life of the subtree watch: an address dropped on
  `NotFound` and re-added by a later listing keeps its count. When any
  bound is reached, the subtree watch has failed: the host closes its
  watches and reports the error, as the plugin ends a watch with a final
  `Err`.

The statically-advertised bits describe what the **protocol** offers,
not what the connected deployment implements. A service that has not
implemented `FileObjectService.Copy` answers `Unsupported` even though
`supports_server_side_copy` is `true`, and only the two probed bits
above are negotiated per root. This is the general capability rule
(see [Capability vocabulary](../plugin-development/README.md#capability-vocabulary)),
not a defect specific to this plugin: `true` is not a guarantee, so
callers handle `Unsupported` from any advertised operation.

**Threat model**

Credentials live in `SecretBundle::oauth` and are redacted in
`Debug` output. The bearer-token interceptor is the only place the
plaintext access token is read *on the request path*; it's installed
into the `tonic::transport::Channel`'s request layer and not exposed
elsewhere in the plugin's API. Operators who route private prefixes to this
backend must trust the Omniverse Storage Service's TLS configuration and the
OIDC issuer; the plugin does not pin server certificates beyond the
default rustls root-cert store.
