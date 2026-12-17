# Configuration (`ovstorage.toml`)

`ovstorage` reads its configuration from a TOML file. A deployment
describes its **Stack as data**: a named graph of layers plus the
credential bindings that connect backends. The CLI, the MCP server, and
the REST gateway all load this same `[ovstorage]` schema; a host adds
only its own sections on top (the REST gateway adds `[server]`, the broker
adds `[listener]`, and each carries its own `auth` block inside).

A file that declares no `[ovstorage]` table is not an error: the loader
returns an **empty stack**, and no config struct rejects unknown keys, so
foreign tables are read past in silence. Only a syntactically invalid file is
an error (`InvalidArgument`), and a missing file is a `NotFound`. See
[§ The empty stack](#the-empty-stack) for what an empty stack answers.

The CLI, the MCP server, the REST gateway, the broker, and direct library
hosts all read the `[ovstorage]` schema described on this page.

## Outbound HTTP proxy

Outbound HTTP proxy policy is process-wide rather than part of the Stack
graph. Set the standard environment variables before starting an ovstorage
host; every loaded plugin sees the same process environment:

| Variable | Meaning |
|---|---|
| `HTTP_PROXY` / `http_proxy` | Proxy for HTTP destinations. |
| `HTTPS_PROXY` / `https_proxy` | Proxy for HTTPS destinations, normally using HTTP CONNECT. |
| `ALL_PROXY` / `all_proxy` | Fallback proxy when the protocol-specific variable is absent. |
| `NO_PROXY` / `no_proxy` | Comma-separated hosts, domains, IP addresses, or CIDR ranges that connect directly. |

Protocol-specific variables take precedence over `ALL_PROXY`. Uppercase takes
precedence when both cases are present. The clients snapshot these values when
their connection pools are built, so changing them in a running process does
not reconfigure existing connections; restart the host to apply a new proxy
policy.

The S3/SQS connector honors these variables like every other client. A host
that exports `HTTP_PROXY` or `HTTPS_PROXY` for unrelated reasons therefore
routes S3 traffic through that proxy, with no configuration of its own.
Add private or on-prem S3 endpoints — MinIO, Ceph, and other in-cluster object
stores a corporate egress proxy cannot reach — to the `NO_PROXY` list
to keep them direct.

`NO_PROXY` matches an entry against a host in one form only. `*` and domain
suffixes apply to named hosts; an endpoint written as an IP literal such as
`http://10.20.30.40:9000` is matched only by that address or by a CIDR range
that contains it. `NO_PROXY=*` therefore does **not** bypass an IP-literal
endpoint — list the address or a range like `10.0.0.0/8` alongside it.

Two conditions disable proxying altogether, both from the underlying HTTP
clients rather than from ovstorage:

- Setting `REQUEST_METHOD` marks the process as a CGI script and causes every
  proxy variable to be ignored. This is the standard httpoxy mitigation, and it
  applies whatever the variable's value is.
- A proxy variable naming a scheme the transport cannot use is not ignored —
  requests fail instead. `ALL_PROXY=socks5h://…` makes S3, SQS, and the
  reqwest-backed backends fail with an unsupported-scheme dispatch error rather
  than connecting directly. A host that exports a SOCKS proxy for other tools
  must therefore bypass ovstorage's destinations through `NO_PROXY`, or unset
  the variable for the ovstorage process.

```sh
export HTTPS_PROXY="http://proxy.example.com:8080"
export NO_PROXY="localhost,127.0.0.1,::1,.corp.example.com"
ovstorage --config ./ovstorage.toml stat s3://assets/scene.usd
```

The policy covers ordinary outbound HTTP(S) used by the HTTP, S3/SQS, GCS,
Azure, and OpenDAL backends; redirect following; OAuth/OIDC and JWKS calls;
service and broker discovery; Nucleus large-file transfer; and HTTP telemetry
export. It does not change inbound REST or broker listeners, gRPC channels, or
Nucleus WebSocket transports.

Proxy endpoints use `http://` or `https://`. An HTTPS destination can still use
an `http://` proxy: the client establishes a CONNECT tunnel before negotiating
TLS with the destination. SOCKS, PAC/WPAD, and NTLM/Kerberos/Negotiate proxy
authentication are not supported — and for SOCKS specifically, "not supported"
means requests fail rather than fall back to a direct connection, as described
above.

For a Basic-authenticated proxy, percent-encode the credentials as URL userinfo
and inject the complete value through the process's secret manager or service
environment:

```sh
export HTTPS_PROXY="http://proxy-user:${PROXY_PASSWORD}@proxy.example.com:8080"
```

Do not commit proxy credentials to `ovstorage.toml` or place
`Proxy-Authorization` in an HTTP connection's `default_headers`. Error messages
redact URL userinfo, but environment access and process inspection remain part
of the host operator's trust boundary.

Native desktop proxy settings are not an ovstorage configuration source.
Windows and macOS expose transport-specific proxy stores, while Linux has no
single system proxy registry, and the AWS and reqwest transports do not consume
those stores uniformly. Environment variables therefore provide the portable,
predictable policy for the whole process.

## Content cache (usd-content-cache)

The content cache is an opt-in forward-proxy path for storage-origin reads. One
host-level table configures every content-cache-aware backend connection and
every layer that reads through the cache, including each `redirect_follower`
and `copy_rename_fallback` layer:

```toml
[ovstorage.content_cache]
url = "https://ucc.example.com:8443"
tls_verify = true
```

| Key | Type and default | Meaning |
|---|---|---|
| `url` | URL, required | `http://` or `https://` forward-proxy endpoint. User information, query strings, and fragments are rejected. |
| `tls_verify` | boolean, default `true` | Verifies the certificate presented by an HTTPS proxy endpoint. `false` accepts any certificate on that hop only, and has no effect on an `http://` endpoint. |

The CLI, MCP server, and file-backed Python loader accept
`OVSTORAGE__CONTENT_CACHE__URL` and
`OVSTORAGE__CONTENT_CACHE__TLS_VERIFY`. The broker spellings are
`OVSTORAGE_BROKER__OVSTORAGE__CONTENT_CACHE__URL` and
`OVSTORAGE_BROKER__OVSTORAGE__CONTENT_CACHE__TLS_VERIFY`; replace
`OVSTORAGE_BROKER` with `OVSTORAGE_REST` for the REST gateway. As with other
environment overlays, boolean values use TOML-compatible `true` or `false`.
The native C/C++ path loader ignores this table because its pure-C runtime has
only the file backend and makes no storage-origin HTTP requests.

The host validates this table, stamps it onto every `redirect_follower` and
`copy_rename_fallback` layer and every other layer whose kind declares the two
content-cache fields, and supplies it as connection defaults only to backend
descriptors that declare them. It stamps only these cache keys: no
`retry` layer's budget changes when the table is set (see the failure policy
below). The flat `content_cache_url` and
`content_cache_tls_verify` keys those layers read are host-owned output, not
an operator spelling, and that ownership is enforced rather than advisory. Each
refusal is `InvalidArgument` naming the layer or connection and the table to
set instead:

- **On connections, always.** Whether or not the host table is set, an
  `[[ovstorage.connections]]` entry that carries either key is refused at
  startup, and a runtime `add_connection` or `probe` request that carries
  either key is refused at the call.
- **On layers, depending on the table.** With the table set, a layer whose
  stamped value differs from it is refused at startup, and one that spells
  both keys identically is tolerated, because that is what the host's own
  stamp looks like. Without the table, any flat cache key on a layer table is
  refused at startup.

`ovstorage write-config` lifts the stamped keys back into the table so a saved
file reloads under any host (see
[Portability](#portability-ovstorage-write-config)).

| Request class | Route | Reason |
|---|---|---|
| An anonymous HTTP(S) fallback request whose URL carries a query, including a redirect hop | Direct to origin | Any query field can carry a credential intended for that origin. This applies to metadata and payload reads. |
| Other object payload reads that are anonymous or carry their grant in the URL | Content cache | Reuses content pinned to an etag across clients; an unpinned read is fetched fresh (see below). |
| Object payload reads authorized by a request header | Direct to origin | The cache key leaves the header out, so the answer could never be stored for reuse; going direct keeps the credential off the proxy hop (see below). |
| Metadata reads, including stat and list requests and the blob reads behind an Azure Change Feed watch (`Segments.json`, segment manifests, Avro chunks), however they are authorized, except anonymous HTTP(S) fallback requests whose URL carries a query, Hugging Face `paths-info`, and GCS `check_access` | Content cache, with `Cache-Control: no-cache, no-store` | Keeps metadata authoritative instead of serving a stored directory or object-state answer. |
| Hugging Face `POST paths-info`, which serves `stat` for every path below a repository or bucket root, `get_latest_version`'s entry facts below a repository root (a bucket answers `get_latest_version` with `Unsupported` before any request), a repository `write` or `delete`'s destination check and post-commit entry read, a repository `copy` or `rename`'s lookups of both ends (the destination's naming the directory paths above it too) and a copy's post-commit entry read, and a Storage Bucket `delete`'s pre-check, a bucket `write`'s post-batch entry read, and a bucket `copy` or `rename`'s source lookup and a copy's destination read-back | Direct to origin | A body-carrying `POST` the cache would bypass and never store. The Hub's bodyless `GET` lookups (repository root and revision — including the branch head a guarded write, any delete, any rename or any copy names as `parentCommit` — bucket root, `tree` listing, resolve) take the cache route above; `preupload`, `commit`, the Git LFS batch `POST`, the upload `PUT`s to the URLs the batch answer supplies, the LFS completion and verify `POST`s, a repository's `GET …/xet-write-token/{rev}`, and a Storage Bucket's `GET …/xet-write-token` and `POST …/batch` are writes and take the write row below. An upload to the Hub's Xet content store, a Storage Bucket write's or a streamed repository write's, is made by the `hf-xet` client on its own connections, which the cache routing never sees. |
| Writes, deletes, multipart/session commits, and server-side mutations | Direct to origin | A read cache does not participate in mutation or commit semantics. |
| Token, identity, and credential-verification calls (every backend's connection verify probe, and GCS `check_access`, which asks `testIamPermissions`), message-queue watch (S3 SQS, GCS Pub/Sub), the Hugging Face Storage Bucket events stream and the bucket-info lookup a watch sends when that route answers `404` or `410`, and other control-plane calls | Direct to their service | Keeps bearer issuance, identity material, and service coordination outside the data proxy; only the origin can say what it makes of a credential. |
| Any request to a plain-`http://` origin | Direct to origin | The cache chooses the scheme it fetches with, and a cleartext origin looks the same on the proxy hop as a rewritten `https://` one (see below). |

The explicit exclusions are the `file`, `opendal`, `nucleus`,
`services-client`, and `broker-client` backends; service-client and broker gRPC
channels and read redirects delegated by these excluded backends; S3 SQS watches; Azure Entra token acquisition; GCS identity-provider,
STS, IAM-credentials, and Pub/Sub calls; Hugging Face credential verification,
`paths-info` lookups, `preupload` and `commit` mutations, Git LFS batch,
upload, completion and verify requests, repository and Storage Bucket
write-token requests, Storage Bucket `batch`
requests, the Storage Bucket events stream and the bucket-info lookup a watch
sends when that route answers `404` or `410`, and the `hf-xet` client's
uploads to the Xet content store;
broker-supplied per-principal OAuth calls in the HTTP backend; followed write
redirects; payload reads authorized by a request header (see below); every
request to a plain-`http://` origin (an emulator endpoint such as Azurite or
MinIO, an `http://` HTTP-backend root, a read redirect to an `http://` URL);
inbound REST and broker listeners; and telemetry export. These paths remain direct. Ordinary process-wide `HTTP_PROXY`, `HTTPS_PROXY`, and
`ALL_PROXY` settings are a separate policy and can still affect a client's
direct route as described above.

<a id="credentials-attached-to-cache-routed-requests"></a>

Credentials attached to cache-routed requests — bearer tokens, Basic,
SigV4 and SharedKey Authorization, custom `secret_headers`, and query-string
credentials (SAS tokens, presigned signatures, and `signed_query`) — cross an
`http://` cache hop in cleartext. A header credential rides that hop only on
metadata requests, because a payload read it authorizes goes direct. Use an
`https://` content-cache URL when that hop is not trusted.
Origin HTTPS does not encrypt a separate plaintext hop to the cache.

Signing and credential attachment finish against the original origin URL.
Immediately before transmission, an eligible `https://` request becomes an
`http://` absolute-form proxy request; the presigned URL and its signature stay
`https://`. The proxy must accept cleartext absolute-form requests and
re-originate TLS to the origin. A request to an `http://` origin is never
eligible and goes direct. On the proxy hop it would look exactly like a
rewritten `https://` one, so the cache cannot know to fetch it over `http`:
the reference fixture always fetches over `https`, and usd-content-cache
fetches with the scheme of the client's own connection to it, which is
`https` under its default TLS listener. Against an `https://` cache endpoint the
cache-routed clients negotiate `h2` or `http/1.1` by ALPN; a plain `http://`
cache URL stays on HTTP/1.1 (no `h2c`). Over HTTP/2 the absolute-form target
travels as the `:scheme`, `:authority`, and `:path` pseudo-headers rather than
a request line, and nginx maps `:authority` to the host it re-originates to,
so HTTP/2 in the cache's access log is the expected shape. Request header
names that traverse the proxy must contain only ASCII letters, digits, hyphens,
and underscores (`[A-Za-z0-9_-]`). nginx's default `ignore_invalid_headers on`
silently drops a header whose name holds any other byte, and the reference
cache's `underscores_in_headers on` is what keeps `_`. The only names an
operator chooses on a cache-routed request are the HTTP backend's
`default_headers` and `secret_headers`, so an HTTP connection with a cache
configured refuses any such name outside that set with `InvalidArgument` when
it is added, rather than lose the header on the proxy hop. Object metadata keys
are unaffected: S3 `x-amz-meta-*` and Azure `x-ms-meta-*` request headers
travel only on writes and copies, which go direct, so a dotted key such as
`a.b` still reaches the origin.

The cache transports reject HTTPS origins on explicit port `80`
with `InvalidArgument`: URL normalization would remove that port when changing
the scheme to HTTP and alter the signed authority. Other explicit ports are
preserved.

The cache keys a stored response on the method, host, request URI, `Range`,
and conditional headers, never on `Authorization` or any other credential
header, so one rule decides what it may keep. The reference test fixture keys
on the host and port a request names; usd-content-cache's storage backends
serve only the cloud storage hostnames, on their default ports. A payload read
whose grant is in the URL — an S3 presigned GET, an Azure SAS, a GCS V4 signed
URL, the Hugging Face CDN URL a read follows, or the HTTP backend's
`signed_query` — stays on the cache route, except when served by the
[anonymous HTTP(S) fallback](#anonymous-fallback-for-http-and-https). A
query-free anonymous read also takes the cache route. A
Hugging Face LFS upload URL is a write and goes direct, and an upload to the
Xet content store, a Storage Bucket write's or a streamed repository write's,
is made by the `hf-xet` client, which
the cache never sees. A payload read
authorized by a request header — a bearer, Basic, or Shared Key
`Authorization`, or a custom
header such as an HTTP `secret_headers` or `default_headers` entry — could
only be stored under a key every other principal can present, so the cache
could never serve it. It goes direct to
the origin on the backend's direct client instead, so its credential never
crosses the proxy hop. Payload reads therefore get no caching under GCS
authorized-user (including a gcloud application-default credentials file),
external-account (workload identity federation), and impersonated
service-account credentials; Azure Entra OAuth connections (client secret or
federated token); and HTTP connections authorized by `bearer_token`,
`username` and `password` (Basic), `root_url` userinfo, `secret_headers`, or
any `default_headers`.
Metadata requests keep the cache route whether or not a header authorizes
them, and carry `Cache-Control: no-cache, no-store`. The reference proxy
honours that as bypass plus no-store, so a metadata answer is never served from
the store and never stored for another principal to receive. `no-store` keeps
an answer out of the store, not the credential off the wire: a header-authorized
metadata request still carries its credential across the proxy hop, in
cleartext for an `http://` cache URL, as described above.

An unpinned read means the latest bytes, so it is never answered from a stored
copy. usd-content-cache's default policy (`requiresVersioning: true`) stores a
payload `GET` only when it carries `If-Match`, keyed with that value, and
fetches every other read from the origin: a `GET` without `If-Match`, any
`HEAD`, and any request carrying `Cache-Control: no-cache`. An operator can set
`requiresVersioning: false` to have it store unpinned reads as well. It then
checks each stored answer's `Last-Modified` against the origin on every
request, and when the object has changed it purges the entry and answers
`503`. ovstorage retries that `503` like any other — the `redirect_follower`
within its cache retry budget, a backend's own reads through the host `retry`
layer — and the retry reads the current bytes. Metadata requests carry
`Cache-Control: no-cache, no-store`, which bypasses the store under either
policy, so they are never served from it.

A read pinned with `if_match` is the read the cache stores. On S3, and on Azure
with a Shared Key or SAS credential, the
etag travels as an `If-Match` header beside the presigned or SAS URL; the
cache keys the stored answer on it, and on a miss the origin evaluates it. A
stored answer can therefore only be the bytes that etag names: a pinned read
cannot be stale, and its repeat is served from the cache. usd-content-cache
does not yet store pinned reads from the other backends, because none of them
sends `If-Match`: GCS carries the pin as `x-goog-if-generation-match` (signed
on service-account reads). This inert header preserves the cache route for
signed and anonymous GCS reads, but the default policy stores none of them.
Hugging Face settles it in the plugin against the Hub's resolve answer, and
the HTTP backend fetches with `Cache-Control: no-cache, no-store` and compares
its opaque validator locally. Their pinned reads are fetched from the origin
like unpinned ones; caching pinned GCS and Hugging Face reads is being
designed. Azure reads on an Entra OAuth credential carry a bearer header, so
they go direct to the origin and are never cached. GCS inline bearer reads use
the generation their metadata reports to select their media URL, so returned
bytes and metadata belong to the same generation (metadata that reports none
keeps the plain download; see the GCS plugin page); their media downloads are
bearer-authorized and therefore go direct to the origin, never cached.

usd-content-cache strips S3 and Azure signature parameters (the SigV4
`X-Amz-*` fields and the SAS fields) from its key, so one stored pinned read
serves every client whose URL names the same object and etag, whatever
credential signed it; deploy it where those clients may share objects. It
keeps a GCS V4 signature in its key, and the reference test fixture keeps
every signature, so there a presigned read produces a cache hit only when
every client mints the same URL. With the content cache configured on a
connection, the S3 presigned GET, the Azure Shared Key read SAS, and the GCS
service-account V4 signed URL are therefore minted on an epoch-aligned window
instead of a per-request one: the signing time is the start of the current
300 s epoch and the URL stays valid for two epochs (600 s), so every process
and replica that signs with the same credential and reads one object within an
epoch produces a byte-identical URL. (Where the signature is part of the key,
clients holding different access keys or session tokens do not share
entries.) The alignment matters for GCS V4 signed reads, whose signature
usd-content-cache keeps in its key, and for every signed read through the
reference test fixture. Without
the cache on the minting connection the window is per request, including for a
redirect that a remote caller later fetches through its own cache. Write
presigns always use per-request windows because the cache never stores a
write.

`tls_verify` applies only to the TLS connection from ovstorage to an
`https://` content-cache endpoint. It does not disable validation on the
proxy-to-origin TLS connection, which the proxy owns. The reference test
fixture verifies origin certificates as production usd-content-cache does
([`proxy_ssl_verify on`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_ssl_verify)
against the system CA bundle); a deployed proxy must keep its own origin trust
configured. Keep client-to-proxy verification enabled in
production; `false` is for a deliberately trusted proxy using a test or private
certificate, such as the reference nginx image, whose self-signed certificate
is regenerated at every start. Every backend scopes the relaxation to the
client whose only TLS peer is the cache. The reqwest-backed backends build a
separate cache client that only ever sends the proxy plain-HTTP requests and
refuses any request it would otherwise tunnel to the origin. The S3 backend,
whose Smithy connector has no per-hop relaxation, switches its cache-routed
client to a dedicated connector that connects only to the cache authority while
its direct client keeps full verification. Presigned and SAS read URLs are
minted on that direct path and keep their `https://` scheme and signature; the
relaxation never reaches the minting step or the URL itself. When the local
follower fetches such a URL with the cache configured, the fetch is a
cache-routed payload read like any other, and the only TLS peer the relaxation
covers is still the cache. Setting `false` against an `https://` endpoint logs
a `warn` when the table is parsed.

A cache connection failure returns a transient error and never falls back to
the origin. This preserves the operator's routing and audit boundary instead of
silently doubling origin load during a cache outage. A cache fans one hostname
out over several proxy instances, so a failed attempt is usually a per-request
flake rather than an outage. The `redirect_follower` therefore has its own
retry budget for the reads it routes through the cache: at most 8 attempts per
follow, and each mid-stream resume, with exponential backoff capped at
5,000 ms (initial delay 100 ms). It applies only when the follower leaves
`max_attempts` and `max_delay_ms` unset; an operator `initial_delay_ms` is
kept, and one above 5000 requires an explicit compatible `max_delay_ms`.
Everything else the follower sends, write redirects and read redirects that go
direct, keeps the follower's configured budget. These are per-loop limits, not
one operation-wide attempt or latency ceiling.

The table changes no `retry` layer: each keeps its configured budget, or the
wrapper's defaults (5 attempts, 100 ms initial delay, 30,000 ms backoff cap)
when its keys are unset, whether or not a cache is configured. Backend plugins
make one transport attempt per call, including S3 metadata and Hugging Face
resolve/CDN requests, with one exception. When no `retry` layer retries the
request, the Omniverse Storage Service plugin
[retries idempotent reads under overload](plugin-storage/plugin-services-client.md#reads-under-service-overload).
Host-managed Hugging Face
retries re-run the authorized resolve chain. With a single
retry layer, a repeatedly failing metadata request makes at most that layer's
`max_attempts` attempts, rather than multiplying host and plugin budgets.
Multiple explicitly composed retry layers, redirects, and stream resumes still
have separate budgets; a caller deadline bounds the complete operation. To give
a stack a different budget, for example the follower's many short attempts
against a cache that flakes per request, set the keys on the `retry` layer
explicitly:

```toml
[ovstorage.layers.retry]
inner = "redirect_follower"
max_attempts = 8
max_delay_ms = 5000
```

The `copy_rename_fallback` layer reads the table too, for the source reads it
follows itself. It reads a source only when it emulates a `copy` or `rename`
the layer below declined, and follows that read itself only when the layer
below answers with a redirect; in the shipped graphs a `redirect_follower`
sits below it and has normally followed the redirect already. A redirect the
layer does follow takes the route the follower would give it: through the
cache only when the source root's backend kind declares the two cache fields,
and direct when its grant travels in a header. It uses the same proxy-hop
timeouts and keeps a dead-proxy latch of its own. Each such follow, and each
mid-stream resume, gets a fixed budget of 5 attempts with backoff from 100 ms
capped at 30,000 ms, not the follower's 8-attempt cache budget; the write
redirects it follows for the destination always go direct. Those source reads
split under the layer's own `parallel_read_part_bytes` and
`parallel_read_max_in_flight` (see
[Parallel ranged reads](#parallel-ranged-reads)).

Before copying, every emulated `rename` without a caller-supplied `if_source`
stats the source with a request that bypasses any `metadata_cache` below the
fallback layer. A strong, non-empty etag pins the source read with `if_match`
if the fallback emulates the copy. Outside the content-cache route, a native
copy can copy the current object server-side without an automatic precondition.
For a content-cache-routed source, any non-empty etag pins both the native
copy attempt and any emulated source read. If the source root supports
`if_match` on delete, the fallback also uses the selected pin for deletion.
If an unpinned native copy copies a concurrent writer's bytes, restoring the
original bytes and etag before the pinned delete allows that delete to succeed.

Outside the content-cache route, the rename proceeds unpinned if the stat
returns `Unsupported` or supplies no strong, non-empty etag. Without a pin or
conditional delete support, the rename stays non-atomic. A concurrent writer
can change the source during the operation and have its version deleted.
When the fresh etag pins the source read and the delete is unconditional,
that window is limited to the duration of the rename, independent of the
metadata cache TTL.

An emulated rename can report the following outcomes.

- `Unsupported`, before anything is written, when a content-cache-routed
  source does not support stat or its stat supplies no non-empty etag.
- Any fresh-stat error other than `Unsupported` fails the rename before
  anything is written.
- `PreconditionFailed`, although the caller set no precondition, when a pinned
  native copy or an emulated source read rejects the etag from the stat.
  A change after source bytes start flowing is `ObjectModified`, as on any
  emulated transfer.
- `CommitAmbiguous`, with the object at both addresses, when the destination
  is written but the pinned delete rejects a changed source.
- The source root probe's error. An emulated rename without `if_source`
  otherwise proceeds past a failed `root_info_for` probe of its source; with
  the table set and any loaded backend kind declaring the cache fields, the
  layer needs the source's kind to choose a route, so the probe's error fails
  the rename, and a source redirect it would follow, instead.

Check which of these a rename reported before retrying it.

Cache clients may negotiate HTTP/2 on an HTTPS proxy hop. Direct reqwest
clients use HTTP/1.1.

Every cache-routed client — the S3 clients, the redirect follower, the
`copy_rename_fallback` layer's own source follows, and the
cache clients of the Azure, GCS, Hugging Face, and HTTP backends — bounds the
connect phase of the proxy hop at 5 s. Reqwest cache clients allow 30 s from
request start to response headers, including connection establishment and the
reference nginx cache's five-second lock wait. Once headers arrive, the read
timer resets for each body chunk and limits idle time to 30 s. Existing total
request limits also apply: 30 s for GCS and 60 s for Azure. These
include response-body consumption. The redirect follower has no total transfer
limit. S3 metadata retains its 60 s operation budget, including list bodies. A retry layer's attempts can therefore take several minutes;
caller cancellation or a deadline bounds the complete operation. Removing
nested plugin retries bounds the attempt count without shortening normal
origin work. The reqwest stall bound does not cap the total duration of a
streamed transfer. A follower stall mid-body becomes a stream error the resume
engine picks up with a `Range` from the next unread byte.
The follower also keeps a dead-proxy latch. It counts only
failures it can trace to the proxy hop: a connection to the proxy that is
refused, times out, or cannot resolve the proxy host; a TLS handshake that
fails against an `https://` proxy; and a connection the proxy closes or resets
before sending any response. A request that reached the proxy and then ran out
the 30 s wait for response headers is not counted, because the proxy holds a
request while it fetches from the origin, and a slow origin behind a healthy
proxy times out exactly like a hung proxy. That read still fails with
`Transient` and is retried within its budget; it just never makes other reads
fail fast. The cost is that a proxy which accepts connections but never
answers is not latched, and each read waits out its own header deadline.
After 4 counted failures within 120 s, new cache-routed reads and mid-stream
resumes fail immediately with `Transient` — the message names the proxy — for
30 s, while a read already in flight keeps its full retry budget. When the 30 s
end, exactly one new cache-routed read is let through to probe the proxy, and
the rest keep failing fast until it has an answer, so a busy client does not
send the recovering proxy a burst. Any response from the proxy resets the
latch, a `502` or `504` for an unreachable origin included: those prove the
proxy reachable, which is all the latch judges. A probe that fails on the
proxy hop starts another 30 s, and a probe that ends with neither outcome
(cancelled, or timed out waiting for headers) hands its turn to the next read.
Header-authorized reads go direct and never wait on the latch; a read whose
redirect is refreshed onto the cache route mid-follow is admitted then, as a
new read would be. The latch is a cool-down rather than a
process-lifetime latch precisely because there is no origin fallback: a
permanent latch would turn a cache restart into a read outage only a process
restart could clear. It logs `content cache proxy unreachable; failing new
reads fast until the cool-down ends` at `warn` with `content_cache.proxy`,
`content_cache.consecutive_failures`, and `content_cache.cooldown_secs`, and
`content cache proxy reachable again; dead-proxy latch reset` at `info`. One
status is terminal on a followed read regardless of budget: a `3xx` answered
to a presigned read — by the origin, or served sticky by a cache that stores
`301`/`302` for its TTL — maps to `Unsupported`, is never retried and never
followed, and names the `Location` host (never the `Location` itself, which
may carry another signature) so the operator can fix the endpoint or region
the backend signs against.

Each cache-routed response emits one `debug` event, `<route>: content-cache
response`, where `<route>` names the client that made the request: `s3`,
`azure`, `gcs`, `huggingface`, `http`, or `redirect_follower`. There is one
event per hop, intermediate redirects included, and none for a direct request,
and every route logs the same fields so an operator reads which cache served a
read the same way whichever backend asked. `content_cache.status`,
`content_cache.via`, and `content_cache.age` carry the `X-Cache-Status`
(falling back to `X-Cache`), `Via`, and `Age` header values verbatim, or `none`
when the response lacked the header; the redirect follower is the one exception
and logs the bounded status label described below in place of the verbatim
header. `http.method` is the request method and `http.version` the negotiated
HTTP version (`HTTP/1.1` or `HTTP/2.0`); the `s3` route omits `http.version`
because the AWS SDK's response type does not expose it. `url` is the logical
origin URL in redacted form — scheme, host, port, and path, with the query,
fragment, and user information dropped — never the cleartext transmit URL the
proxy hop carried and never a SAS or presigned query. `Via` would identify the
serving proxy chain, but the reference usd-content-cache emits `X-Cache-Status`
alone and adds no `Via`, so `content_cache.via` is informational and normally
`none`. The counter
`ovstorage_content_cache_responses_total{status="...", route="..."}` is the
aggregate view of the same answer: `route` takes the six values above, and
`status` groups the header into the bounded values `hit`, `miss`, `bypass`,
`expired`, `stale`, `updating`, `revalidated`, `none` (no status header), and
`other` (a value outside that vocabulary), so the series count is fixed no
matter what a proxy returns. Rust hosts receive these counters from dynamically
loaded plugins through the optional host counter callback, using the same
recorder as native plugins. Hosts without that callback leave counters in the
plugin's local recorder; a loaded plugin's local recorder is separate from the
host's. Read the statuses as two groups.
`hit`, `stale`, and `updating` mean the cache served the response from its
store and the origin never saw the request; `miss`, `bypass`, `expired`,
`revalidated`, and `none` mean the origin answered it — a real nginx reports
`EXPIRED` rather than `MISS` when it refreshes a stale entry, so dashboards and
tests should count both as origin fetches. The same split gates connection
auth-state evidence: a cache-served response never counts as acceptance for
promoting a parked connection, and an unrecognised status (`other`) is treated
the same way, because a wrong promotion is permanent while a withheld one
clears on the next recognised origin answer. A cache with an unknown vocabulary
therefore shows up as a connection that never promotes plus
`content_cache.status=<value>` log lines, not as a wrong promotion. An `Age`
response header overrides the status in this gate. A cache-routed response
that carries `Age`, with any value (`0` and unparseable values included),
counts as cache-served even when its status is `miss`, `bypass`, `expired`,
`revalidated`, or absent, because `Age` is a cache's statement that the
representation sat in a store. nginx relays an upstream `Age` header
unchanged, so an origin, or a CDN in front of it, that stamps `Age` makes even
a `BYPASS` metadata answer no evidence: a parked connection stays parked until
a cache-routed answer without `Age`, or a direct-route answer, arrives. The
status label and counter are unaffected; the `content_cache.age` log field
shows the header that withheld the evidence. Direct-route responses are never
checked for `Age`. The refusal
side is asymmetric by backend. Azure and GCS record no evidence in either
direction for a cache-served response — a replayed `403` is someone else's
refusal — while the S3 client still counts a replayed `400`, `401`, or `403` as
a refusal, because withholding promotion is the recoverable direction there
too. Metadata requests carry `Cache-Control: no-cache, no-store` and are
`BYPASS` at the reference proxy, so promotion through a usd-content-cache keeps
working and the asymmetry is never exercised on metadata. The S3, Azure, and
GCS clients route nothing but metadata through the cache: a GCS keyless read
(authorized-user, external-account, or impersonated credential) sends its
bearer-authorized `alt=media` payload request direct to the origin. For all
three, only a cache that ignores `Cache-Control` can replay an answer at all,
and a `HIT` there is exactly the replay the rule exists for. Use the log fields to identify which cache served
a read and the counter, split by `route`, to alert on miss, bypass, or
missing-status changes per client.

## The `[ovstorage]` table

Everything ovstorage owns lives under one top-level table. Foreign
top-level tables (a host's own `[server]`, `[listener]`, …) are ignored
by the stack parser, so one file can feed every consumer.

```toml
[ovstorage]
root = "alias"                     # the name of the root layer
# [ovstorage.layers.<name>] ...    # one table per layer
# [[ovstorage.connections]] ...    # credential bindings (a distinct list)
```

### Product identity

A `byte_cache` layer records the declared application name and version with the cache library release in a file under `ovcache-1/apps/`. This lets a later release identify applications using the cache and their last use. An application that declares no name is recorded by library release alone.

Set `product_name` and optional `product_version` once under `[ovstorage]` to
identify the application to storage servers:

```toml
[ovstorage]
root = "http"
product_name = "Kit"
product_version = "107.1"

[ovstorage.layers.http]

[[ovstorage.connections]]
backend_kind = "http"
[ovstorage.connections.config]
root_url = "https://assets.example.com/"
```

The Rust, C and Python hosts apply this declaration to configured connections,
runtime connections and probes. HTTP, S3, GCS, Azure, Hugging Face and the
`opendal` layer's `s3` and `webdav` services send the sanitized `Kit/107.1`
token in `User-Agent` on the requests they make themselves and on every read
or write redirect they hand the host to follow; S3 SDK requests retain their
SDK identification, and GCS, Hugging Face and OpenDAL retain their plugin
identification. GCS, S3, Azure and HTTP anonymous scheme fallbacks carry the
same token. Nucleus sends the declaration as the client
identity on credential, API-token, refresh and connection authorization calls
and as the `User-Agent` of its large-file transfers. Azure also sends the
token on the Entra token requests its OAuth credentials make, including
background refreshes. The storage service client sends the token as the
`User-Agent` of its discovery, auth-config and OIDC token requests, leads
the `user-agent` of every gRPC channel with it ahead of tonic's own
identification, and leads every read or write redirect it hands the host to
follow. The declaration takes precedence over reserved connection keys, and
leads an HTTP `default_headers` entry named `User-Agent` rather than
replacing it.

Every other backend kind, including `file`, the `opendal` layer's `fs`
service and the broker client, receives the same reserved keys and separates
them from its connection settings, but makes no HTTP request of its own and
so emits no product token.

A blank or absent name emits no product token. A version without a name emits
none; a name without a version emits just the name. Characters outside ASCII
letters, digits, `-._+~` become `_` in each component. Both values must be
strings; a reserved key carrying another type fails the build with
`InvalidArgument`. Product metadata is excluded from stable connection IDs, so
changing the application version preserves durable credentials. The identity
is fixed when the stack is built; rebuild the stack to change it.

Programmatic hosts use Rust `StackBuilder::product_identity`, C
`ovstorage_set_stack_product_info`, C++ `Stack::set_product_info`, or the
Python `Stack(product_name=..., product_version=...)` constructor arguments
before building. Backend factories receive `ovstorage_product_name` and
`ovstorage_product_version` through the config-map ABI. A factory separates
these reserved keys from static connection settings and retains them for
future connections and anonymous clients. Wrapper and router factory config
contains only the declared layer settings. Each host also applies the
declaration to every connection request it forwards to a backend: connections
configured before the build, runtime `add_connection` calls and probes.
Reserved keys a caller sets on a connection request are replaced by the
stack's values; a stack that declares no identity forwards them unchanged.

### `root`

`root` is the **name** of the layer every operation enters through — the
top of the graph. It must name a layer defined under
`[ovstorage.layers]`. A stack that declares layers but sets no `root` is
a configuration error.

### `[ovstorage.layers.<name>]` — one table per layer

Each layer in the graph is a `[ovstorage.layers.<name>]` table, keyed by
a name you choose. A layer table has exactly three **structural** keys,
all optional:

| Key | Meaning |
|---|---|
| `kind` | The layer's implementation kind. **Defaults to the layer name.** Set it only when a layer's name differs from its kind — e.g. two backends of the same kind, `[ovstorage.layers.prod]` and `[ovstorage.layers.scratch]` both with `kind = "file"`. |
| `inner` | A wrapper's single inner child layer (the name of the layer it wraps). |
| `children` | A router's child layer names (an array). |

**Every other key in the table is flat layer config** passed to that
layer's implementation. For a backend layer these are the backend's
config keys (see the per-backend plugin docs); for a wrapper they are
that wrapper's tunables (e.g. `byte_cache`'s `max_object_bytes`).

A wrapper or router layer accepts only the keys its kind declares. When
the Rust, C and Python hosts build the stack, they check the table of
each wrapper and router layer the `root` reaches, before the layer is
created. A key the kind does not declare fails the build with
`InvalidArgument` naming the layer, its kind and the key, so a
misspelled `ttl_second` on a `metadata_cache` layer stops the build
instead of leaving the layer on its default. A plugin's kind declares
its keys in its descriptor's `config_schema`. The reserved
`ovstorage_product_name` and `ovstorage_product_version` keys are
accepted on any layer. Two kinds of table are not checked this way. No
host checks the keys of a layer the `root` does not reach, so a
misspelled key in such a table is reported only once the layer is wired
into the graph. The hosts differ in what they do with the unreached
layer itself: the Rust host, and a Python stack loaded from a config
file, build the stack without it, while the C host and a Python stack
composed in code refuse the build with `InvalidArgument` because the
layer is unreachable. A backend layer's table holds the backend's own
connection and fallback keys, and the backend decides which it accepts.

```toml
# A layer whose name equals its kind — `kind` defaults to "file".
[ovstorage.layers.file]
# (backend config for `file` is supplied via a connection, below)

# Two backends of the same kind need explicit `kind`.
[ovstorage.layers.prod]
kind = "file"

[ovstorage.layers.scratch]
kind = "file"
```

### `[[ovstorage.connections]]` — credential bindings

Connections are a **distinct list**, not layer config. Each connection
attaches a backend instance (its config + credentials) to a backend
layer in the graph.

| Key | Required | Meaning |
|---|---|---|
| `backend_kind` | yes | The backend kind to instantiate (`"file"`, `"s3"`, `"http"`, …). |
| `target` | no | The **backend layer name** to attach to. **Defaults to `backend_kind`.** Set it when the layer's name differs from its kind. |
| `display_name` | no | A human-readable label for the connection. |
| `config` | no | Backend-specific config table (e.g. `{ root = "/data" }`). |
| `credentials` | no | A table of credential fields. `${NAME}` values are substituted from the process environment when the connection is built. |

```toml
[[ovstorage.connections]]
backend_kind = "s3"
display_name = "prod"
config = { bucket = "corp-prod", region = "us-east-1" }
credentials = { aws_access_key_id = "${AWS_ACCESS_KEY_ID}", aws_secret_access_key = "${AWS_SECRET_ACCESS_KEY}" }
```

A credential string that does not match the strict POSIX form
`${[A-Za-z_][A-Za-z0-9_]*}` passes through literally.

Do not put literal secrets in the TOML. A reusable parsed configuration keeps
literal credential bytes for its lifetime. The native C/C++ loader clears its
file, overlay, and parser storage when that storage is released, but the bytes
still remain resident until `StackConfig` is destroyed. `${NAME}` keeps only
the placeholder in the parsed document and resolves the secret when a
connection is built.

## The empty stack

**No `[ovstorage.layers]` means an empty stack.** There is no code-side
default graph: a host with no configured layers answers every object and
connection operation with `Unsupported`, including `capabilities`. You either
declare the stack yourself or start from a shipped default config (below).
This is intentional — the stack shape is always the deployment's own data.

Listing is the exception, and it succeeds rather than failing: listing
kinds, connections, and address roots against an empty stack returns an empty
result. So `ovstorage doctor` and the MCP `ovstorage_doctor`,
`ovstorage_connections_list`, and `ovstorage_address_roots_list` tools all work
before anything is configured — an empty report is the answer, not an error.

An empty stack therefore reports **no backend kinds** to the in-process
listings (`ovstorage list-backends`, `ovstorage doctor`, the MCP
`ovstorage_doctor` tool, the Rust `LayerExt::list_backend_kinds`): those
enumerate the backend layers the stack was built with, so a kind is absent
until this config declares a layer for it. That holds for the built-in `file`
backend as much as for a plugin-provided one. `ovstorage connect` reads the
same listing, which is why it fails with `NotConfigured: "no backend kinds are
registered"` against an empty stack. `ovstorage init` writes the canonical
minimal `file` layer graph and loads it into the live session, which makes the
built-in backend kind available to `connect`. It returns `AlreadyExists` when
the session already has a configured stack, even with `--force`, or when the
destination file exists and `--force` is absent.

## Canonical default (the `file` backend)

This is the smallest complete, copyable config. It serves the local filesystem
directly through the built-in `file` backend and does not require any plugins:

```toml
[ovstorage]
root = "file"

[ovstorage.layers.file]

[[ovstorage.connections]]
backend_kind = "file"
config = { root = "/data" }
```

The connection attaches to the `file` layer (its `target` defaults to
`backend_kind = "file"`). Load plugins before building the stack when its graph
uses any other kind.

`ovstorage init` emits the layer half of this graph: `[ovstorage]` with
`root = "file"` and `[ovstorage.layers.file]`, but no
`[[ovstorage.connections]]` entry. In the live session, `connect file <dir>`
supplies the connection and `write-config ovstorage.toml --force` writes the
complete configuration back to the initialized file.

> **Watch coalescing.** Watch coalescing lives in the backends, not in a host
> layer. A competing-consumer backend (S3, GCS) self-coalesces overlapping
> subscriptions onto one physical consumer via the SDK `WatchCoalescer`, proven
> by the `watch-concurrent-cross-prefix-no-split` conformance scenario. There is
> no `watch_coalescing` stack layer to configure. Non-competing-consumer
> backends (Azure change-feed, services-client, nucleus, file) can open one
> physical watch per overlapping subscription because those transports
> broadcast every event to every reader. Hugging Face is a broadcast transport
> that coalesces all the same: one events stream per Storage Bucket connection
> serves every watch on it, to hold one long-lived connection rather than one
> per watch. The broker-client is a transport
> adapter exception: within one connection credential-identity generation it
> coalesces watches sharing a resolved prefix onto one gRPC
> stream. An identity-changing credential update replaces the registry.
> Separately, the broker daemon
> injects its broker-native `watch_limit` Layer at the root of its shared inner
> Stack, centrally bounding admitted watches per principal (default 256) and
> process-wide (default 4096); this is admission control, not coalescing.

## Standard layer kinds

Only `file` is built in. Every other public backend or wrapper is supplied by a
plugin, so Rust, C/C++, and Python hosts all discover the same layer
implementations through the plugin ABI. See
[`plugin-storage/README.md`](plugin-storage/README.md) for loading and
configuration guidance.

| Kind | Provider | Role | Structural key |
|---|---|---|---|
| `file` | Built in | Local-filesystem backend | — |
| `router` | Core plugin | Dispatches an address to the child backend that serves its prefix | `children` |
| `alias` | Core plugin | Address translation (rewrites caller prefixes onto physical targets) | `inner` |
| `hide` | Core plugin | Presentation-only route hiding (marks roots hidden, never changes reachability) | `inner` |
| `copy_rename_fallback` | Core plugin | Copy/rename fallback (emulates when the layer below declines) | `inner` |
| `retry` | Core plugin | Retries transient backend failures | `inner` |
| `redirect_follower` | HTTP plugin | Follows backend redirect pointers | `inner` |
| `byte_cache` | Cache plugin | Caches object bytes (config: `cache_root`, which also holds the index under `ovcache-1/state/`; `allow_network_filesystem`, `when_unusable`, `max_bytes`, `max_object_bytes`, `range_miss`, `range_fill_max_object_bytes`, …; a `state_root` key is refused) | `inner` |
| `metadata_cache` | Cache plugin | Caches stat/list metadata | `inner` |
| `hub_cache` | Hub Cache plugin | **Experimental.** Caches object bytes in a local Omniverse Hub (usd-workstation-cache); configuration keys and behavior may change between releases (config: `endpoint`, `key_scheme`, `max_object_bytes`, …) | `inner` |

Declare `retry` for host-managed retries and `redirect_follower` for redirect
handling. When no `retry` layer retries a request, the Omniverse Storage
Service plugin still [retries idempotent reads under overload](plugin-storage/plugin-services-client.md#reads-under-service-overload).

Within each caller's scope, `metadata_cache` keeps a separate row for each
address and `versioned_address` value. A row answers only requests with the
same flag value because a flagged answer may describe the pinned version.
Within that key, a cached row can answer a stat when it holds every field the request names. The empty set requests a plain stat. A backend declares `list_entry_fields` and `stat_fields` on its root capabilities. Every file in a cached listing covers `list_entry_fields`. A file can also answer for a requested field it supplied, such as its user metadata map. If another file omitted that map, its stat still goes upstream for `USER_METADATA` unless the root guarantees it. A route with `supports_list` and `wants_list_backed_stat` can also satisfy an eligible stat by fetching its parent listing when `list_entry_fields` covers the request and `versioned_address` is clear.

When filling a stat row, the cache asks the next layer for the caller's fields, the root's `stat_fields`, and fields the matching row already holds. If the row adds fields and the lookup returns `PermissionDenied` or `Unsupported`, the cache retries once with just the caller's fields and the root's `stat_fields`. For example, a size request can still succeed after the caller loses access to user metadata. The cache records the fields the successful request resolved, even when the object has no value for a field. This rule also applies when the next layer is another cache or a broker.

`hub_cache` places the local hub daemon inside the stack's trust domain:
the hub accepts writes from any local process with no authentication, so a
served entry is only as trustworthy as the workstation's local processes.
Entries under `omni-client-compat` digest keys are proven against their
bytes before they are served (repeat serves of a file state reuse the
proof, with the state pinned by identifiers a non-root local process
cannot restore; where no such identifier exists, which includes Windows,
every serve re-proves, and an entry that fails the proof is removed and
refilled from the origin);
entries under the default `ovstorage` scheme carry no provable content
identity, so a local process that derives the key can plant bytes the
layer will serve. Enable the layer only where every local process is
already trusted with the objects being cached.

With `omni-client-compat`, the digest-tier key is the origin-reported
content digest alone, with neither URL nor partition in it. The bytes are
checked against that MD5 digest, which is not collision-resistant. The
entry is not tied to a URL: a second URL whose stat declares the same
digest receives the first URL's cached bytes when the extension matches.
The extension is still derived from the URL, so the same digest under
`scene.usd` and `scene.usda` shares a key but names two files. After a `.usd`
fill, the `.usda` address is served from the origin on every read while the
hub retains the `.usd` entry, without refilling it. After eviction, the next
fill selects the stored extension, and the other extension misses. This
per-address miss is the price of omni.client key compatibility.

Per-prefix routing is the `router` layer's `children` plus the address
roots each connection serves.

### Pinned cache delegates

`read_local_file` (`materialize` in Rust) answers with a local path. When the
layer that produced it attached a lease, the delegate is *pinned*: until it and
every clone of it are dropped, ovstorage never unlinks, renames over, truncates
or writes the file at that path, and its bytes match the delegate's info, so a
consumer may memory-map it read-only for that long. The info describes the
object the file holds a copy of: its modification time, when present, is the
object's, not the file's own. The C API reports this as
`ovstorage_is_local_delegate_pinned`. An unpinned delegate names the live
source file, which other writers may replace or modify.

- **`byte_cache`.** A hit, and a `materialize` fill that copies the object into
  the cache, is pinned to a content-addressed blob under `cache_root`. Eviction, reclaim and
  the corruption purge leave a leased blob in place. A refetch that meets a
  blob it must not adopt (one a purge found corrupt, or one whose size is
  wrong) does not replace a leased blob either: that read is served from the
  inner layer, and the first publish after the last lease is released replaces
  the file. Published blobs are read-only (write bits cleared on POSIX,
  `FILE_ATTRIBUTE_READONLY` on Windows); the cache clears that itself before it
  removes or replaces one. A fill that mints no lease (an object over the
  budget, or a spool that failed) passes the inner layer's delegate through
  unpinned.
- **`hub_cache`.** A hit, and the entry a fill commits, is pinned by a hub read
  lease on the hub's own file. The hub drops every lease a connection held when
  that connection ends, so after a lost connection the layer reconnects at
  once and opens each held delegate's key again, keeping the new lease when
  the hub hands back the same path holding the same file: the same file
  identity, size and modification time, and for a digest key the same
  digest. Only a digest key's bytes are read again, so for other keys the
  check catches a replaced or resized file, not a same-length rewrite in
  place. An answer that may change is tried again, up to five times in all:
  the entry being written by another client after a short backoff, and a hub
  that cannot be reached after the client's reconnect cooldown, so an outage
  of about 20 seconds with the default cooldown loses nothing.

  If the hub cannot be reached within those attempts, or does not hand back
  the same file, the lease is lost: logged at `warn` and counted in
  `ovstorage_hub_cache_lease_lost_total`. A lost lease is the one case in which
  a pinned delegate's guarantee can lapse: the hub may then evict the file
  while the delegate is held. The delegate still reports pinned, and its path
  stays valid for as long as the hub keeps the file.

The guarantee is ovstorage's own. It does not cover other processes that
modify a cache directory by hand. A `cache_root` has exactly one index, under
`<cache_root>/ovcache-1/state`, so every process that opens the root (a broker, a CLI,
an application) sees every lease and pin before it removes a blob.

### Address-root collisions at startup and at runtime

The Rust library/CLI and the pure-C host (`ovstorage_build_stack_from_config_sync`
and `ovstorage_build_stack_sync`) apply declared connections through the finished
root in declaration order. The loaded router decides collisions: roots compare
by node, so `https://origin/assets` and `https://origin/assets/` are equal.
Containment is not a collision: `https://origin/assets/` and
`https://origin/assets/models/` coexist, with longest-prefix routing selecting
the more specific root.

If every root of a declared connection is already served by another layer,
the router attempts to roll it back. A successful rollback returns
`RouteConflict`, which the builder skips with a WARN diagnostic targeting
`ovstorage.stack`; the rest of the stack builds.

If rollback fails, the connection remains registered on its child, but the
router keeps its roots out of the route table so it cannot start serving
later. The router returns `CommitAmbiguous` with next action
`remove-refused-leftover`. Unless the build is cancelled, both builders
continue with a distinct WARN about the registered connection. In a C
embedding, call `ovstorage_list_connections` on the built root. Identify the
refused row by matching the WARN's layer to `owning_target` and its `addresses`
to the conflicting `[[ovstorage.connections]]` declaration; do not select an
ID by layer alone. Then call `ovstorage_remove_connection` with that row's
`owning_target` and `id`.
In an interactive `ovstorage` session, use `list-connections` followed by
`disconnect <id>` in that same session. Correct or remove the corresponding
`[[ovstorage.connections]]` declaration before restarting so startup does not
recreate it. Other `CommitAmbiguous` errors fail the build.

A connection with only a partial overlap is kept: each contested root stays
with its incumbent (the first declared connection serving that node), while
the new connection's unique roots remain routable. Declaration order
determines incumbency, not the order of the router's children.

At runtime, `add_connection` / `ovstorage_add_connection` and
`ovstorage connect` return `RouteConflict` for a total collision whose
rollback succeeds, or `CommitAmbiguous` if rollback fails, instead of
suppressing the error; partial overlaps retain the same shadowing behavior.
Use `replace_connection` / `ovstorage_replace_connection` to hand a prefix to
a successor atomically, without a remove/add gap, on the `http`, `s3`, and
`azure` backends; other backends return `Unsupported`.
These startup and runtime rules are identical for the Rust and C builders.
Connections seeded by a layer's own configuration are outside this add path;
see the [HTTP plugin's note on config-seeded connections](plugin-storage/plugin-http.md).

### Redirect follower configuration

The `redirect_follower` declares six config keys of its own — `follow_reads`
(default `true`), `follow_reads_max_bytes` (default unset — unbounded),
`replay_spool_threshold_bytes`, `disclose_redirect_credentials`,
`parallel_read_part_bytes`, and `parallel_read_max_in_flight`. It also
accepts the shared `retry` tunables. With
`follow_reads = true` (or unset) and no cap, the follower fetches redirect
targets of any size.

**Whether that costs memory depends on what the caller asks for, so do not
treat it as bounded.** The follower hands back a lazy stream, and a consumer
that forwards it chunk by chunk — the REST gateway's read handler does — holds
only the chunks in flight. But `read_bytes` buffers a stream whole, and a
`byte_cache` above the follower buffers the whole object on a `read_bytes` it
means to cache, so an uncapped redirect target read that way is resident in
host memory in full. A cache fill can temporarily exceed the eviction target, and the
connection and bandwidth are held for the length of the transfer either way.
This is the memory/disk DoS vector to size `follow_reads_max_bytes` against —
**but that key gates following only for redirects that are *delegable*.** A
redirect the disclosure policy will not let cross the host boundary is followed
locally whatever its size, in both arms: with `follow_reads = true` the size
gate hands an over-cap non-delegable redirect back as a stream rather than
surfacing it, and with `follow_reads = false` a cap is refused at startup
altogether. So for Azure under Entra OAuth or a supplied `sas_token`, Nucleus
LFT and the Omniverse Storage Service client, `follow_reads_max_bytes` bounds
nothing. Limit buffering with `ReadOptions.max_bytes` and individual fills with `byte_cache.max_object_bytes`. Set `max_bytes` for eviction. Server-side
streaming bounds memory only, never bandwidth or connection occupancy.

The shipped server templates pin this safely: the REST gateway sets
`follow_reads = false` (surfacing redirects as HTTP 307), and the
broker sets `follow_reads_max_bytes` to its cache cap. Running `follow_reads =
true` uncapped beside a `byte_cache` in a hand-written graph is a deliberate,
explicit choice.

`follow_reads = false` suppresses read-following, it does not make
credential-bearing backends unreadable. A redirect whose credential authorizes
more than the redirected request may not be surfaced to the caller, so the
follower fetches it locally and returns the bytes as a stream instead.
Redirects whose credential is scoped to the redirected request — a presigned
URL, a single-object signature — surface unfollowed as usual.

**What decides that is the minting backend's declaration, not an inspection of
the redirect.** A signature an operator minted for a whole account and one
scoped to a single object are the same shape on the wire, so no header or URL
matching recovers the difference; only the code that built the credential knows
what it authorizes. Header inspection survives as a one-way demotion: a
backend that declares a request-scoped credential and then attaches a header
this host cannot account for as inert is treated as connection-scoped, so a
declaration mistake costs a proxied transfer rather than a disclosure.

Whether the follower may hand over a redirect it judges broader is decided by
`disclose_redirect_credentials` on the layer, which defaults to refusing.
**On the broker and the REST gateway an operator does not set it here.** Those
hosts stamp it onto every follower in the graph from their own top-level
`redirect_credential_disclosure`, and a graph that declares the layer key by
hand is **refused at startup** with `InvalidArgument` naming the layer —
refusing beats silently overriding, because two spellings of one policy that
disagree is a state an operator cannot debug from the outside. A bespoke
library host composing its own `StackConfig` sets the layer key directly, and
does so legitimately, as do the CLI and MCP hosts, which declare a
`redirect_follower` and do no stamping — for them the layer key is the
setting. The anonymous fallback grant follows the same rule — a top-level
key on those two hosts, stamped onto the backend layer that reads it, and a
hand-set layer key refused; see [Anonymous fallback for `s3`, `gs` and
`azure`](#anonymous-fallback-for-s3-gs-and-azure).

This layer is where the check can be applied *gracefully*, by holding the
connection and fetching the bytes itself, which makes it security-relevant
rather than merely an optimization. It is not the only place the rule is
applied: the broker and the REST gateway apply it again at their own out-edges,
which no graph can compose away. So a bespoke graph that serves a backend
emitting broader-than-request redirects — Azure under Entra OAuth or an
operator-supplied `sas_token`, Nucleus LFT, the Omniverse Storage Service
client — and omits `redirect_follower` loses the local-fetch fallback, and
those reads fail rather than being proxied. A library host with no out-edge
guard of its own forwards them to its caller verbatim. Graphs handing
redirects to remote callers should keep the layer.

#### Parallel ranged reads

The redirect follower, the `copy_rename_fallback` layer, and `http`, `gcs`,
and `huggingface` connections accept the same two settings. `parallel_read_part_bytes` sets the part size in bytes
(default 8 MiB). `parallel_read_max_in_flight` limits concurrent ranged GETs
per origin (default 8). All connections on one plugin layer share admission
to the same origin, including connections serving different roots. If their
limits differ, a new part waits until the number of in-flight parts is below
both its own limit and the lowest limit among parts already in flight.
Other origins have independent limits. Reads through one redirect follower
also share its per-origin limit. The source reads a `copy_rename_fallback`
layer follows itself share that layer's own limit, separate from the
follower's. Each read buffers at most
`parallel_read_max_in_flight × parallel_read_part_bytes`
bytes of prefetched parts, 64 MiB at the defaults, and hands each part to the
caller as one frame of up to `parallel_read_part_bytes`. No budget spans
reads: N split reads whose callers consume slowly can hold N times that
bound. A host that reads many large objects at once, such as an application
loading a large scene, can lower either key or limit how many reads it runs
concurrently.
Setting either key to `0` disables splitting.
An HTTP layer with `anonymous_fallback` also applies its layer-level values
to reads of unconfigured origins.

The defaults come from live reads of the 1.45 GiB S3 object
`s3://fast-ai-imageclas/imagenette2.tgz` through the redirect follower on
the plugin's single worker. One stream delivered a median 78.3 MB/s. With
the defaults, the read reached 555.4 MB/s, 7.1 times as fast. Four 8 MiB
parts in flight delivered 303.7 MB/s. At a limit of eight, 4 MiB parts
delivered 510.5 MB/s with 371 ranged GETs, compared with 185 at 8 MiB.
16 MiB parts reached 594.4 MB/s but doubled the prefetch budget to 128 MiB.
The defaults keep that budget at 64 MiB per read and eight connections per
origin. The single worker was 40–51% busy at the defaults, and an HTTP plugin
built with four workers delivered the same 558.6 MB/s, so the worker was not
the limit.

The first request is unchanged. For an eligible read longer than one part,
splitting starts only when the caller polls the stream. The first ranged GET
must return the requested range to prove range support. If the origin ignores
the range, answers it without the validator the read checks, or the probe
still has an HTTP or transport error after retries and grant renewal, the read
continues on the original response. A validator mismatch or HTTP 412 fails the
read with `ObjectModified`. Once the probe has proved range support, a part
answered with anything but its range, such as a `200` or a redirect to another
URL, fails the read with `Transient`. A retried read then either splits again
or stays on one stream. A part whose body delivers no bytes for 30 seconds
resumes from its last byte, within the read's resume budget, whatever
timeouts the connection's client has. A part that holds its origin slot and
receives no response headers for 30 seconds gives the slot back and is
retried like any transport error; time spent waiting for a slot does not
count. The probe has a 200 ms head start for
its headers. While it queues for an origin slot or once that head start
elapses, the caller can drain the original response. A later valid range
response still enables parallel reads at the first unread byte. Finishing
the original response cancels the outstanding probe.

Direct HTTP and Hugging Face parts send the response's `ETag` as `If-Match`
only when it is a syntactically valid, nonempty quoted strong entity-tag.
An origin that sends a bare value, as the GCS JSON API's media endpoint does,
may compare it verbatim, so such a read conditions its parts on a strong
`Last-Modified` instead and requires every part to repeat the bare value
exactly. Without a strong `Last-Modified` it stays on one stream.

Direct HTTP, GCS, and Hugging Face parts repeat the initial request's headers
except `Range`, the part's condition, the credentials, and `Referer`. Such a
read splits unless the initial response's `Vary` names `Range`, `If-Match`,
`If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since`, `If-Range`,
`Authorization`, `Proxy-Authorization`, `Cookie`, or `Referer`. Any other
selector names a header that the read either sends unchanged on every part or
never sends, such as the CORS selectors `Origin`, `X-Origin`, and
`Access-Control-Request-Method` that GCS and the Hugging Face CDN list.
Wildcard and malformed `Vary` values keep the read on one stream. Empty list
elements are ignored.

If a connection's credentials change during a split read, for example a GCS
token refresh that the object's generation cannot vouch for or new Hugging
Face credentials, the probe leaves the read on the original response. A
committed part fails the read with `Transient`, and a retried read uses the
new credentials.

At a limit of one, the follower delivers the prefix first so it can recover
that prefix within the same buffer budget. If the last prefix chunk crosses
the part boundary, the caller receives the whole chunk and the probe starts
at the next unread byte, when any remain.
After recovering a truncated prefix, the follower waits for the probe before
requesting any suffix. If the probe declines, the single-stream continuation
queues for an origin slot and releases it once it validates the response
headers. Other reads can then fetch parts while the caller drains or pauses
the suffix stream.

Every part must match the first response's validator. The layer uses the
producer's custom validator header when declared `Strong`, then a strong HTTP
`ETag` (a syntactically valid, nonempty quoted entity-tag without `W/`), then a
producer-declared `Strong` etag, then a strong `Last-Modified` (at least 60
seconds before the response's `Date`). Each part response must repeat the
selected header value. When the first response also supplies a configured
version header of weak or unspecified strength, parts must repeat that value
too. A nonempty weak, bare, or malformed HTTP `ETag` accompanying an
independently qualifying validator must also repeat on each part. Conflicting
values for a repeated header fail the read with `ObjectModified`. If the producer declared a
`Strong` etag, every replacement redirect must retain that exact declaration,
even when the response also supplies a validator. Without that declaration,
a resumed request or part must target the same HTTP resource. Recognized
signing fields may change on renewal when both grants are request-scoped and
use the signing format of their HTTPS storage endpoint (Amazon S3, Cloudflare
R2, GCS or Azure Blob). On custom HTTP(S) endpoints and ports, the producer
identifies the protocol on both grants through the response version header,
using `x-amz-version-id` for S3 SigV4, `x-ms-version-id` for Azure Blob SAS, or
`x-goog-generation` for GCS V4. S3 grants can rotate `X-Amz-Signature`,
`X-Amz-Date`, `X-Amz-Expires`, `X-Amz-Security-Token`, and the scope in
`X-Amz-Credential`. On custom S3 endpoints, changing the access key in
`X-Amz-Credential` requires the same producer-declared `Strong` etag on both
grants. On recognized S3 and R2 endpoints the access key can rotate with the session.
`X-Goog-Credential` permits a new scope for the same GCS signing principal.
The origin, path and remaining query fields, including version selectors,
must still match. A mismatch or HTTP 412 fails the read with `ObjectModified`.
A producer that forwards a credential it did not construct declares it
`Unspecified`, and its renewals can name a new URL. Nucleus mount entries and
the Omniverse Storage Service client without a resource identity renew this
way. Without a declared `Strong` etag the follower cannot tie a new URL to the
original object: a wire `ETag` identifies a version of the resource that
issued it, and another URL can serve the same tag for different bytes. While
the first ranged GET is still proving range support, such a renewal leaves the
read on the original response. Once parts are committed, or when a single
stream resumes after a re-mint, it fails the read with `ObjectModified`
before anything is sent to the new URL.

The follower renews a grant before it expires: 5% of the grant's lifetime
ahead, at least 2 seconds ahead, and never before half the lifetime has
passed. Signed URLs carry whole seconds, so an origin can refuse one up to a
second before its expiry, and a split read sends requests throughout. A `403`
re-mints the grant once, and a grant renewed for its age may re-mint once
more.

On a recognized Azure Blob account endpoint, a connection-scoped bearer can
rotate when the blob has a strong HTTP `ETag` and `Vary` permits the change.
On a custom endpoint, changing the bearer requires the same producer-declared
`Strong` etag on both grants.

Reads without a qualifying validator and reads routed through a content cache
use a single stream. Combining partial responses needs a strong validator (RFC
9110 §15.3.7.3), so a single stream resumes only under the evidence a split
read requires: a syntactically valid, nonempty quoted strong HTTP `ETag`, a
custom validator or etag the producer declared `Strong`, or a `Last-Modified`
at least 60 seconds before `Date`. A stream whose only validator is a weak,
bare, or malformed HTTP `ETag` or a custom header of unknown strength surfaces
its interruption instead of resuming. Wire validators apply to the resource
that issued them. Other query
changes on custom endpoints require the same producer-declared `Strong` etag
on both grants for single-stream resume and parallel parts.

### `watch_invalidation`

Both cache kinds accept `watch_invalidation = true` (default `false`). When
enabled, the cache discovers address roots from its inner layer, opens one
shared background drain per watch-capable root, and tracks root additions,
removals, and capability changes. Watch events invalidate matching addresses
across every principal's metadata entries; byte-cache entries are already
address-scoped rather than principal-scoped. The bounded root drains therefore
do not multiply with the number of principals.

`watch_invalidation` is the only key that enables the cache-owned background watches.
A misspelling of it, like any other key a cache kind does not declare, fails
the stack build with `InvalidArgument` naming the key (see
[the layer table rule](#ovstoragelayersname--one-table-per-layer)), for
`byte_cache` in both `when_unusable` modes. A cache layer therefore never
builds with background watches disabled because the key was misspelled.

An advertised watch that returns `Unsupported` at runtime falls back to
TTL-only invalidation for that root. Enable this only when the deployment
accepts the backend cost of maintaining watches; the root capability says
whether a watch is available, not whether it is economical.

#### What invalidates a cached row

- **Mutations through the layer.** A mutation invalidates the affected
  addresses on success, on error, or when the caller drops the request in
  flight. Directory deletions sweep the subtree, copies sweep the destination
  subtree, and renames sweep both source and destination subtrees.
  `metadata_cache` also invalidates listings containing the affected addresses.
  `byte_cache` clears their last-known validators or, on a successful strong
  write-through, publishes the new validator for outage fallback.
- **Watches opened through the layer.** After the backend opens a caller watch,
  the layer sweeps its scope before returning the stream, even with background
  watches disabled. Each caller watch needs this sweep because an earlier
  watch on the same prefix can still have unconsumed changes.
  `metadata_cache` drops stat and list rows at and below the watched prefix,
  plus ancestor listings containing it. A subsequent stat within that prefix
  cannot use a pre-open row, even if an earlier stat
  finishes after the watch opens. `byte_cache` removes the availability rows
  at and below the prefix. Byte-cache keys and subtree sweeps match path case
  exactly, including on case-insensitive roots. Cached bodies remain available
  to reads that confirm the same strong validator with the backend. Below the eviction target,
  a superseded body can remain on disk indefinitely. If the cache cannot remove
  a row, the layer logs a warning and returns the backend watch. That row can
  still serve during an outage.
  See [`byte_cache` availability fallback](#byte_cache-availability-fallback).

  Each object event invalidates the reported address and any containing
  metadata listings. A deletion also invalidates descendants. A `Lapsed`
  event, a stream error, or a caller stream reaching a clean end without
  cancellation invalidates the entire watched scope. The cache-owned drain
  treats a clean end as a finite batch and sweeps once on each successful
  open or reopen. See [`watch_invalidation`](#watch_invalidation).
- **Time to live.** `metadata_cache` stat and list rows expire after
  `ttl_seconds` (default 30 seconds), even without mutations or watches.
  `byte_cache` has no TTL for availability rows or bodies.

#### When the root watch is refused

A stack that authorizes per address may allow a principal to read objects under
a root and not allow it to watch the root — `watch_directory` is authorized
separately from `read` and `list`. The root watch then fails with
`PermissionDenied`, and a single root-wide watch cannot be had at all.

Rather than falling to TTL-only for everything under that root, the cache
starts watching the **directories it has produced entries for**: the parent of
each cached object, and the prefix of each cached listing. Each of those is a
separate `watch_directory` call the same authorization decides on its own — the
cache infers no permission from a successful read and gains none it was not
granted. A directory whose watch is also refused is TTL-only, and so is
everything under a root where no narrower watch is granted.

This fallback is bounded rather than configurable, and the bounds are
deliberately small:

- **Four concurrent directory watches per cache layer.** A watch is not a cheap
  subscription end to end: over the broker client each one costs a dedicated OS
  thread and its own async runtime, and inside the cache each one holds a
  blocking thread for as long as it is open. A directory covered by a watch
  above it does not take a second slot, and reading under a directory counts as
  use of that directory, so a project directory whose subtree is busy keeps its
  watch while only its children are being addressed.

  **The watch set follows the working set.** The cache remembers many more
  directories than it can watch and picks the most recently read of them, so a
  workload that moves to different directories moves its watches with it. A
  watch is given up only once its own directory has gone unread for a minute:
  tearing one down invalidates everything cached beneath it, and without that
  floor a working set one directory larger than the budget would discard a
  subtree on every read.

  **One extra watch can be open while a broader one is starting.** When a
  directory above several watched ones is read, its watch is opened alongside
  them rather than in place of one — it cannot replace them until it is actually
  open, and until then tearing them down would leave their subtrees reported by
  nothing. The others close as soon as it opens. At most one such extra watch
  exists at a time, so the steady-state ceiling is five rather than four.

  **When the watch set rotates, both sets are briefly open.** A watch that has
  been given up is replaced in the same pass that gives it up, and the one being
  replaced is not closed until the backend actually releases its stream — which
  a backend that does not act on cancellation may not do promptly, or ever.
  Nothing bounds how long that takes. So a rotation of the whole set holds both,
  and the peak to size a connection pool against is **at least** twice the
  steady-state figure — exactly twice if the backend releases promptly, and
  higher on one that does not, since each later rotation can still add the one
  extra watch a broader directory is granted.

  **Against a backend that never releases, the figure to size against is not a
  multiple of four at all.** The bound above is on *live* watches, and a
  cancelled stream that is never released is not a live watch — it is a parked
  thread. The number of those grows by up to four per rotation, for as long as
  the working set keeps moving, and nothing reclaims them: a watch stream is
  driven on a blocking thread, and a blocking task cannot be cancelled, which is
  why the cache does not abort them. That pool is shared with the cache's own
  maintenance work, so once it is exhausted the cache's directory-watch
  management stops making progress and other cache work queues behind it.

  This is a property of the backend, not a tuning knob: a backend that returns
  from a cancelled watch releases everything promptly and none of this applies.
  If yours does not, the cache logs a warning naming the count once the stuck
  set reaches four rotations' worth, and the options are to size the runtime's
  blocking pool for the deployment's rotation rate, or to turn
  `watch_invalidation` off and rely on TTL.

  The alternative — refusing to open the replacements until the old streams are
  released — would leave the directories now being read with no watch at all
  until they are, having just invalidated what was cached under the ones
  released. The transient is taken deliberately in preference to that.
- **A refused directory is remembered for five minutes** before it is tried
  again, so a reloaded policy that grants the right is picked up without a
  restart while a standing refusal is not re-asked on every read.
- **A root whose narrower watches fail eight times in a row, with none granted
  in between, stops being probed for five minutes.** The per-directory limits
  above bound how often any one directory is asked about; they cannot bound a
  workload that keeps walking into fresh directories, each worth one refused
  call. This is where "this deployment grants no watch at any prefix" is
  noticed.

Two consequences worth planning for:

- Entries under a directory with no watch — over the cap, refused, or an object
  directly at the top of the root, which has no narrower directory than the root
  itself — are invalidated by TTL alone. What that means differs by layer, and
  the difference is what to plan for: a metadata entry always expires, on
  `ttl_seconds`, which defaults to 30 seconds when unset rather than to no
  expiry. A **byte** cache entry has no TTL at all — there is no `ttl_seconds`
  for bodies — so for cached object data a watch is the only thing that
  invalidates. Lower `ttl_seconds` if you want the metadata half to converge
  faster; for the byte half, plan on the watch.
- A root the authorization layer does not show the principal in the first place
  never reaches this path, and the cache is then TTL-only with no watch even
  attempted. Two separate grants stand between a principal and a visible root:
  the address-free `list_address_roots` operation, without which discovery is
  refused outright, and then `read` **or** `list` on the root address itself,
  which is the filter each advertised root passes. Policy rules match by
  prefix, so a rule scoped to a subtree does not satisfy the second: a policy
  granting only `read` on `some://server/projects/` advertises no root at all.
  Granting `watch_directory` on the root address, in addition, is what makes a
  single root-wide watch possible and skips this fallback entirely.

The internal drain has no caller `PRINCIPAL_ID` and opens its own logical
subscription on the backend, independent of any authenticated caller's watch. On
competing-consumer transports (where each notification is delivered to exactly
one reader), a backend must self-coalesce so that overlapping subscriptions
on one connection collapse onto a single physical upstream and each still
receive every event — the in-tree S3 and GCS backends do this via the SDK
`WatchCoalescer`. Enable `watch_invalidation` against such a backend only when it
self-coalesces; otherwise use TTL invalidation.

### `byte_cache` root policy

`cache_root` holds the store in `ovcache-1/` and its index in `<cache_root>/ovcache-1/state/`. A `state_root` key is refused. Each host should use a
local cache root: network filesystems are refused by default because the
index's SQLite WAL and lease locks are not reliable across hosts there.
`allow_network_filesystem = true` on the layer, or
`OVSTORAGE_ALLOW_NETWORK_FS=1` for every cache in the process, overrides that
refusal. Use the override for a root used by one host at a time or a filesystem
the probe misclassifies, not for an index shared across hosts.

On Unix, grant each cache user read and search permission on `ovcache-1/` so the process can coordinate initialization of `use.lock`. Keep the entire path through `<cache_root>/ovcache-1` stable while the cache is in use, including any Windows junctions.

The native Rust `byte_cache` factory runs the cache open and status check on Tokio's blocking pool when a runtime is available. Loading the wrapper from a shared library uses a synchronous ABI call. That call can occupy the host thread for the store lock wait, so keep it off a thread responsible for releasing a conflicting lock.

`when_unusable` controls what happens if the layer cannot open its cache:

- `"fail"` (default) fails stack construction with the cache error.
- `"pass_through"` lets the stack build and forwards every operation unchanged
  to the inner layer, without caching. Unusable roots include refused network
  filesystems, directories that cannot be created or written, roots locked by
  an incompatible release, stores that stay locked for 30 seconds, and indexes that cannot be opened.

The decision is made once at stack construction. A pass-through layer stays
in that mode even if the root becomes usable; rebuild the stack to try opening
the cache again. Malformed configuration, including wrong types, unknown keys,
a `state_root` key, a `cache_root` whose last component is a format name such as `ovcache-1` or `ovcache-beta-2`, and unknown `when_unusable` values, fails construction in both modes.

Entering pass-through mode emits one warning naming the cache root and the
reason. For a network-filesystem refusal, the warning also names the
`allow_network_filesystem` and `OVSTORAGE_ALLOW_NETWORK_FS` overrides.
Rust hosts can query `Layer::byte_cache_failure(target)` for the named layer's
build-time reason; it returns `None` when no retained failure is reported.

The broker opens its cache itself, so `when_unusable` does not apply there:
an unusable broker cache still fails startup.

The cache is evicted back toward `max_bytes` at open and after committed writes, least recently used entries first. The default is 53687091200 bytes (50 GiB). Zero retains only leased or pinned entries. The largest value is 9223372036854775807 and there is no unlimited setting. An explicit figure, even one equal to the default, sets the staging allowance to half that figure. Omitting the key leaves the allowance at 1 GiB. Every configuration that names the same `cache_root` evicts to its own figure, so the smallest one wins. Set the same `max_bytes` in each, including the configuration a one-shot `ovstorage` command reads.

A later release sharing the root can set a budget. Eviction then uses the smaller of that budget and `max_bytes`.

### `byte_cache` ranged reads

`range_miss` accepts `"pass_through"` (the default) or `"fill"`. In both modes,
serving a cached range requires a successful `stat` with a nonempty `Strong` validator. In default mode, a ranged read can skip the stat and go directly to the inner layer when the cache knows the address is cold on an eligible strong route.
A fresh hit returns only the requested byte window, with the same full-object
`ObjectInfo` as a whole-object hit, including the full object size. Streaming
callers receive a `ReadResult::Stream` with bounded chunks, including for
open-ended ranges and ends clamped to EOF. Buffering `read_bytes` callers receive
`ReadResult::Bytes` and allocate the requested window, subject to the read's
`max_bytes` limit when supplied; an open-ended window can span the full object.

With `pass_through`, ranged misses, stale validators, and unprovable validators
pass the read through to the inner layer without filling the byte cache.
This default follows the [`range_read_strategy` rule](../rfcs/0066-layered-architecture.md#range-read-for-a-large-scene):
a small range must not implicitly download a large object. A conditional
ranged read with `if_match` is served from a fresh cached full object only when
the `stat` proves a strong, nonempty validator equal to `if_match`; otherwise it
passes through unchanged without filling.
All ranged `materialize` requests bypass both cache lookup and fill in both modes.
Conditional whole-object reads follow the [admission rules below](#byte_cache-conditional-reads).
Ranged reads never use the last-known validator during a `stat` outage.

On a cache hit under the default policy, a range starting at or beyond the
object size (including any range on an empty object), or with an end before
its start, returns `InvalidArgument`. An end beyond the last byte is clamped
to the last byte; an omitted end reads through the end of the object.

With `fill`, an eligible ranged miss fetches the complete object once,
publishes it whole, and serves the requested window from it. Conditional
ranged reads can also use a cached object or fill a miss when `if_match`
matches the current strong validator.

`range_fill_max_object_bytes` is a nonnegative integer limiting the **whole
object's size**, not the requested window. It defaults to `max_object_bytes`.
Setting `range_miss = "fill"` requires one of these bounds; there is no
unbounded fill mode. An explicit `range_fill_max_object_bytes` must not exceed
`max_object_bytes` when both are set, even in `pass_through` mode. Invalid
values fail stack construction before the cache root is opened. The cache's
usual per-object and total-capacity limits also apply.

A fill requires a known whole-object size within the resolved bound and a
nonempty, strong validator. The fetched complete body must match that
validator and size before publication. Concurrent eligible ranged misses for
the same object version through one `byte_cache` layer share one whole-object
fetch; separate layers or processes over the same `cache_root` coordinate
their fills independently. A failed or cancelled fetch publishes nothing:
neither partial bytes nor a last-known-validator entry for that fetch becomes
available as a cache hit.

On a miss in fill mode, objects over the bound, unknown sizes, absent or weak
validators, and preconditions that do not match the validated object pass the
original ranged request through to the inner layer. Invalid ranges in fill
mode are delegated for the inner layer to reject. Requests carrying a resolved
OAuth credential retain their cache bypass. An unusable cache configured with
`when_unusable = "pass_through"` also delegates reads. This policy applies to
ranged reads; it does not change `materialize`.

In `pass_through` mode, a ranged read, with or without `if_match`, issues a validator `stat` unless the [cold-address rule](#byte_cache-conditional-reads) applies. In `fill` mode, both conditional and unconditional ranged reads issue the stat even at a cold address. A `metadata_cache` below can absorb these stat requests.

**Cost of fill:** on an eligible cache miss, the first ranged read of an object
transfers the whole object, even if the caller requests only a few bytes.
It waits for the complete fetch and publication before receiving its window,
and the cache stores the whole object on disk. Choose a bound that fits the
transfer, latency, and disk cost your workload can tolerate; subsequent ranges
can reuse that complete cached object while it remains valid and resident.

### `byte_cache` conditional reads

An address is **cold** when the cache finds neither an availability marker indicating a possible live fallback nor a content row for any version of that exact address in the current partition. Whole-object requests and `pass_through` ranges skip the pre-read validator `stat` at a cold address if the cache records the covering route as `Strong` and every validator observed at addresses under that root is either absent without usable size and mtime or a nonempty `Strong` etag. This includes observations before root discovery. Requests carrying a resolved OAuth credential do not contribute route evidence.

The following rules apply to `read` and `materialize`.

| Request | Cache lookup and fill |
|---|---|
| Whole object, without `if_match` | Fetches directly at a qualifying cold address. When the cache checks for a hit, it uses a usable whole-object validator from the inner `stat` or the last-known validator from availability fallback. A fill uses the result's own whole-object validator, following the rules below. |
| Whole object, with `if_match` at a qualifying cold address | Forwards the pin unchanged without a stat. Fills only if the result reports a strong, nonempty `etag` equal to the pin. |
| Whole object, with `if_match` equal to the strong, nonempty validator from a successful inner `stat` | Serves the same entry as an unconditional read. On a miss, forwards the pin unchanged and fills only when the result reports a matching strong, nonempty etag. |
| Whole object, with `if_match` that differs from the proven validator, whose `stat` validator is absent, empty, `Weak`, or `Unspecified`, or whose `stat` fails with an outage | Passes the request through unchanged so the backend can return `PreconditionFailed` or serve it. No content is served from or stored in the byte cache, even when availability fallback supplies a matching last-known validator. |
| Ranged `read`, without `if_match` | Serves a fresh full-object entry only when a successful inner `stat` reports a strong, nonempty validator, as described above. With `range_miss = "pass_through"`, misses pass through without filling, and a qualifying cold address skips the stat. With `range_miss = "fill"`, eligible misses fetch and cache the complete object. |
| Ranged `read` with `if_match` | A successful inner `stat` must prove a strong, nonempty validator matching `if_match` before serving a cached range. With `range_miss = "pass_through"`, misses, mismatched pins, and unprovable validators pass through unchanged without filling, and a qualifying cold address skips the stat. With `range_miss = "fill"`, the same proof is also required before filling an eligible miss. |
| Any ranged `materialize` | Passes through unchanged; never served from or filled into the byte cache. |

Whole-object fills use the result's own validator, under the rule in the next
section. Read fills respect `max_object_bytes`, and streaming reads fill
through the streaming tee as the caller consumes them; `materialize` fills
are not capped by `max_object_bytes`. The availability-publication rules
below apply to pinned and unpinned fills.

When a cacheable whole-object `read` or `materialize` result has no usable validator under that rule, the cache passes it through without storing it and logs a WARN, `byte cache cannot store reads from this route`, once per distinct `reason` and `origin` (scheme, host and port only) for the life of the layer. Reads of a root that advertises `RootInfo.reads_in_place` bypass the cache and log nothing, and a result that is a local file without a lease logs no WARN either. Ranged reads log no WARN. Each read also logs the same `reason` at DEBUG with its redacted address. The `reason` names the remedy: `redirect`, the read returned a redirect the cache cannot follow, so place a `redirect_follower` below the cache; `no_etag` or `empty_etag`, the result carries no validator the cache can use, so the backend or plugin must return a nonempty `etag`, or leave the `etag` out and report both a size and an mtime; `unspecified_etag`, the result's `etag` does not declare its strength. The plugin should declare `Strong` or `Weak` only when the backend provides the corresponding guarantee.

Content entries are keyed by validator, and a pin matches only a strong
validator, so a stored answer for a pin can only be the pinned bytes. A consumer
that pins every read, such as a data provider that resolved the `etag` earlier,
shares the strong-validator entries with unpinned readers in both directions:
either can fill an entry that the other serves.

### `byte_cache` whole-object validators and local routes

Whole-object reads and `materialize` use the following validator rule on both
the stat and the result:

1. A nonempty `Strong` etag is a strong validator.
2. A nonempty `Weak` etag is a weak validator.
3. Only an absent etag allows size plus mtime rounded down to whole Unix seconds as an implicit weak validator, if both are present.
4. An empty etag or a present etag with `Unspecified` strength, including a bare HTTP token, cannot select or fill a cache entry even when size and mtime are present.

A Nucleus-mounted object can therefore match a stat's millisecond mtime to the
redirected HTTP response's second-precision Last-Modified. Before filling an
implicit `size+mtime` validator, the cache checks age to avoid filling during
the object's modification second: when response metadata
carries an HTTP `Date` header (direct HTTP or HTTP-redirected reads), `Date`
must be at least 60 seconds after the floored `Last-Modified` (RFC 9110
§8.8.2.2, failing closed if `Date` cannot be parsed); when no `Date` header is
present (such as OpenDAL `fs` and other local or mounted stores), the inner
read must have started at least 2 seconds after the floored `mtime`. Once filled, the floored key selects the entry, and the hit checks the stat's mtime against the one the fill recorded (see the precision limitation below).

On direct and redirected HTTP reads, `Last-Modified` supplies `mtime` only
when it is valid and any repeated values are identical. Malformed or conflicting
values suppress `mtime` and the implicit `size+mtime` identity.

**Precision limitation:** size plus whole-second mtime remains a weak identity. Only the lookup key uses whole seconds: each fill records the exact mtime it was filled from, and a hit whose stat reports an mtime that contradicts the recorded one is a miss that refills. Two mtimes contradict when their whole seconds differ, or when both carry a sub-second part and those parts differ. So a same-size rewrite within the same second is detected when the stat and the fill both carry sub-second mtimes, as on OpenDAL `fs`. Where either side has only whole-second precision, as a redirected HTTP read's `Last-Modified`, the rewrite has the same key and does not contradict the record: the old body stays eligible for cache hits until the reported size or mtime second changes, or the entry is invalidated or evicted. Elapsed wall time alone does not expire it. The admission guard avoids the ordinary same-second fill race, but cannot distinguish colliding versions with preserved or backdated timestamps, or an aged stale response. Use a strong etag or an uncached route when byte-exact freshness is required.

**Route-remount limitation:** within a partition, weak and implicit keys use
the public URL plus validator, not the producing route. Removing a connection
and remounting its public prefix can serve the previous route's bytes when the
new route reports the same weak token, or the same size and mtime second.
Connection removal alone is not a cache flush. Before reusing the prefix, drain
the previous route's in-flight reads, then invalidate the affected byte-cache
entries, or use a fresh cache partition. The host-side
`Layer::invalidate_cached_subtree` hook invalidates reachable caches under a
prefix; it does not cross plugin ABI boundaries.
Subtree invalidation matches the path spelling literally: on a case-insensitive route it must cover every spelling of the prefix that reads have cached, and when those spellings cannot be listed, use a fresh cache partition.

A stream reaches the cache resumed mid-transfer only when the splice is guarded
by a strong HTTP `ETag` (a syntactically valid, nonempty quoted entity-tag
without `W/`), a producer-declared `Strong` custom validator or etag, or a
`Last-Modified` at least 60 seconds before `Date`. A weak, bare, or malformed
HTTP `ETag` or a custom header of unknown strength does not guard resume on its
own. Ranges and `if_match` still require strong validators.

Each fill uses the **result's own validator**, not the preceding stat's. A stale
CDN response is filed under its older identity and misses the next newer stat.
Weak, implicit and strong identities have distinct cache keys. Cache-hit metadata
retains the observed etag strength; an implicit key is not exposed as a strong
etag. Earlier builds leave their rows at the top of `cache_root`. This release opens only `ovcache-1`, so it never reclaims those rows. Delete the earlier files once no earlier process uses them. The two stores have separate indexes and cannot invalidate each other’s rows. Run both builds on one root or use separate partitions only for immutable data or during a write freeze. For mutable data, drain earlier processes first and clear affected availability fallback rows before serving traffic.

`RootInfo.reads_in_place` explicitly identifies a root whose content is local and
read in place. Both hosts set it on file roots. From the first access,
`byte_cache` forwards reads (including ranges and pins) and `materialize` on
these routes with no validator stat, index lookup, fill or watch registration.
It asks the inner layer's synchronous `root_info_for` when available. Otherwise
it selects the route from the inner layer's `list_address_roots` table, as the
router does (the most specific covering root, then a scheme fallback root), and
drops that table on root updates, connection changes and invalidations. Alias
roots and uncovered addresses ask `root_info_for` on each access, as does every
address when no table is available. An unguarded `LocalDelegate` returned on a
route the table marked remote triggers a `root_info_for` refresh. Etags and
delegate guards do not determine this property.
Remote and broker routes do not inherit server-side locality; staged files and
cache copies do not advertise it. OpenDAL `fs` streams bytes rather than returning
the stored file, so its whole-object reads are cacheable. A hit checks content
identity, not whether the source file can still be opened: a permission change
that leaves size and mtime unchanged does not revoke access to the cached copy.
Use an uncached route if every read must recheck source permissions. On the plugin ABI it is bit 0 of the `u64`
`RootInfo.flags` word in the final reserved tail slot. Zero means not advertised,
retaining normal caching rules (which now include `Weak` etags and eligible
`size+mtime` results, so local in-place producers must set bit 0 to avoid
copying local files into the cache); unknown bits are ignored and the ABI
layout is unchanged.

### `byte_cache` availability fallback

The fallback index remembers the newest completed fill's validator, strong or
weak. A stat failure is handled by error shape, not by a blanket catch-all:

| Inner `stat` outcome | Byte-cache behavior |
| --- | --- |
| Succeeds with a usable whole-object validator | Looks up that identity; does not use the fallback |
| Succeeds without an etag and without both size and mtime | Bypasses lookup; a usable read result may still fill and publish the fallback |
| Succeeds with a present but unusable validator | Bypasses lookup, clears a live fallback, and suppresses availability publication for this read |
| Availability-shaped error (`Transient`, `DeadlineExceeded`, `ResourceExhausted`, `Internal`, `BrokerUnavailable`, `NetworkFilesystemRefused`, `StateRootUnavailable`, `RedirectExpired`) | Unpinned whole-object reads may use the last-known validator |
| `NotFound` | Bypasses, unless `lost_backing_fallback` is enabled |
| `Unsupported` | Bypasses; a stat-less backend gets no silent staleness |
| `Cancelled` | Propagates; no read or cache hit |
| Other error, including authorization or invalid arguments | Bypasses; never serves partition-shared fallback content to a refused caller |

A usable stat, an absent validator, or a cold-stat skip permits a read-start
availability fence. Publication compares that exact fence, so a mutation during
the fetch prevents the read from republishing its fallback. A present unusable
stat suppresses the fence; a usable result can still populate its content row,
but cannot publish an outage fallback. Skipping stat also skips pre-read watch
registration. Pinned fills require the result's strong etag to match the pin.

Cold-stat skipping is separate from local-route forwarding. Strength discovery
keeps bounded per-root history, and only routes with strong evidence and no weak
observations qualify. A size+mtime observation is weak evidence too. Warm
addresses keep their validating stat. Unsupported or non-covering discovery
answers disable strength learning for that origin; cancellation is retryable.

The cache remembers up to 64 exact addresses with untrusted etags. A newly discovered strong route checks those observations using its path, case rule, and precedence over existing routes. Discovering an ancestor preserves the observations for a more specific route discovered later.

When another address needs a slot, the cache groups observations by their most specific known route and remembers the common path beneath each. For example, many weak observations under `/weak/` can keep a newly discovered route under `/weak/` validating while a disjoint `/models/` mount remains eligible to skip its stat. If all addresses still lack an owner, the cache groups observations from the most represented origin by their common path. It keeps separate paths for up to 64 such origins. Further origins share a common path, so a new route overlapping that path can validate conservatively. If the cache stops trying to identify an origin, it releases that origin's stored exact addresses. A strong root reported by an outstanding discovery there keeps its stat.


`lost_backing_fallback = true` (default `false`) is therefore a single move in
that table: it reclassifies `NotFound` from an answer to an outage, so an
object the backend reports as absent is served from the last known validator —
the broker's survive-backing-loss contract. The availability-shaped row above
it is **not** gated on this key: any composition with a persistent `byte_cache`
serves last-known content during a transient stat failure.

> **Bound: an unclean exit can leave a superseded validator.** A mutation
> commits at the backend and then clears the address's last-known validator.
> Those are two stores with no shared transaction, so if the process dies
> between them — SIGKILL, OOM kill, container eviction, power loss — the
> address retains a validator the backend has superseded, with that
> validator's bytes still in the cache. The window is the interval between the
> two operations, but its consequence has no expiry: nothing is served wrongly
> while the backend answers stats, and the first stat outage after the crash
> serves the pre-mutation body as current. Under `lost_backing_fallback` that
> includes a *deleted* object, which keeps being served.
>
> Four things can clear the row. **A mutation** to the address clears it. **A read** clears it only on a miss because a cache hit returns before the fill path runs. **Eviction** removes eligible rows in least-recently-used order to bring the indexed total back toward the effective target. A zero target removes all eligible rows, including empty entries. **Watch invalidation** clears the row when a watch covering the address opens or reports a change there. See [What invalidates a cached row](#what-invalidates-a-cached-row).
>
> **Only wiping the cache bounds this.** Stop every process using the store,
> remove `<cache_root>/ovcache-1` and restart. This clears the index under
> `state/` along with the bytes, so the next open starts empty.
> That is the one mitigation that ends the exposure outright.
>
> The other two knobs narrow the odds and are worth setting, but neither is a
> bound, and it is worth being precise about why:
>
> - **`max_bytes`** sets an eviction target. It gives rows no expiration date. A cache at or below a positive effective target keeps its rows. A fallback read refreshes the access time of both the stale validator row and its body, so a frequently read address can survive indefinitely while the cache reclaims colder rows.
> - **`watch_invalidation`** clears stale rows when a background watch opens.
>   A row left by a crash can survive if the drain cannot open a watch
>   covering its address.
>
> Accepting the bound is also a defensible position: `lost_backing_fallback`
> is already an explicit decision to serve content the backend cannot confirm.

### `alias` and `hide` rules

An `alias` layer's rewrite rules are authored as ordinary nested TOML under
the layer table — an array of tables per key:

```toml
[ovstorage.layers.alias]
inner = "router"

# Rewrite a virtual prefix onto its physical target (longest-prefix, chained).
[[ovstorage.layers.alias.aliases]]
from = "ov:///public/"
to   = "file:///srv/data/"

[ovstorage.layers.hide]
inner = "alias"

# Hide a route from ordinary discovery without changing reachability.
[[ovstorage.layers.hide.rules]]
address = "file:///srv/data/"
```

Each rule prefix is a URL and is normalized like an incoming address, with one
difference: it may not carry a **query** or a **fragment**. An address names a
node, matching reads scheme, authority and path alone, and a fragment never
reaches a backend — so either component in a rule is a load error naming it.
A caller's *request* address may still carry a query.

The `hide` layer marks matching roots hidden while leaving them directly
addressable. Refusal of a caller-named address is authorization policy: use a
policy `deny` for that prefix. Keeping those operations separate makes a hide
rule structurally incapable of changing reachability.

### Generated aliases for `s3`, `azure` and `huggingface` connections

When an `s3`, `azure` or `huggingface` connection registers below an
`alias` layer, the layer generates alias rules for the ordinary
URLs of the same data automatically — a user pasting a URL they already
hold does not translate it first. An S3 connection on the AWS profile accepts
its six public URL shapes in the commercial partition (virtual-hosted and
path-style, each in the regional, global, and legacy `s3-<region>`
spelling) — four outside it, since the region-less global shapes name the
commercial partition only and bucket names are unique just within a
partition; China also swaps in the `.amazonaws.com.cn` suffix — three shapes, path-style only,
for a bucket whose name contains a dot, since its virtual-hosted HTTPS
host never fetches; a connection with an explicit endpoint (MinIO, B2,
R2, custom) accepts exactly the one shape its endpoint configuration
describes. An Azure connection accepts its blob-endpoint URL
(`https://<account>.blob.<suffix>/<container>/`, or the configured
`blob_endpoint`, including path-style Azurite), plus the `dfs` twin when
`hierarchical_namespace` is set. A `huggingface` connection accepts the
Hub's own repository URL on `https://huggingface.co`,
`http://huggingface.co`, their `www.` twins, and the short domain `hf.co`
over either scheme — prefixed `datasets/` or `spaces/` for those
repository types — so `https://huggingface.co/acme/demo/`
rewrites onto `hf://models/acme/demo/`; a Storage Bucket connection
accepts `https://huggingface.co/buckets/acme/demo/` on the same
origins and rewrites it onto `hf://buckets/acme/demo/`; a loopback
`endpoint` accepts exactly its own shape. The exact shapes are listed in
each plugin's document.

Generated spellings remain addressable and are returned by discovery with
hidden presentation, so discovery listings show the canonical `s3://` /
`azure://` / `hf://` form only.
Generated rules are never persisted: they regenerate from whatever registers
the connection (config replay at startup, a runtime add) and are withdrawn
when it is removed. In `list_connections` output they carry the
`org.omniverse.ovstorage/alias-derived-from` metadata key naming the
connection they came from. An explicit alias rule you author on the same
prefix wins — it evicts the generated rule rather than being refused as a
duplicate. The eviction lasts until the backend connection re-registers
(config replay at startup, or removing and re-adding it): removing your
explicit rule later does *not* bring the generated one back by itself. To
refuse callers addressing a spelling entirely, use a policy `deny` on that
prefix. A stack without an `alias` layer above the backend simply gets no
generated rules.

Generation fails closed. If the layer cannot determine what an inner
`alias` layer already owns — its connection scan errors or times out — the
registration still succeeds but **no** rules are generated for it, rather
than generating them as though nothing were owned. An absent answer is not
evidence that a scope is free, and treating it as one would let a
transient fault re-derive a spelling an inner layer owns, including one
suppressed there. Re-register the connection once the inner layer answers
to generate them.

A generated spelling names exactly the address its canonical form names.
The address boundary normalizes every request the same way whatever
spelling it arrived under — including collapsing repeated `/` in the
path, which is why a key containing `//` is not addressable through
ovstorage under any spelling (see the plugin storage contract). Adding a
generated alias adds a way to *write* an address, never a different rule
for which object it selects.

**A generated rule stands aside for a credential-bearing URL.** An S3
presigned URL or an Azure SAS URL authenticates itself with its query and
grants exactly what it was signed for. Rewritten onto the canonical
`s3://` / `azure://` form those parameters stop meaning anything, and the
connection's own configured credentials would authenticate instead — so an
expired, revoked, or deliberately narrow URL would be served as a full
privileged read. A generated rule therefore declines any query it does not
recognize, and the address falls through to whatever else routes it (an
HTTP layer that honours the signature, or no route at all). The version
selectors the backends read — `versionId`, `versionid`, `generation`,
`revision` — are carried through, because they name a version of the same
object; a backend that does not read one of them ignores or refuses it on
its own terms. An alias rule you author yourself is unaffected: writing one
states that this prefix means that target, and only the default applied on
your behalf stands aside.

**An endpoint path prefix is never published as a generated spelling.**
Generated spellings appear in `list_connections` and `list_address_roots`
output, which a principal holding only the addressless introspection
operation can read — a weaker grant than reading the data. An endpoint
path can be a capability token, and connection configuration is otherwise
never returned, so a connection whose endpoint carries a path generates
no spelling for it: `s3` keeps only `host[:port]` from an endpoint, and
`azure` withholds a path-bearing endpoint entirely unless it is loopback
(which is what keeps path-style Azurite working); `huggingface` admits no
endpoint but the default and a loopback one, so the same carve-out covers
every endpoint it can be given. Author the alias rule
by hand if you want that prefix accepted — publishing it is then your
decision rather than a default.

Adding an explicit alias rule on a scope an inner `alias` layer holds a
generated rule for fails if that generated rule is found and cannot be
removed. The takeover runs before the rule is published, so the rule is
never announced on the connection or root update streams in a state where
a generated copy still shadows it, and a failed takeover publishes nothing
at all. The rule is withdrawn again rather than left installed, because
a surviving generated copy covers the same scope and would keep routing
past it: the add either takes effect with `explicit beats derived`
holding, or does not take effect. Retry once the inner layer accepts the
removal. If the *scan* for such copies cannot run at all — an inner layer
that is unreachable, in a stack that may well have no inner `alias` layer
to begin with — the add still succeeds and logs a warning naming the
scope, so an unrelated inner fault does not refuse a purely local address
rewrite.

A policy `deny` on a prefix restricts generated spellings under that scope,
but only where no more-specific `allow` rule matches: a generated alias does
nothing until the operator grants its URL space, and policy resolution uses
longest-prefix precedence (later declaration breaks ties), so a narrower
`allow` overrides a broader `deny` for the same principal. To refuse a
subtree unconditionally, place an equal-or-more-specific `deny` at or below
every narrower grant, or omit the narrower grants. Unlike the old `suppressed`
override, `deny` is not an unconditional veto. See the precedence rules in
[authz-policy/README.md](authz-policy/README.md#matching).

**One case leaves a generated row behind.** Withdrawing a connection's
generated rules is refused when the remaining rule set would be invalid,
which is reachable only when a generated rule currently shields an
otherwise-cyclic set of rules you authored. The removal of the backend
connection still succeeds; its generated rows stay listed, marked
`alias-derived-from` a connection that is gone, and advertise as
`dangling`. Read that as a report that the authored rules the row shields
contain a cycle. The rows are ordinary alias connections, so
`remove_connection` on the row's own id deletes one directly once the
cycle is corrected.

**Authorization is deliberately untouched.** Authorization evaluates the
caller-supplied address *before* alias resolution, and policy is deny-all
when absent — so a grant on `azure://account/container` does **not** cover
`https://account.blob.core.windows.net/container`, a grant on
`hf://models/acme/demo/` does not cover `https://huggingface.co/acme/demo/`,
and no matching grant is ever generated (that would silently widen a
deny-by-default policy). In a brokered or gateway deployment the generated
aliases therefore do nothing until you grant their URL space, exactly as for
an alias you author by hand; a direct library host has no authz layer and
gets the benefit immediately.

### Anonymous fallback for `s3`, `gs` and `azure`

An `s3://`, `gs://` or `azure://` address that no configured connection
serves answers `NoRoute`, and nothing is attempted. A backend layer of the
`s3`, `gcs` or `azure` kind can instead be **granted** a fallback for its
scheme: an unrouted address on that scheme routes to the layer, which
attempts it **anonymously** and **read-only**. The grant is the layer key
`anonymous_fallback`, a TOML array of the schemes the layer serves. Absent
or empty is off, which is the default everywhere; a value that is not an
array of scheme strings, a scheme outside the closed set, or a scheme the
layer's kind does not serve (`["gs"]` on an `s3` layer) is refused at
startup with `InvalidArgument`. The keys beside it tune the fallback and are
read whether or not the grant is present, so a misspelt or mistyped one
fails at startup instead of sitting inert until the grant is added:

```toml
[ovstorage.layers.s3]
anonymous_fallback = ["s3"]
# Default us-east-1: where the region probe is sent, and the region a bucket
# is assumed in when the answer names none.
anonymous_fallback_region = "us-east-1"
# Optional. Skips the region probe (one endpoint serves every bucket) and
# defaults the profile to "custom". MinIO, emulators, sovereign endpoints.
# anonymous_fallback_endpoint = "http://minio:9000"
# Optional: aws | minio | r2 | b2 | custom.
# anonymous_fallback_compatibility_profile = "minio"
# Default false. A bucket whose name contains "." is path-style regardless.
anonymous_fallback_force_path_style = false
anonymous_fallback_max_backends = 64        # default; 1 to 100000
anonymous_fallback_mints_per_minute = 120   # default; 1 to 1000000

[ovstorage.layers.gcs]
anonymous_fallback = ["gs"]
# Optional; the default is the public endpoint. Emulators set theirs.
# anonymous_fallback_endpoint = "https://storage.googleapis.com"
anonymous_fallback_max_backends = 64        # default; 1 to 1000000
anonymous_fallback_mints_per_minute = 120   # default; 1 to 1000000

[ovstorage.layers.azure]
anonymous_fallback = ["azure"]
# Default core.windows.net; a sovereign cloud sets its own suffix.
anonymous_fallback_endpoint_suffix = "core.windows.net"
anonymous_fallback_max_backends = 64        # default; at least 1
anonymous_fallback_mints_per_minute = 120   # default; at least 1
```

A connection request — a runtime `add_connection` or a probe — that carries
any `anonymous_fallback*` key is refused with `InvalidArgument` naming the
key as a layer key: set on a connection it would otherwise be ignored while
the operator believed it took effect.

With the grant in place the host behaves as though a scheme-level anonymous
connection existed, without one existing. `list_address_roots` publishes one
extra root per granted scheme — `s3:///`, `gs:///`, `azure:///` — with
`hidden` visibility, no connection id, and the metadata key
`org.omniverse.ovstorage/scheme-fallback` valued `anonymous`; `ovstorage
doctor` lists it among the roots with that marker. The router consults the
root only after every configured prefix misses, so a connection for a bucket
always outranks the fallback for that bucket, and adding one evicts the
anonymous client the fallback built for it. `root_info_for` on an address
reached this way answers the scheme root itself, never a synthesized
per-bucket root; `list_connections` is unchanged; `ovstorage connect` on
such a bucket sees no incumbent; and nothing is persisted — the root is
config, regenerated at every start from the grant and gone when the grant
is.

The fallback is anonymous **by construction**. Its client is built with no
credential source of any kind — not the environment (`AWS_*`,
`GOOGLE_APPLICATION_CREDENTIALS`, `AZURE_*`), not a credentials file, not an
instance-metadata service — so the process's ambient identity is never
spent on an address the operator did not configure, and every request that
leaves the process is unsigned. A bucket that refuses anonymous access
answers `PermissionDenied`, as it does through a configured anonymous
connection; a bucket that does not exist answers `NotFound`.

It is read-only **by construction** too. Every mutation — `write`,
`write_stream`, `write_redirect`, `continue_write`, `delete`, `copy`,
`rename`, `create_directory`, `delete_directory`, `update_metadata` — and
`watch_directory` answer `Unsupported` before any request is sent (`this
address is reached through the anonymous s3:// fallback, which is
read-only`), with a next action naming the bucket root a connection would
be added for and never the caller's path. A `copy` or `rename` is refused
when either end is reached through the fallback. The scheme root advertises
read-side capability bits only, so a host that gates on capabilities never
reaches the slot in the first place; its ranged-read strategy is the
`Native` one the kind's connection roots advertise, so `root_info_for`
answers the same strategy for a fallback-served address as for a configured
one on the same store. The bare scheme root itself, and any address with an
empty authority (`s3:///key`), is `InvalidArgument`: it names no bucket, or
on `azure` no storage account.

**Cloud-scheme fallbacks accept only version selectors in the query.** Any query field other than `versionId`, `versionid`, `generation` or `revision` keeps an `s3://`, `gs://` or `azure://` address out of its fallback. A presigned `https://` URL goes to the [HTTP fallback](#anonymous-fallback-for-http-and-https) when the host grants it and no connection serves the address.

S3 learns a bucket's region once, from one unsigned `HeadBucket` per bucket
sent to `anonymous_fallback_region`. The `x-amz-bucket-region` header on the
answer names the region whatever the status; a `2xx` or `4xx` naming none
means the configured region; and a `404` is `NotFound` and is not
remembered. The region is then cached per bucket for the life of the
process. A probe the store did not judge — a `3xx` naming no region, a
`429` or `5xx`, a transport failure — teaches no region and is remembered
for one minute, during which the bucket answers `ResourceExhausted` naming
the wait (`the region probe for this bucket failed recently; it is not sent
again for another N s`) before any client is built or charged. A built
client whose own request answers `301` naming a valid region other than the
one it was built for takes that region and is rebuilt on the next touch of
that bucket, once and without a probe; any other `301` — one naming the
built region, or none — leaves the client in place, evicts and charges
nothing, and reaches the caller as `InvalidArgument`. A configured
`anonymous_fallback_endpoint` skips the probe and the heal alike: no region
changes the client it pins, so a `301` met there surfaces as
`InvalidArgument` and nothing is rebuilt. The S3 endpoint must be a bare
`http` or `https` origin — scheme, host and port; one that embeds
credentials or carries a path, query or fragment is refused at startup with
`InvalidArgument` naming the key and the layer, never the value. GCS
needs none: the bucket is the address's authority and one public endpoint
serves every bucket; a GCS `anonymous_fallback_endpoint` is kept as scheme,
host, port and path only, and one that embeds credentials, carries a query
or a fragment, uses a scheme other than `http` or `https`, or names no host
is refused at startup with `InvalidArgument` naming the key and the layer,
never the value. Azure takes the account and container from the address
(`azure://account/container/` is the node a client is built for), assumes a
flat namespace, and derives the blob host from
`anonymous_fallback_endpoint_suffix`.

The fallback is bounded. At most `anonymous_fallback_max_backends`
anonymous clients stay resident (default 64; the least recently used is
evicted), and at most `anonymous_fallback_mints_per_minute` new ones are
built per sliding minute (default 120). A first touch beyond the budget
answers `ResourceExhausted` (`anonymous fallback mint budget exhausted;
retry later`), which is retryable, while an address whose client is resident
is still served; every build attempt counts, including one that fails, a
refusal answered from S3's region negative cache builds nothing and is not
charged, and concurrent first touches of one bucket build once. Every kind
refuses `0` for either bound at startup. Each build logs one `INFO` line at
the `ovstorage.fallback` target naming the scheme and the bucket's origin,
never the key.

**Cloud instance-metadata endpoints are refused before any connection is
opened, whatever the grant says and whatever an authorization rule allows.**
Any host in `169.254.0.0/16` or `fe80::/10`, `100.100.100.200`,
`168.63.129.16`, `fd00:ec2::254`, an IPv6 address embedding a refused IPv4
address, and the exact names `metadata.google.internal`, `metadata.goog`
and `metadata` — matched exactly, never by suffix — answer `PermissionDenied`
naming the origin only (`refusing to contact <origin>: it is a cloud
instance-metadata endpoint, and ovstorage never fetches from one on a
caller's behalf`). The refusal applies to the host the fallback derives from
an address, to a configured `anonymous_fallback_endpoint` at startup
(granted or not), and to every redirect destination the http plugin and the
redirect follower are handed, under every `redirect_policy`. A process that
can be pointed at such an endpoint on a caller's behalf hands the caller the
instance's role credentials — the server-side request forgery this surface
exists not to become. The predicate judges the host as written. A DNS name
that resolves to an instance-metadata address is caught only where a client
also checks what the name resolves to before it dials: the `http` plugin's
connections and anonymous fallback, and the Hugging Face plugin's direct
route. A request sent through a proxy
or the content cache is resolved there. An endpoint an operator
configures on an ordinary connection (`endpoint`, `blob_endpoint`,
`root_url`) that matches is honoured with one `WARN`, not refused.

**On the broker and the REST gateway an operator does not set the layer
key.** Those hosts carry the grant as two top-level keys beside
`redirect_credential_disclosure` — `anonymous_fallback_schemes = []`, a list
of `"s3"`, `"gs"` and `"azure"`, and `anonymous_http_fallback = "refuse"` —
and stamp `anonymous_fallback` onto the one layer of each granted scheme's
kind. The carrier is resolved against the routed graph — the layers `root`
reaches through `inner` and `children`, which is exactly the set the Stack
builder instantiates — so a backend reached only through a wrapper chain,
or one that is itself the root, carries the grant as well as a router child
does. A graph that sets the layer key by hand on an `s3`, `gcs`, `azure` or
`http` layer is **refused at startup** with `InvalidArgument`, even when
nothing is granted: on a cloud layer the refusal names the layer and both
top-level keys, and on an `http` layer it says the tier is not offered on
these hosts. Refusing beats silently overriding, for the reason the
disclosure key gives. The
grant is also refused when the graph declares no layer of a granted
scheme's kind (declare `[ovstorage.layers.gcs]` and add it to the router's
`children` first; a grant that sits inert is the failure an operator never
notices); when its only layers of that kind are declared but not reachable
from `root`, refused by name (`` `anonymous_fallback_schemes` grants `gs`,
but layer `gcs` of kind `gcs` is declared and not reachable from the
graph's root, so the grant would sit inert: add it to the router's
`children` (or make it the root, or a wrapper's `inner`) ``); and when
`root` reaches more than one. Only routed layers are counted, so a
declared-but-unrouted duplicate does not trip the two-layer refusal.
`anonymous_http_fallback = "allow"` parses and is refused at startup: the
http tier serves a direct library host only (see [Anonymous fallback for
`http` and `https`](#anonymous-fallback-for-http-and-https)), so on these
hosts an unrouted `http://` or `https://` address answers `NoRoute`. The
grant lives at the top level because it is a
property of the deployment rather than of any connection: a brokered fetch
runs from the broker's network position and reaches whatever that position
reaches, and only the operator of that position can say whether its
clients may point it at buckets it was not configured for. A bespoke
library host composing its own `StackConfig` sets the layer key directly,
as do the CLI and MCP hosts — for them the layer key is the setting.

A brokered client honours a scheme fallback root the broker advertises only
when its own `broker` layer table grants the scheme:

```toml
[ovstorage.layers.broker]
anonymous_fallback = ["s3"]
```

Without the local grant the advertised root is dropped at ingestion and the
address is `NoRoute` on the client, whatever the broker granted; with it,
the client forwards the address verbatim and the broker's own router and
backend do the rest. The ingested root is read-only on the client whatever
capability bits the wire asserted — every write, delete, copy, rename,
directory-mutation, metadata-patch and watch bit is false; list,
list_stream, recursive list, version listing and access check are kept —
and every mutation and `watch_directory` on an address it answers is
refused on the client, before any request reaches the broker, with the
same `Unsupported` message; the next action names the address's origin
(`add a connection for s3://public-bucket/ with credentials to modify it`),
because the client knows no scheme's node shape. A `copy` or `rename` is
refused when either end is fallback-routed. The client publishes no
fallback root of its own: the key is an admission filter, not a licence to
attempt anything from the client's position.

One layer per kind carries the grant. Two layers of one kind both
publishing `s3:///` publish one node twice: the router keeps the root it
aggregated earliest, logs the collision as an overlapping address root, and
the second grant is inert. The stamped hosts refuse such a graph outright;
a library host that composes one gets the log line and earliest-wins.

The fallback covers the canonical `s3://` / `gs://` / `azure://` spellings
only: no generated alias exists for a bucket without a connection, so its
ordinary cloud URL — `https://public-bucket.s3.amazonaws.com/key`, say —
is `NoRoute`, unless the `http` layer is granted the `https` fallback, which
fetches it as any other public URL. To refuse callers addressing a fallback-served prefix, use a
policy `deny` on that prefix; policy is evaluated before routing, so a deny
that no narrower allow matches prevents the fallback from being consulted.
The scheme root passes through the `alias` layer as `hidden` rather than
being dropped, and is not affected by the fallback grant.

**Authorization is deliberately untouched.** Policy sees the caller's
address before routing and is deny-all when absent, so a caller no rule
covers is denied before the fallback is consulted and can never cause an
outbound request. A grant on `s3://public-bucket/` covers that bucket and
nothing beside it — not a sibling bucket, not `s3:///` — and no grant is
ever generated for the fallback, exactly as none is for a generated alias.
The hidden scheme root is listed only to a principal whose rule covers the
bare scheme (`prefix = "s3://"`), and that rule grants nothing on any
bucket; a brokered client needs it to see the root at all. `root_info_for`
on an address the policy does not cover answers `NoRoute`, indistinguishable
from an address nothing routes — deliberately, so the error code never
reports what a grant could switch on. **A fallback grants routability, never
authority.**

### Anonymous fallback for `http` and `https`

An `http://` or `https://` address that no configured connection serves
answers `NoRoute` as well. A **direct library host** — one that embeds
ovstorage in its own process and fetches for itself, as an application such
as Kit does — can instead grant the `http` layer a fallback for either
scheme or both, with the same layer key and the same bounds as the cloud
kinds:

```toml
[ovstorage]
root = "router"

[ovstorage.layers.router]
kind = "router"
children = ["http"]

[ovstorage.layers.http]
kind = "http"
anonymous_fallback = ["http", "https"]
anonymous_fallback_max_backends = 64        # default; 1 to 1000000
anonymous_fallback_mints_per_minute = 120   # default; 1 to 1000000
```

An unrouted address on a granted scheme is then fetched **anonymously** and
**read-only** from the origin it names — its scheme, host and port. The
layer builds a credential-free client for that origin. With the connection default
(`redirect_policy = "any_origin"`), a fallback fetch follows redirects to any
origin for at most ten hops. No hop carries a credential held by ovstorage.
The client resolves relative `Location` values against the current URL.
A fragment-only `Location` retains the current query on the same origin.
The client never copies that query to another origin or sends a `Referer` header.
The client checks each hop's destination by host and, on a direct
fetch, by the addresses the host resolves to. It refuses a hop to a cloud
instance-metadata endpoint with `PermissionDenied`. Nothing configured on
the layer's connections is carried — no credential, no `default_headers`,
no `prefix`. The stack's product identity applies as it does to every connection. The grant
alone seeds no connection, and a fallback-served origin is never listed by `list_connections` or persisted.
There is no `anonymous_fallback_endpoint` on this kind, because the origin
an address names is the endpoint: any `anonymous_fallback*` key other than
the three above, or a grant naming a scheme other than `http` and `https`,
is refused at startup with `InvalidArgument`, and a connection request
carrying one is refused as on the cloud kinds.

The fallback accepts any query. At stack entry, ovstorage uppercases the hex
digits of percent escapes and decodes escapes for unreserved characters.
The client sends that canonical query to the named origin. Presigned S3 URLs,
GCS V4 signed URLs and Azure SAS URLs support this normalization. If a signer
requires the original query bytes, it must sign the spelling ovstorage sends.
For example, `%61` reaches the origin as `a`.

A fallback request with a query bypasses the host content cache, including
on redirect hops. HTTPS keeps the query inside TLS to the origin. A plain
HTTP request with a query also bypasses ambient proxies. Fallback requests
without a query use the usual cache and proxy settings.

If the signature refuses `HEAD` with 403 or the origin returns 405, `stat` requests one byte with `GET Range: bytes=0-0` and reads the object size from the total in the `206` response's `Content-Range`. The byte and metadata caches key entries on the full URL, so a re-signed URL has its own entry and is validated independently. The caches store the signed URL only under the cache root. Logs and errors omit the query.

The published roots are `http://anonymous-fallback.invalid/` and
`https://anonymous-fallback.invalid/`, `hidden` and marked like the cloud
scheme roots. The URL parser refuses an empty host on these two schemes, so
the root names a host under `.invalid`, which never resolves; an address on
that host itself is `InvalidArgument` (`an https:// address names no
origin`). The router consults the root only after every configured prefix
misses, so a connection always outranks the fallback for the prefix it
serves, and the rest of the same origin still takes the fallback.
`root_info_for` answers the placeholder root and builds nothing. Every
mutation and `watch_directory` on a fallback-served address answers
`Unsupported` (`this address is reached through the anonymous <scheme>://
fallback, which is read-only`, where `<scheme>` is the address's own `http`
or `https`) with a next action naming the origin a connection would be added
for (`add a connection for <scheme>://<host>[:<port>]/ with credentials to
modify it`), before anything is resolved or sent; an address only a
connection serves keeps its usual refusal.

Before any client is built, an address that carries userinfo is refused
with `InvalidArgument`, without echoing it, because the transport would
turn it into an `Authorization` header; and an origin that is a cloud
instance-metadata endpoint is refused with `PermissionDenied`, as described
above. When this process resolves the origin's name itself — a direct
fetch — the check also covers what the name resolves to: the client refuses
it with `PermissionDenied` (`refusing to contact <host>: the name resolves
to a cloud instance-metadata endpoint, ...`) when any address it resolves to
is one, and dials only the addresses it judged. A fetch through the content
cache or an ambient `HTTP_PROXY` is resolved by the proxy on its own side,
so on that route the host is judged as written only. Loopback and private
addresses are not refused: in a direct library host the process can
already reach them with any HTTP client, so routing the request through
ovstorage grants nothing new. A per-principal OAuth reference a broker stamps on a request is
removed, unread, from a fallback-served request, so no upstream credential
can attach to an origin nobody configured. The budget and its
`ResourceExhausted` answer, the resident bound and the first-touch `INFO`
line at the `ovstorage.fallback` target are the cloud kinds', counted per
origin.

**The broker and the REST gateway do not offer this tier in this release.**
On those hosts the caller is remote and the fetch runs from the deputy's
network position, which would make the deputy an anonymous proxy for its
callers to any origin it can reach. `anonymous_http_fallback = "allow"` is
therefore refused at startup there, and so is a hand-set
`anonymous_fallback` on their `http` layer. A brokered client cannot grant
`http` or `https` on its `broker` layer either. Authorization is untouched
here as on the cloud kinds: a fallback grants routability, never authority.

### Signed-in fallback for `omniverse`

`signed_in_fallback` is a Nucleus layer key. An omitted or empty grant
leaves it off. The broker and REST gateway accept an explicit grant in
their Nucleus layer table and pass it to the plugin. They do not add the
grant automatically. Reusing the example below on either host enables
fallback routing in that host's stack.

```toml
[ovstorage.layers.nucleus]
signed_in_fallback = ["omniverse"]
signed_in_fallback_max_sessions = 64       # default resident session limit
signed_in_fallback_mints_per_minute = 120  # default new build attempts per minute
```

The first read of an unconfigured server registers a hidden, read-only
connection and resumes a matching stored sign-in. If sign-in is needed,
`AuthRequired` carries the connection ID for the host's interactive
`authenticate_connection` flow. A refused, failed or cancelled sign-in
starts a 60-second backoff for reads. Adding an explicit connection for
the server takes over the route. See [Nucleus signed-in fallback](plugin-storage/plugin-nucleus.md#signed-in-fallback).

## Server auth kinds

The broker's `[listener.auth]` and REST gateway's `[server.auth]` select an auth
wrapper composed above the shared inner Stack. The block is fail-closed: it
must be `"anonymous"`, `kind = "builtin-auth"`, or the kind of a loaded plugin
wrapper whose descriptor declares `auth_capable = true`. A missing block, an
unknown kind, a backend or router kind, or a wrapper without that marker makes
the server refuse startup; naming an ordinary wrapper can never silently create
an unauthenticated listener.

For a plugin auth kind, the host passes `[listener.auth.config]` or
`[server.auth.config]` to the selected factory verbatim. The plugin owns that
schema. The auth wrapper consumes the request's `AUTH_CREDENTIAL`, enforces its
authorization contract, and on allow stamps the resolved `PRINCIPAL_ID` DOWN on
the request it delegates to the inner Stack. The principal must be non-empty
UTF-8. A host-owned opaque boundary below the wrapper strips `AUTH_CREDENTIAL`
from every delegation and fails the request closed when the wrapper delegates
without a stamped, valid principal. Raw bearer material therefore cannot reach
the storage graph, and a wrapper cannot silently admit an unattributed request.
For a streaming write, the broker supplies a pull-driven body;
the wrapper must complete authentication before it polls that body or delegates
the request so a denied caller cannot make the listener drain upload data. In
the broker, an allowed empty or sub-threshold upload is then delegated as
replayable bytes, while an over-threshold upload remains a bounded stream.
Backend-kind discovery uses the synchronous `list_kinds` authorization gate.
The host does not inject listener identity or trusted-proxy fields into
plugin config.

The built-in `authn_mode`, `jwt_*`, and `peer_dev_current_user` behavior belongs
only to `builtin-auth`. For the broker, host-owned `trusted_proxy` and
`trusted_peers` gate forwarded metadata before either auth form runs, and a
non-empty `trusted_peers` also restricts which TCP peers may connect at all,
whichever auth form or authn mode the listener runs; an empty list restricts
nobody. A plugin
may select the metadata allowlist with `forwarded_identity_header` (default
`x-forwarded-user`) and `forwarded_claim_headers` in its own config; the broker
preserves duplicate values and input order and passes those config fields to
the factory unchanged. The built-in layer supports its typed policy reload
operation. Plugin auth kinds do not: a server lifecycle reload reconstructs
the plugin layer from config instead of hot-reloading its policy in place.

## Environment overrides

Each host loads the env overlay under **its own prefix**, and the prefix
selects which host honors it. Nested keys use `__` as the separator:

| Host | Prefix | Example |
|---|---|---|
| CLI / MCP server / file-backed Python `Stack.from_config` / native C/C++ path loader | `OVSTORAGE__` | `OVSTORAGE__ROOT` → `ovstorage.root` |
| broker | `OVSTORAGE_BROKER__` | `OVSTORAGE_BROKER__OVSTORAGE__ROOT` → `ovstorage.root` |
| REST gateway | `OVSTORAGE_REST__` | `OVSTORAGE_REST__OVSTORAGE__ROOT` → `ovstorage.root` |

For the CLI, MCP server, file-backed Python `Stack.from_config`, and native
C/C++ `StackConfig::from_toml_path`, the `OVSTORAGE__` prefix maps directly
into the `[ovstorage]` table, so
`OVSTORAGE__LAYERS__BYTE_CACHE__MAX_OBJECT_BYTES` sets
`ovstorage.layers.byte_cache.max_object_bytes`. The broker and REST gateway
load their own top-level config (`[listener]` / `[server]`, auth, attribution)
and read the stack as a nested `ovstorage` field, so their prefixes carry the
extra `OVSTORAGE__` (i.e. `..._BROKER__OVSTORAGE__…`) to reach a stack key. A
bare `OVSTORAGE__…` variable is honored by the CLI, MCP, Python, and native
C/C++ path loaders. The servers ignore it.

Environment values override the file. This overlay applies when the CLI, MCP,
Python `Stack.from_config`, or native C/C++ path loader loads configuration from
a file. Python's `toml=` and native C/C++ `StackConfig::from_toml_str` parse an
in-memory document and intentionally skip the overlay.

For the shared `OVSTORAGE__` stack loader used by the CLI, MCP, Python, and
native C/C++ surfaces, prefix and key matching is ASCII case-insensitive and
key paths after the prefix must contain only ASCII characters. Values must be
valid Unicode (`UTF-8` at the C boundary). Variables that target different
fields under the same table coalesce, so a table-valued override and a nested
override can be used together. Do not define multiple spellings that
canonicalize to the same key; the later process-environment entry wins, and
that enumeration order is not a portable configuration mechanism. On the
native C/C++ loader, inferred integers are limited to the TOML signed 64-bit
range; larger decimal values remain strings.

## Config file locations

The CLI resolves its startup config in this order, stopping at the first
that applies:

1. `--no-config` — start from an empty stack, ignoring every file and env
   var below.
2. `--config <PATH>` — parse exactly this file (`--config` and
   `--no-config` are mutually exclusive).
3. `$OVSTORAGE_CONFIG` — parse the file this env var points at.
4. `./ovstorage.toml` (current directory).
5. `$XDG_CONFIG_HOME/ovstorage/ovstorage.toml`
   (default `~/.config/ovstorage/ovstorage.toml`).
6. None of the above found → the stack is empty.

The MCP server uses the same resolution without the CLI flags:
`$OVSTORAGE_CONFIG`, then the `./ovstorage.toml` → XDG search path, then
the empty stack. (Set `OVSTORAGE_MCP_NO_CONFIG` to force the empty stack.)
Python's `Stack.from_config(path=None)` uses the same MCP-style resolution:
`$OVSTORAGE_CONFIG`, then the default search path, then an empty stack.

Native C/C++ `StackConfig::from_default_path` mirrors the core library helper:
it tries `./ovstorage.toml`, then the XDG user config path, and returns no
config when neither exists. It does not inspect `$OVSTORAGE_CONFIG`; a native
host that supports that selection variable resolves it before calling the
explicit path loader.

## Portability: `ovstorage write-config`

`ovstorage write-config <PATH>` serializes your live stack as a
self-contained `[ovstorage]` document — every layer and every connection —
that runs verbatim under any host. Move the same file between the CLI, the
MCP server, and the REST gateway; each host layers only its own sections
(`[server]` or `[listener]`, each with its own `auth` block) on top of the
shared `[ovstorage]` stack.

`[ovstorage.content_cache]` is retained in the session and re-emitted as the
operator table, including for stacks without a redirect follower. The host
applies that table by stamping `content_cache_url` and
`content_cache_tls_verify` onto every cache-reading layer — each
`redirect_follower`, each `copy_rename_fallback`, and any other layer whose
kind declares the two cache fields — so the live graph spells the cache the
layer's way; `write-config` lifts those keys back out of
`[ovstorage.layers.<name>]` into the table, and the saved file reloads under
any host without tripping the "layer sets `content_cache_url` directly"
refusal. That is the concrete consequence of the flat keys being host-owned
output rather than an operator spelling. The one shape it refuses is a
hand-authored graph whose cache-reading layers disagree about the cache —
differing per-layer values, or only some of them carrying the keys — because
no single table can express it: `write-config` fails with `InvalidArgument`
naming the two layers, and the fix is to set `[ovstorage.content_cache]`
instead of per-layer keys.
