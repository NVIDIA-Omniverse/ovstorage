# Hugging Face Hub plugin (`huggingface`)

The `huggingface` plugin: a first-party `Backend` implementation
against the Hugging Face Hub. Lives in
`ovstorage-cloud/ovstorage-plugin-huggingface/` and compiles as a
cdylib loaded through the C ABI declared by `ovstorage-plugin`. The
plugin hand-rolls the Hub REST client against the async
`reqwest::Client`; its one vendor dependency is `hf-xet`, the Hub's own
Rust client for its Xet content store, which a Storage Bucket write,
and a repository write whose streamed body is longer than 10 MiB,
upload through. One
connection serves one repository (model, dataset, or space) or one
Storage Bucket; reads of LFS-backed repository files and of every
bucket file follow the Hub's signed CDN redirect in-process and stream
the bytes, reporting the canonical content identity. A repository
connection that carries a token and serves a branch also writes,
deletes, copies and renames: every mutation is one git commit on that
branch, made through the Hub's commit API, and a file the Hub
classifies as `lfs` is uploaded through the Hub's Git LFS batch API
before its commit (see "Writes are commits"); a streamed body longer
than 10 MiB is uploaded to the Xet content store as it is read and
committed the same way (see "Streamed repository writes"). A rename is one commit
that moves the file, and a copy of an LFS file is one commit that names
the object the Hub already holds. A Storage Bucket connection that
carries a token
writes and deletes too: a bucket write uploads the content to the Hub's
Xet content store through `hf-xet`, as bytes, from a local file or
chunk by chunk from a stream, and registers it with one NDJSON line on
the bucket's `batch` endpoint; a bucket delete is one line on the same
endpoint, a bucket copy is one `copyFile` line naming the source's
content hash, and a bucket rename is that copy followed by a delete
(see "Writes and deletes", "Streamed writes" and "Copy and rename"
under "Storage Buckets"). A Storage Bucket connection added with a
token also watches for changes over the Hub's live-follow stream; a
repository connection and an anonymous bucket connection do not (see
"Subscriptions and watch"). A repository connection answers `Unsupported`
to a `copy` whose source is a regular file, and an anonymous connection
never writes.

## Public surface

- **Schemes**: `hf://{models|datasets|spaces}/<namespace>/<name>/…` —
  the plural repository type is the address host, the repository id is
  the leading path, and an optional `?revision=<ref>` query pins any
  address to a git revision (branch, tag, or commit sha; refs with
  slashes such as `refs/pr/1` are percent-encoded on the wire, not in
  the address). `hf://buckets/<namespace>/<name>/…` names a Storage
  Bucket, which has no revisions and takes no address query at all (see
  "Storage Buckets"). Under an `alias` layer the connection also answers
  the Hub's own URL — `https://huggingface.co/<namespace>/<name>/…`
  with its `http://`, `www.` and `hf.co` twins, prefixed `datasets/`,
  `spaces/` or `buckets/` for those types — as generated spellings of
  that root (see "Generated URL spellings").
- **Descriptor**: `kind = "huggingface"`,
  `display_name = "Hugging Face Hub"`, `supports_runtime_add = true`,
  `supports_user_metadata = false` (the Hub stores no per-object user
  metadata, so a write carries none and the host's attribution stamp
  has nothing to ride on).
- **Config keys**:
  - `repo_id` (**required**; `namespace/name`).
  - `repo_type` (optional; `model` | `dataset` | `space` | `bucket`,
    default `model`; `bucket` serves a Storage Bucket).
  - `revision` (optional; a repository connection's default revision,
    default `main`; callers pin another per address with `?revision=`.
    A commit lands on this revision, so the connection writes only when
    it names a branch: a 40-hex commit sha or a `refs/…` name keeps a
    tokened connection on the read set. It does not apply to a bucket:
    a bucket connection accepts the key only when it is absent or
    carries the descriptor default `main`, any other value is refused
    with `InvalidArgument` at add time, and no bucket request carries
    it).
  - `read_only` (optional; a bool, or the text `true`/`false` a TOML
    host or an interactive `connect` hands over; unset by default).
    Keeps a tokened connection — repository or Storage Bucket — on the
    read set whatever its token can do: the root advertises no write
    bit, and `write`, `write_stream`, `delete`, `copy` and `rename`
    answer `Unsupported` before any request, with a next action naming
    the key. It changes nothing on an anonymous
    connection, which never writes.
  - `endpoint` (optional; default `https://huggingface.co`. Non-default
    values are restricted to loopback hosts — the hermetic-test seam —
    and an endpoint carrying a query or credentials is refused with
    `InvalidArgument`; the token is the only credential channel. There is
    no supported enterprise-endpoint override.)
- **Credential keys**: `token` — a single static access token
  (`hf_…`). A read-scoped token serves every read; `write`,
  `write_stream`, `delete`, `copy` and `rename`
  need a token with write access to the repository or bucket, and the
  scope is not probed (see "Token scope" under "Writes are commits"). The
  field's descriptor default is the suggested literal string `${HF_TOKEN}`.
  The Rust host does not inject descriptor defaults into connections.
  Explicitly configure `credentials = { token = "${HF_TOKEN}" }` to expand
  it when constructing the connection request; see
  [environment references](README.md#environment-references-and-descriptor-defaults).
  The plugin itself never reads the environment. An empty bundle connects
  anonymously, which serves public repositories and public buckets and
  never writes.

## Auth

The token is a static bearer: it is validated once at add time with a
single `GET /api/whoami-v2`, judged leniently — only a definitive 401
rejects the credential (the connection parks `AwaitingAuth` with the
attempt recorded; adding a connection never blocks host startup).
403, 429, 5xx, and transport failures pass verification and surface
per operation at data time; the lenient pass logs `error.code` and, for
a transport failure, `error.message` at debug, so a rejected
certificate on the endpoint is distinguishable from a network blip that
looks identical from the outside. Verification proves the token is
live, not what it may write: the write bits are advertised from the
configuration alone, and a token without write access to the
repository or bucket is refused by the Hub at write time (see "Token
scope").
There is no interactive flow and no refresh: `authenticate_connection`
answers `Unsupported` (so `reauth` is not a route back), and rotation
goes through `update_connection_credentials` — the proven token is
installed onto the live cell the backend reads per request, and the
root's capability bits do not change. Shape changes (anonymous →
tokened or back) are refused with remove-and-re-add guidance. A bucket
watch's stream is authorized when it is opened, so when a token is
installed the plugin closes the stream opened under the previous one,
hands on nothing further that it read from it, and reopens it under the
new one; the watches stay open (see "Credentials and availability" under
"Subscriptions and watch").

## Address handling and version pins

The caller-facing root is `hf://{plural}/{repo_id}/`, fixed at connect
time (snapshot-only roots, no dynamic-root stream). Two connections to
the same repository collide with `RouteConflict` — alternate revisions
ride as address pins on one connection, never as extra connections.
On the canonical `hf://` form `?revision=` is the only recognized
address modifier; any other query key — and an empty pin value — is
refused with `InvalidArgument` rather than silently dropped. A generated
`https://` spelling, by contrast, declines a key outside the shared
carried-query allowlist before the plugin sees the address (see
"Generated URL spellings"). A revision names a whole tree snapshot, so a pinned-prefix `list` emits pinned child addresses —
an unpinned child would silently resolve back to head. The child's
`address` carries the caller's pin as typed (a ref such as `main` is only
as stable as the ref); `ObjectInfo.versioned_address`, when populated, is
the immutable `?revision=<commit sha>` form. A bucket connection has no
pins at all: every query key on a bucket address is refused (see
"Storage Buckets").

A name is the UTF-8 text the Hub lists, and the plugin passes it byte for
byte: it applies no Unicode normalization, so a composed (NFC) and a
decomposed (NFD) spelling of one name are two keys, and each is reached
only through its own address. A listed address percent-escapes a space,
`"`, `<`, `>`, a backtick, `#`, `?`, `^`, `{`, `}`, `%`, `\`, control characters
and every byte of a non-ASCII character, in upper-case hex, and leaves the
rest of the name as it is. The request path the plugin sends escapes each
segment further, so that an apostrophe, `+`, `(` and `)` travel as `%27`,
`%2B`, `%28` and `%29`; the two spellings name the same key. In an address
typed by hand a `?` or a `#` that belongs to the name has to be written
`%3F` or `%23`, and a `%` as `%25`: left raw, a `?` starts the query and a
`#` the fragment. A listing omits, with a warning, an entry whose name
cannot be spelled as an address under the connection's root.

The Hub was observed, in November 2026, to do the same on a dataset and
on a Storage Bucket: it listed a name in the form it was uploaded in,
composed or decomposed, did not find the other spelling of a name
uploaded decomposed, and listed files in byte order of the UTF-8 key.

A pin is a read modifier. `write` and `delete` on an address carrying
`?revision=` are refused with `InvalidArgument` before any request: a
commit lands on the connection's configured `revision`, and a pinned
address would silently name a different one. Because one repository is
one connection, committing onto another branch means configuring that
connection's `revision` to name it. `rename` refuses a pin on either
address and `copy` refuses one on its destination the same way. A
`copy` source may carry a pin: the source is read at that revision and
committed onto the connection's branch, which is how a file is restored
from an earlier commit (see "Copy and rename on a repository").

## Storage Buckets

A Storage Bucket is the Hub's flat, unversioned object store, served
beside its git repositories. `repo_type = "bucket"` selects one,
`repo_id` is its `<namespace>/<name>`, and the connection roots at
`hf://buckets/<namespace>/<name>/`:

```toml
[[ovstorage.connections]]
backend_kind = "huggingface"
display_name = "demo-bucket"
config = { repo_id = "acme/demo", repo_type = "bucket" }
credentials = { token = "${HF_TOKEN}" }
```

With a token that connection advertises `write`, `write_stream`,
`delete`, `copy` and `rename` beside the list bits (see "Writes and
deletes" below); add `read_only = true` to
the `config` table to keep it on the read set whatever the token can
do, and leave the token out to read public buckets anonymously. A
tokened bucket's read set is listing and watching, `read_only` or not;
an anonymous bucket's is listing (see "Subscriptions and watch").

A bucket keeps no commit history, so nothing revision-shaped applies to
it. The `revision` config key is accepted only when it is absent or
carries the descriptor default `main` (hosts pre-fill descriptor
defaults); any other value is refused with `InvalidArgument` when the
connection is added. A bucket address takes no query at all —
`?revision=`, a carried selector such as `?versionId=`, or any other key
is refused with `InvalidArgument` before any request, so a pin is never
silently dropped. `list_versions` and `get_latest_version` answer
`Unsupported` before any request, and `version` and `versioned_address`
are `None` on every bucket object.

Bucket directories are key prefixes the Hub's tree collapses, not nodes:
a prefix reported by `stat` or by a one-level listing is
`ObjectKind::DirectoryInferred`, a recursive listing reports each prefix
once as the host's listing fold infers it from the byte-sorted pages, and
the bucket root is the one real `Directory`. A key `x` and keys under
`x/` can both be present, so `stat` of `x` reports the file and `stat` of
`x/` reports the prefix; a file is never reported under a slash-terminated
address. The Hub's bucket tree is recursive unless told otherwise, so
every listing request spells `recursive=<true|false>` explicitly and asks
for `sort=path`, the lexicographic order a flat listing promises. The tree
path is a raw key prefix rather than a directory (`tree/pap` also lists
`papers/…`), so the plugin spells a directory with an encoded trailing
slash, `tree/{path}%2F`, which the Hub anchors to the directory boundary.

| Layer slot | Hub endpoint |
|---|---|
| `stat` (bucket root) | `GET /api/buckets/{namespace}/{name}` — a `Directory` whose `mtime` is the bucket's `updatedAt`, carrying `hf.bucket.size` and `hf.bucket.total-files` as system metadata. |
| `stat` (path) | A slash-less path: `POST /api/buckets/{namespace}/{name}/paths-info` with `{"paths": [path]}`. It names files only and answers a missing path with `200` and an empty array; on an empty answer one `GET /api/buckets/{namespace}/{name}/tree/{path}%2F?recursive=true&limit=1` tells a directory prefix (a page whose entry lies under `{path}/`, reported `DirectoryInferred`) from a missing path (an empty page, `NotFound`). A slash-terminated path names the prefix and sends that tree probe alone: `DirectoryInferred` when a key lies under it, `NotFound` otherwise, whether or not a file of the same name exists. |
| `list` / `list_stream` | `GET /api/buckets/{namespace}/{name}/tree[/{path}]?recursive=<true\|false>&sort=path`, with `Link: rel="next"` pagination followed in-backend, same-origin only. The Hub reads the path segment as a raw key prefix and redirects a literal trailing slash away, so a directory is spelled `tree/{path}%2F`, the encoded slash anchoring the page to the keys under it. |
| `read` | `GET /buckets/{namespace}/{name}/resolve/{path}` — a `302` onto the Xet bridge CDN carrying `x-linked-etag`, `x-linked-size` and `x-xet-hash`, followed in-process off-origin without the bearer exactly like a repository LFS read; the identity is `x-xet-hash` (the quoted `x-linked-etag` carries the same hash and stands in only when the explicit header is absent), `if_match` settles against it before the CDN hop, and the CDN serves ranges (`206`). |
| `list_versions`, `get_latest_version` | No request: `Unsupported`. |
| `write`, `write_stream` | `GET /api/buckets/{namespace}/{name}/xet-write-token` with the bearer answers `{casUrl, exp, accessToken}`, a short-lived token for the Hub's Xet content store (cached per connection; see "Writes and deletes"); the content is uploaded to the store by the `hf-xet` client, which presents that token to `casUrl`, chunk by chunk when the body is a stream; then `POST /api/buckets/{namespace}/{name}/batch` (`Content-Type: application/x-ndjson`) with one `{"type":"addFile","path":"<path>","xetHash":"<hash>","mtime":<epoch ms>}` line binds the path to the content; then the served check, one `GET {casUrl}/v1/reconstructions/{hash}` with the store's token and `Range: bytes=0-0`, sent direct to the store and followed, on a `404`, by one ask of the same route for a segment that is no hash (content the store does not hold is uploaded and bound again, at most twice, for bytes and a local file, and otherwise the path is deleted and the write answered `Transient`; see "A write whose content the Hub lists and does not serve"); then `POST …/paths-info` with `{"paths": [path]}` reads the entry the result reports (a read-back that fails, answers empty or shows another hash at the path after the batch landed is replaced by the committed facts, never reported as a write failure). `IfDestExists::Fail` and `MatchEtag`, a non-empty `user_metadata`, and an anonymous or `read_only` connection → `Unsupported` before any request and before a stream is pulled; a tokened connection whose token the lifecycle has not activated → `AuthRequired` before any request. |
| `delete` | `POST …/paths-info` with `{"paths": [path]}` first. It names files only, so on an empty answer one `GET …/tree/{path}%2F?recursive=true&limit=1` (the probe `stat` runs) tells a directory prefix — an entry under `{path}/`, refused `InvalidArgument` — from a missing path, which ends here with `Ok(())`. Otherwise `POST …/batch` with one `{"type":"deleteFile","path":"<path>"}` line. `if_match`, and an anonymous or `read_only` connection → `Unsupported` before any request; a tokened connection whose token the lifecycle has not activated → `AuthRequired` before any request. |
| `copy` | `POST …/paths-info` with `{"paths": [source]}` reads the source's `xetHash` (on an empty answer the tree probe tells a directory prefix, `InvalidArgument`, from a missing source, `NotFound`); `if_source` is compared with that hash (`PreconditionFailed`); then `POST …/batch` with one `{"type":"copyFile","path":"<destination>","xetHash":"<hash>","mtime":<epoch ms>,"sourceRepoType":"bucket","sourceRepoId":"<namespace>/<name>"}` line; then `POST …/paths-info` for the destination. A line the Hub refuses with `Failed to duplicate file from source repository: file not found in source repo` is settled by a second lookup of the source: `NotFound` when the source is gone, `Transient` otherwise. A batch answered as a success with no operation counted as succeeded completes only when that read-back shows the destination carrying the copied hash, and is `Internal` otherwise. No write token and no request to the content store. The same path at both ends → `Conflict`; `if_dest` other than `Overwrite`, another connection at either end, and an anonymous or `read_only` connection → `Unsupported`; all before any request. |
| `rename` | The source lookup of `copy`, then two `POST …/batch` requests: one `copyFile` line for the destination and, once the destination is confirmed bound to the copied hash, one `{"type":"deleteFile","path":"<source>"}` line. Each batch is confirmed by its answer's `succeeded` count; an answer accepted with no operation counted as succeeded is settled by one `POST …/paths-info`: for the destination after the copy batch (the copied hash there confirms the copy; anything else → `Internal`, with no delete sent), and for the source after the delete batch (no file there confirms the delete). A copy line the Hub refuses because it does not find the content in the bucket is settled as for `copy`, with no delete sent. `if_source`, `if_dest` other than `Overwrite`, another connection, and an anonymous or `read_only` connection → `Unsupported`; the same path at both ends → `Conflict`; all before any request. A delete that is not confirmed after the copy landed (a failed batch, a lost answer, or an uncounted answer whose lookup lists the source or fails) → `CommitAmbiguous`: the destination holds the object and whether the source was deleted is unknown. |
| `watch_directory` | `GET /api/buckets/{namespace}/{name}/events` with `Accept: text/event-stream`, the Hub's live-follow stream, reopened with `?cursor=` after a reconnect while the cursor is inside the Hub's window. One stream serves every watch on the connection. `GET /api/buckets/{namespace}/{name}` is sent only when the events route answers `404` or `410`, to tell a missing bucket from a route the Hub is not serving. An anonymous connection → `Unsupported` before any request (see "Subscriptions and watch"). |
| `write_redirect`, `create_directory`, `delete_directory`, `update_metadata` | No request: `Unsupported` (the trait defaults; the matching bits are false). |

A bucket file's etag is its Xet content hash — the value `stat` reports
and the value the `resolve` `302` carries, so a `stat → read
if_match=etag` round trip holds. It is declared `Strong` because it is a
content address (equal hashes prove equal bytes), but it is not a
SHA-256 of the object, so the plugin publishes no checksum for a bucket
object and republishes the hash as `hf.xet-hash` system metadata
instead. System metadata also carries `hf.uploaded-at` and exposes the
bucket MIME type under both `content-type` and `hf.content-type`.
A file's `mtime` is the entry's `mtime`, falling back to its
`uploadedAt`; a directory prefix entry carries only its `uploadedAt`, the
latest upload beneath it, as its `mtime`.

The Hub answers an anonymous request for a bucket it will not show — a
private bucket, or no such bucket — with `401`, where a repository gets
`404`. On an anonymous connection the plugin maps that `401` to
`NotFound` with the supply-a-token hint: there is no credential to
re-verify, so it is not a drivable auth flow. A tokened connection's
`401` stays `AuthRequired`. A missing file under a public bucket answers
`404` → `NotFound`, and a missing prefix lists empty.

### Writes and deletes

A bucket connection that carries a token and is not configured
`read_only` implements `write`, `write_stream`, `delete`, `copy` and
`rename`, and its root advertises `supports_write`,
`supports_write_stream`, `supports_delete`, `supports_copy`,
`supports_server_side_copy`, `supports_rename` and `writes_are_atomic`
beside the two list bits (see "Capability bits"). A bucket has no
commits: the Hub
keeps a bucket file's content in its Xet content-addressed store, and a
bucket write is the content reaching that store followed by one batch
request that binds the path to the content's hash. The plugin speaks
the store's protocol through `hf-xet`, the Hub's own Rust client,
rather than hand-rolling it, and speaks the Hub's bucket API itself.

A write runs these steps, whichever slot delivers it and whatever its
body; each refusal in steps 1 to 4, and the empty-cell refusal in step
5, happens before any request and before a streamed body is pulled,
and the `casUrl` refusal in step 5 follows the one token request and precedes
any request to the store. On `write_stream` the layer judges the
connection gate of step 3 first, so there an anonymous or `read_only`
connection answers `Unsupported` whatever the address and the options
are:

1. The address is parsed with the bucket rules — a bucket address
   carries no query, so any key is `InvalidArgument` as on every bucket
   operation — and the bucket root or a directory address (trailing
   slash) is `InvalidArgument`, as on a repository.
2. A non-empty `user_metadata` map → `Unsupported`: the Hub keeps no
   per-object user metadata for a bucket either. `WriteOptions::message`
   is dropped — a bucket batch line has no annotation slot — and the
   code says so in a comment (see "Messages").
3. The connection gate: an anonymous connection → `Unsupported`
   from the layer, with the next action `add the connection with a
   write-scoped token to modify the Storage Bucket` (see "What is
   refused before the wire"); a `read_only` connection →
   `Unsupported` with the message `this huggingface connection is
   configured read_only` and the next action `remove read_only from
   the connection config to write with its token`, the same refusal a
   repository gets. The revision, commit-sha and `refs/` rules do not
   apply: no bucket request carries a revision.
4. `IfDestExists::Fail` or `MatchEtag` → `Unsupported` with the message
   `Hugging Face Storage Buckets take no write precondition`. The bucket
   batch API carries no
   validator, so the plugin can neither check-and-set nor
   refuse-if-present on the Hub's side, and it does not emulate one
   with a `paths-info` look first — a look-then-write is not a
   precondition (see "Conditional writes"). The matching bits
   (`supports_no_overwrite_write`,
   `supports_if_match_write`, `supports_if_match_delete`) are false, so
   a host that honours the bits never reaches this refusal.
   `Body::Bytes`, `Body::LocalFile` and `Body::Stream` are accepted. A
   local file is read here for its size and modification time only
   (`hf-xet` reads its bytes), and one the plugin cannot read is
   `InvalidArgument`. A stream is not touched here: its first chunk is
   pulled in step 6, and `WriteOptions::size_hint` is not consulted.
5. The write token. The connection's live bearer is taken first: a
   tokened connection whose live token cell is empty — parked at add
   time, before verification installed the token — answers
   `AuthRequired` with the message `this huggingface connection holds
   no live token to authorise a Storage Bucket mutation with`, still
   before any request. Then `GET
   /api/buckets/{namespace}/{name}/xet-write-token` with that bearer,
   sent direct as write-class traffic (never through a content cache),
   answers `{casUrl, exp, accessToken}`: the store's URL, the token's
   expiry as integer unix seconds, and the token the store accepts. A
   non-`2xx` maps through the table under "Error mapping"; an answer
   of any other shape is `Internal`, named by class only. `casUrl` must
   be an absolute URL that carries no userinfo and is `https`, or
   `http` to a loopback host when the configured endpoint is itself
   cleartext loopback — the hermetic-test seam, the rule a Git LFS
   write applies to the hrefs the Hub hands it — so with the
   production `https` endpoint only an `https` store is used; any
   other URL — `file://`, a cleartext `http` URL to a link-local,
   internal or (on that endpoint) loopback host, or one with
   credentials in it — is `PermissionDenied` before any request reaches
   it, with a message naming the rule and never the URL, and one
   trailing slash is stripped. The token is cached on the connection:
   one fetch at a time (a second write that needs it waits for the
   fetch in flight rather than making its own), reused while more than
   60 seconds remain before `exp`, dropped before a fetch replaces it
   (so a failed fetch leaves nothing stale), discarded when
   `update_connection_credentials` installs a different bearer, so a
   token minted under a replaced bearer is never reused, and discarded
   when an upload under it fails as `Transient`, `PermissionDenied` or
   `Internal` — the classes a store's refusal of the token can arrive
   in — so the next write fetches a fresh one; only the token that
   upload used is discarded, never one another write fetched since. A
   refused `casUrl` is not cached either; the next write fetches again.
6. The upload. The connection's `hf-xet` session, built on first use,
   opens an upload commit against `casUrl` under the write token, with
   the write-token URL and the Hub bearer as its refresh route. The
   content is handed over as bytes, as the local file's path, or, for
   a stream, chunk by chunk as the client takes it (see "Streamed
   writes"), with
   the store's SHA-256 policy set to skip — a bucket file's identity is
   its Xet hash, and the Hub asks for no SHA-256 on a bucket upload.
   The client chunks and hashes the content, uploads the chunks it
   cannot deduplicate against the store, and commits the shard that
   describes the file; the commit report's entry for the upload
   carries the file's Xet hash (when the report names no entry for it,
   the hash the ingestion step reported for the same file stands, and
   a debug event says so). For a stream the hash and the size are the
   ones the client reports when the stream ends; the commit report
   repeats them. Every handle the client hands out is
   released as soon as the commit is done, which is what frees the
   staged shard on disk (see below). The client's HTTPS connections
   use the `ring` TLS provider, which the plugin installs once per
   process and accepts as already installed when the host has one.
   `hf-xet` builds its HTTP client itself and takes no trust roots
   from the plugin, so the store's certificate is checked by the
   platform's certificate verifier (on Linux, the system certificate
   store, `SSL_CERT_FILE` and `SSL_CERT_DIR` included) and not against
   the bundled WebPKI roots the plugin's own Hub requests also trust:
   on a host with no system certificate store, reads and Hub requests
   work and the upload fails as a network failure. A
   client error maps by its class, each with a fixed sentence: a
   network failure, a timeout or a storage-side failure is
   `Transient`; a storage-side refusal of the write token, and a
   refusal of the Hub bearer on `hf-xet`'s own refresh route, arrive
   from `hf-xet` as network-class failures and are `Transient`; an
   upload that fails as `Transient`, `PermissionDenied` or `Internal`
   also drops the cached write token (step 5);
   `PermissionDenied` covers a presigned-URL expiry and a
   credential-helper failure (`XetError::Authentication`); a rate
   limit is `ResourceExhausted`; a local I/O failure while the client
   reads a `Body::LocalFile` is `InvalidArgument`, with the local-file
   sentence and the I/O error kind, when the plugin cannot open the
   file and read its first byte either — a file removed or made
   unreadable after step 4, or a directory; any other local I/O
   failure — a staging directory or shard cache the client cannot
   write, a full disk — is `Internal`, since the client reports local
   I/O as text with neither an error kind nor a path; a cancellation
   the client reports is `Cancelled`; everything else, the session
   failing to build included, is `Internal`. The client's own text,
   which can carry URLs and the token, is never echoed and never put
   in a plugin log event (see "Threat model").
7. The batch. `POST /api/buckets/{namespace}/{name}/batch` with
   `Content-Type: application/x-ndjson` and one line,
   `{"type":"addFile","path":"<path>","xetHash":"<hash>","mtime":<ms>}`,
   sent direct as write-class traffic. `mtime` is an integer of
   milliseconds since the epoch — the local file's modification time
   for a `Body::LocalFile`, the time the write began for `Body::Bytes`
   and `Body::Stream` — the
   unit the Hub's own client sends; the line carries no `contentType`,
   so the plugin sets none. The Hub answers `200` or `422`, both with
   `{success, processed, succeeded, failed: [{path, error}]}`, where
   `error` is free text with no code. A `failed` entry for the written
   path whose `error` begins `Invalid file path:` → `InvalidArgument`;
   one whose `error` is `File not found in Xet storage` → `Transient`
   (see "A write whose content the Hub does not find" below); any
   other `failed` entry for the written path → `Internal`; each with a
   fixed sentence, and the entry's `error` text is never echoed in an
   error. Every `failed` entry an answer lists is logged (see "What a
   failed batch line logs" below). `success ==
   false` without such an entry, or a `422` without one →
   `Internal`; a `2xx` whose body arrives and is not that shape →
   `Internal`; a `422` whose body cannot be read or decoded → the table's
   `InvalidArgument` for a `422`; any other status maps through the
   table under "Error mapping", a `3xx` included — the API client
   follows no redirect, so a batch body is never re-posted, and a `3xx`
   is the renamed-or-moved `NotFound` with the update-`repo_id` hint.
   A transport failure after the line left — a timeout, a reset, a
   dropped connection, before the answer or part-way through a `2xx`
   answer's body — is reported as the `Transient` transport error it
   is, with no reconciliation: unlike a repository commit, the line
   is idempotent (an `addFile` of the same hash at the same path binds
   the same content), so a retry layer that replays a `Body::Bytes`
   write lands the same object once. A streamed body is consumed by
   the first attempt and is not replayed.
8. The served check. The write asks the Xet store whether it holds
   what the batch bound: one `GET
   {casUrl}/v1/reconstructions/{xetHash}` with the store's write token
   as its bearer and `Range: bytes=0-0`, so the answer describes the
   first byte alone whatever the object's size. It is sent direct to
   the store, as the upload is, so a content cache never answers for
   it. A `2xx` ends the check, and so does the `416` the store gives
   the first byte of an empty object it holds. A `404` is followed by one
   ask of the same route for a segment that is no hash (`GET
   {casUrl}/v1/reconstructions/zz`), which a store that serves the
   route refuses with `400`. The `404` and that `400` together are
   the store not holding the content, and the object is unserved. The check
   exists because the Hub was seen to accept an `addFile` line for
   content it then did not serve; what it finds, and what the write
   does then, is described under "A write whose content the Hub lists
   and does not serve" below. It costs a write whose content is
   served one request, whose answer was about 1.1 KB.
9. The result. `POST …/paths-info` with `{"paths": [path]}` reads the
   entry as the batch left it, and the result reports that entry when
   its `xetHash` is the hash the batch bound: the `xetHash` is the
   `Strong` etag and `hf.xet-hash`, beside the size, `mtime`,
   `hf.uploaded-at` and `hf.content-type`; `version` and
   `versioned_address` are `None`, as on every bucket object. The
   batch has landed by then, so the read-back cannot fail the write:
   when the Hub refuses it, answers it empty, or shows another hash at
   the path — another writer landed in between — the failure is
   logged at debug and the result is built from the committed facts,
   as the repository path does: the Xet hash as a `Strong` etag and as
   `hf.xet-hash`, `ObjectKind::File`, the size (for a stream, the byte
   count the client reported) and the `mtime` the batch line carried,
   no checksum and no version. The result
   therefore never reports another writer's content as this write's.

Cancellation is honoured at these points. The refusals and the token
fetch run raced against the caller's token, so a cancellation there
answers `Cancelled` and the bucket is unchanged (a token `GET`
abandoned mid-flight changes nothing); the token is checked again
immediately before the upload begins and immediately before the batch
is posted, answering `Cancelled` with the message `cancelled before
the upload` or `cancelled before the batch was sent`. A streamed
upload honours it throughout, up to its commit: while it waits for the
next chunk, while the client is taking a chunk, and while the client
ends the stream, answering `Cancelled` with the message `cancelled
during the streamed upload`. The client's stream is aborted, nothing
is committed and no batch is posted. This does not wait for the store:
a cancellation that arrives while the client is blocked on a store
that has stopped answering ends the write at once. Two things outlast
it. A source that is blocked producing its next chunk is released only
when it returns. And the client finishes in the background the xorb
uploads it had begun or had already cut (see "Streamed writes"); xorbs
the store has received stay there unreferenced. The commit to the
store, and an upload of bytes or a local file, is not interrupted once
in flight, and neither is a batch `POST` that has been sent: each is
settled and its outcome reported, mirroring the repository rule that
cancellation stops at the send. After an accepted batch a cancellation
ends only the first served check: the write has landed and is reported
`Ok` without a verdict. Once that check has found the content
unserved, a repeat of the upload and the batch, the checks that
follow, and the removal of an object the Hub does not serve run to
their end whatever the caller's token says, so a cancellation never
leaves behind an object the check had found unserved. The check
has its own deadline of five seconds, the fetch of a token included. Against a store that accepts a request
and never answers, that settlement is bounded by `hf-xet`'s own read
timeout and retry count (300 seconds and five retries by default, so
six attempts), not by the caller's token. A write cancelled between the commit and the batch leaves
content in the store that no path names, and the bucket unchanged.

**A write whose content the Hub does not find.** The Hub can answer
an `addFile` line `422` with the line under `failed` and the `error`
`File not found in Xet storage`, although the upload before it
succeeded. Nothing was bound, and the bucket is as it was. What
follows is the Hub's behaviour as observed against the live service,
not a rule Hugging Face documents. The line was refused this way when
the bucket's last object holding the same bytes was deleted after the
upload and before the line arrived: a write is two steps, the upload
and then the batch, and another writer's delete of the last other
object with the same bytes can land between them. Once refused, the
same line was refused again for as long as it was re-posted (35
seconds), and was accepted after the content was uploaded again. The
Hub sends the same `error` for content that was never uploaded at all,
so the text does not by itself say which of the two happened.

The plugin answers `Transient`, with the message `Hugging Face did not
find the uploaded content in its Xet store and did not bind this path;
repeating the write uploads it again`.
Repeating the whole write is safe: a bucket write takes no
precondition, and the line binds one content hash to one path however
many times it is sent. The plugin makes one attempt, like every other
request it sends; the host `retry` layer repeats a `Body::Bytes` write
within its attempt budget and with its backoff, and a caller that
cancels is answered `Cancelled` before the next attempt sends anything.
A `Body::LocalFile` or `Body::Stream` write is not replayed by that
layer, so its caller sees `Transient` and repeats the write itself. A
repeat can lose the same race again, which is why it is bounded. A
write that is still refused this way after several repeats, with no
other writer deleting the same bytes, is not that race: the uploads are
not reaching the store this bucket reads, and repeating further does
not help.

Only that exact `error` is read this way. Any other text, a longer
text that begins the same included, stays `Internal` and is not
repeated. A `deleteFile` line listed as failed stays `Internal`
whatever its `error`, and a `copyFile` line is read for one text of its
own (see "A copy whose content the Hub does not find" under "Copy and
rename").

In the runs made, the refusal appeared only where the same bytes were
written and deleted in the same bucket at the same time with no other
object in the bucket holding them. Runs of 100 to 200 writes of
distinct content, of content a lasting object also held, and of the
same content with no concurrent delete saw none.

**A write whose content the Hub lists and does not serve.** The Hub
can accept an `addFile` line and then not serve the content it bound.
The object is listed by paths-info and the tree with its hash, `stat`
reports it, and `resolve` answers its usual `302`; the address that
`302` names answers `404` with an empty body, so a read is `NotFound`,
and a `copyFile` line naming the hash is refused. What follows is the
Hub's behaviour as observed against the live service, not a rule
Hugging Face documents. It was produced by posting the line while the
Hub was deleting the bucket's last other object holding the same
bytes, the delete a few milliseconds ahead: the same race as the
refused line above, a moment later. An object left this way was
unserved from the first probe after the batch answer and stayed so for
as long as it was watched (52 minutes); an object that was served
after the same race stayed served. Uploading the same bytes again, to
the same path or to any other path of the bucket, made it served, and
one repeat was enough each time. Posting the `addFile` line again
without an upload was refused and cured nothing.

No answer of the Hub to the write shows this: the batch answer,
paths-info and `resolve` are the same for a served object. The Xet
store shows it. `GET {casUrl}/v1/reconstructions/{hash}` under the
bucket's write token answered `404` for every object found in this
state and `200` for every served one, from the first ask after the
batch answer, and did not change its answer without a new upload. So
step 8 asks the store for the hash of every object a write binds. A
read of the content is not used as the witness: the address `resolve`
redirects to was seen to go on answering `206` for content the store
had dropped, for at least 150 seconds, when the same bytes had been
read shortly before, and so to pass an object no later read was
served. The rule:

- **Served** is the store answering `2xx`, or the `416` it gives the
  first byte of an empty object it holds. The write goes on to step 9
  and nothing is logged.
- **Unserved** is the store answering `404` for the hash and then
  `400` for a segment that is no hash, asked on the same route under
  the same token. The second ask tells the route's answer for a file
  it does not hold from an answer for the route itself: the live
  store answers a malformed hash `400` on this route and a path it
  does not serve `404`, as a gateway in front of it may, and the
  client library reads a `404` on the newer version of this route as
  "not available". Without it, a store that stopped serving the route
  would have every write upload three times and delete a healthy
  object. One confirmed `404` is the verdict: the store was not seen
  to answer `404` for content it held or to change a `404` without an
  upload, and nothing is removed on one answer alone (see below). The store also answers `404` for a
  hash no path of the bucket holds, so an object another writer
  deleted or replaced between the batch and the check, when no other
  path held its bytes, is unserved too.
- **Everything else leaves the write as landed.** The store answering
  `401` or `403` (it refuses the token), `429`, a `5xx` or any other
  status; a `404` the route's ask does not confirm (any answer to it
  but `400`, or none); the request failing; the check, a token fetch
  included, going unanswered for five seconds; a token that cannot be
  fetched; and a cancellation during the first check. The batch was accepted, and a check that could not be made
  is no evidence against it, so the write goes on to step 9 and a
  `debug` event records where the check stopped (`served.stage`:
  `store`, `grant` or `cancelled`; `served.status`, `0` when no
  answer came). An unconfirmed `404` is a `warn` event with
  `served.stage` `route`, since a store that goes on answering so
  checks nothing. A write is therefore never failed by its first
  check without the store's confirmed `404`, and a write whose first
  check gives no verdict is `Ok` with its readability unverified: an
  unserved object is missed when the check itself could not be made.
  The check after a repeat is the exception, described below.

The check asks with the write token the write's upload began under. A
token that has expired by then, which an upload longer than the
token's life leaves behind, is replaced by the connection's cached one
or a newly fetched one, at the cost of one token `GET`.

When the object is unserved:

- `Body::Bytes` and `Body::LocalFile` are uploaded and bound again in
  place, as steps 6 to 8, at most twice. The repeat registers the
  content with the store again; the client matches the bytes to what
  its session already uploaded, so it sends the shard and no content.
  A write whose check then passes is `Ok` and reports the object as
  any other write does. A repeat whose own check gives no verdict is
  not reported as landed, because the store answered `404` for the
  same hash before it: the write answers `Transient` with the message
  ending `the path may still list that content, and repeating the
  write uploads it again`, and nothing is removed. To be able to repeat, a `Body::Bytes` write
  holds a second copy of its bytes until its check has passed; a
  local file is read again from its path, and a file that has changed
  is bound as it then is, with the size the repeated upload counted
  and the modification time the file has then, on the repeated line
  and in the result. A `Body::Bytes` repeat keeps the time the write
  began with.
- `Body::Stream` is not repeated: the stream is consumed and the
  plugin does not buffer it.
- A write that is still unserved after two repeats, a write whose
  repeat fails at the upload or the batch, and a streamed write end
  the same way. The plugin looks the path up (`POST …/paths-info`)
  and asks the store once more, both at once. When the path still
  carries the write's hash, content the store holds by then is not
  removed and the write is `Ok`. On another confirmed `404` it deletes
  the path with one
  `deleteFile` line and answers `Transient` with the message `Hugging
  Face accepted the Storage Bucket write but does not serve the
  content it bound; the write left no object at the path, and
  repeating it uploads the content again`. When the path shows other
  content or nothing, it is left as it is and the message ends `the
  path no longer shows that content and was left as it is, and
  repeating the write uploads the content again`. When the lookup
  lists the path with no hash, when the lookup or the delete fails,
  or when that last ask gives no verdict, nothing more is removed
  and the message ends `the path may still list that
  content, and repeating the write uploads it again`. The delete
  counts as applied only when the Hub's answer counts its line as
  succeeded. An answer that accepts the batch and counts no line is
  settled by one more lookup of the path, as a rename's delete is:
  nothing there is `the write left no object at the path`, another
  hash there is `the path no longer shows that content`, and the
  write's hash still there, a file listed with no hash, or a lookup
  that fails, is `the path may still list that content`. The message
  names what was found and no cause.
- A write whose repeat failed carries that failure's code instead of
  `Transient`, and its message ends `; the repeat this write made
  failed:` followed by that failure's message. The failure's typed
  context and next action are carried too. A repeat the store
  rate-limits is `ResourceExhausted`, a local file that is gone
  is `InvalidArgument` (its message, `the local file for the write
  cannot be read (NotFound)`, names the I/O error kind and that is
  not the code), and a repeated batch the Hub answers `401` is
  `AuthRequired` with the `Auth` context a first batch refused that
  way carries, as the same failure of a first upload would be.

A failed write therefore leaves no object of its own that `stat`
reports and no read serves, unless the removal could not be made,
which the message says. The object the path held before an overwrite
is not restored: the accepted batch had already replaced it, and a
bucket keeps no history. The lookup compares the hash, which does not
tell the write's object from one another writer bound to the same path
with the same bytes; that writer's upload is also what makes the store
hold the content, which is why the store is asked again before the
delete. The lookup and that ask are sent together, so neither answer
is older at the delete than the other request took.

The removal is a trade-off. A bucket delete takes no precondition:
the batch endpoint has no way to delete a path only while it still
carries a given hash. So a write that is failing can, in the short
window between those two answers and the delete, remove an object
another writer bound at that path, or one made served again by
another writer uploading the same bytes. That writer was told its
write succeeded, and a bucket keeps no history, so the object is not
recoverable from the bucket. The window is the difference between the
two answers plus the delete request. The plugin keeps the delete
because the alternative leaves, after every failed stream write, a
path that `stat` reports and no read serves. The host `retry` layer repeats a
`Body::Bytes` write that ends `Transient`; a `Body::LocalFile` or
`Body::Stream` write is the caller's to repeat, with a new stream.

The check adds one request to every bucket write whose content is
served. Against the live store it was usually answered in 0.11 to
0.19 seconds on a connection already open and in 0.37 to 0.46 seconds
on a new one; the slowest answer seen took 1.6 seconds. The answer
was about 1.1 KB of JSON for a `200`
(the same for a 25-byte and a 12 MiB object), 56 bytes for an empty
object asked without a range, and 53 bytes of text for a `404`. A
check that is not answered ends after five seconds as no verdict,
about three times the slowest answer seen. Each `404` adds the one
ask of the route. A repeat adds an upload that sends one shard, a
batch and a check; a write that ends by removing its object adds the
lookup, one more ask and the delete, and one more lookup when the
delete's answer counts no line. Nothing waits between them.

Each object found unserved is a `debug` event on
`ovstorage.huggingface.backend`, `huggingface bucket write: the Hub
does not serve the content the batch bound`, with `served.status` (the
store's `404`), `served.request_id` (that answer's `x-request-id`,
empty when absent, rendered as a batch answer's is) and
`served.repeat` (how many repeats preceded it). A check that gives no
verdict is the `debug` event `huggingface bucket write: the served
check gave no verdict`, with `served.stage` and `served.status`
(`warn` when the stage is `route`), or, for a cancellation, `huggingface bucket write: the served check was
cancelled; the write stands`. A write that fails
this way adds `huggingface bucket write: failed, the Hub does not
serve the content`, with `served.repeats` (repeats attempted) and
`served.left` (`Removed`, `NotThisWrite` or `MaybeBound`): `warn` when
a repeat was attempted, whether it failed, was itself found unserved
or could not be checked, or when the object may still be listed, and `debug` for the
single attempt of a streamed write whose object was removed or was no
longer its own. A repeat that fails at the
upload or the batch logs `huggingface bucket write: the repeated
upload or batch failed` at `debug` with its `error.code`. Content the
store holds when asked before the removal is the `debug` event
`huggingface bucket write: the store holds the content at the check
before the removal; the write stands`. No event carries the store's
URL or its token.

**What a failed batch line logs.** Each `failed` entry of a batch
answer (at most four per answer; a batch here carries one line) is one
event on the log target `ovstorage.huggingface.backend`, with the
message `huggingface bucket batch: the Hub listed a line as failed`.
Its level follows what the entry makes of the operation: `debug` for
an entry naming the operation's path that makes a write
`InvalidArgument` or `Transient`, or a copy or rename `NotFound` or
`Transient`, which are the caller's to act on, and `warn` for an
entry that makes the operation `Internal` and for an entry naming a
path the operation did not. The fields are `batch.op` (`write`,
`delete` or `copy`; a rename's two batches log as `copy` and
`delete`), `batch.status` (the HTTP status), `batch.request_id` (the
answer's `x-request-id`, empty when absent — the id Hugging Face
support looks a request up by; the header's bytes are read as UTF-8,
and bytes that are not UTF-8 are logged as U+FFFD), `batch.failed`
(how many entries the answer lists), `batch.failure.path` (the entry's `path`),
`batch.failure.class` (`InvalidPath`, `ContentNotInStore`,
`ContentNotInSource` or `Unclassified`) and `batch.failure.reason` (the entry's `error`).

Every word of a Hub-supplied value that holds `://` is replaced by
`<url>`. Each control character, each
Unicode format character (the bidirectional controls and the
zero-width characters) and each line or paragraph separator is logged
as an escape, `\t` for a tab and `\u{202e}` for a right-to-left
override, and ends a word as white space does. Every other character is
logged as sent, white space and a backslash included, so two paths
that differ only in their spaces, or in one of the escaped characters,
are logged differently. A logged value is at most 200 characters,
counted after these replacements: it ends before the first character,
escape or placeholder that would take it past 200, so it never ends
inside an escape or a placeholder and can be a few characters shorter.
In `batch.failure.reason` a word is also
replaced by `<redacted>` when it holds `=` (a query string, a
`key=value` pair), when it holds `hf_` (the prefix of a Hub token),
when it has no `/` and is 40 characters or longer, or when it stands
where the credential of a quoted `Authorization` header does: the two
words after the header name and the two words after `Bearer`, whatever
they are, and a word that holds either joined to more text by `:`.
A word in one of those positions counts once, however many `:` it
holds. A header name or `Bearer` is also found where a `,`, a `;`, a
quote or a bracket joins it to other text in the same word, as in
`{"path":"a","authorization":"Basic` and `accept,authorization:`,
and after a line break or tab written out as `\r`, `\n` or `\t`.
The header name is the whole word `Authorization` or
`Proxy-Authorization` and the scheme the whole word `Bearer`, in any
letter case and with punctuation around them; a word that only ends in
one, a path such as `docs/authorization`, starts nothing. A scheme is
redacted with its credential, `Bearer` after the header name included
(`Authorization: <redacted> <redacted>`), and so is a word of prose
after the credential. An `error` that is a JSON
object or array is logged as
`<object>` or `<array>`, without its members. These are shapes, not a
guarantee: any other word of the Hub's text is logged as sent, a short
secret standing alone included.
The plugin sends no token in a batch line, and the one `error` text
observed is `File not found in Xet storage`. This event is the only
place the Hub's `error` text appears.

`writes_are_atomic` is true because the Hub binds the path whole or not
at all: the content is in the store before the batch names it, and a
batch line either succeeds or appears in `failed`. A second write to
the same path replaces it — a bucket is mutable and unversioned — and
nothing records the previous content. A streamed write is atomic in
the same way: nothing names the content until its batch line is
accepted. One failure is not the bucket as it was: a write whose
accepted line bound content the Hub does not serve, and that could not
be repaired, removes the object and leaves the path empty, where an
overwritten object had been (see "A write whose content the Hub lists
and does not serve"). A rename is not atomic (see "Copy and rename").

`delete` parses the address with the same bucket rules, passes the same
connection gate, refuses `if_match` with `Unsupported` before any
request — with the message `Hugging Face Storage Buckets take no
delete precondition`, the twin of the write's — and takes the live
bearer with the same
`AuthRequired` refusal when the cell is empty. It reads the path first
with `POST …/paths-info`, which names files only. An empty answer is
settled by the bounded tree probe `stat` uses, `GET
…/tree/{path}%2F?recursive=true&limit=1`: a page whose entry lies
under `{path}/` is a directory prefix → `InvalidArgument` with the
message `delete target is a directory`, the sentence a repository
delete answers; an empty page is a missing path, which ends there with
`Ok(())` and no batch, because the post-condition already holds. A
`directory` entry in the paths-info answer is refused the same way; an
entry of a type the plugin does not recognise → `Internal`; an answer
naming a different path → `Internal`. A present
file is removed with one `{"type":"deleteFile","path":"<path>"}` line
to the batch endpoint, with cancellation checked once more before it
is posted; a `failed` entry for the path → `Internal` with a fixed
sentence — the Hub names a failed line in free text with no code, so the
plugin fails closed — logged as a write's is, and every other status,
and a lost answer, maps as for a write. A bucket keeps no history, so a deleted file is gone.

What the connection owns on disk: the `hf-xet` session keeps a cache
directory, and the plugin points it at a temporary directory of its
own — under the process's temporary directory, named
`ovstorage-hf-xet-…` — created on the first write and never under the
user's `~/.cache/huggingface`. The client writes there the shard files
it builds while committing (content hashes and reconstruction records,
not the content), one per commit, and the staging copy each commit
holds until its handles drop. A streamed upload stages nothing more on
disk: the stream's content is held in memory only within the window
described under "Streamed writes". The shard cache is bounded: after each
commit lands, when the `.mdb` files under the directory's `shard-cache`
folders exceed 64 MiB in total, the oldest are removed until they
total at most 64 MiB — deduplication against the store still happens through
the client's chunk probes, so a pruned record costs a probe, not a
second upload. The directory is removed with the connection, when the
last handle to its backend drops, and a removal that fails leaves a
debug event naming the path rather than a silent leftover. Nothing
else on disk is touched, and the client's telemetry — which would post
a usage summary under the store's token to `{casUrl}/v1/telemetry`
after every commit — is disabled in the session's configuration. The
session is built on the plugin's runtime: on a multi-thread runtime
the client wraps that runtime and starts no thread of its own; on a
`current_thread` runtime (an in-process host) the client declines the
handle and runs its own thread pool, shut down in the background when
the connection drops.

Two token clocks run. The plugin's own cache refreshes a write token 60
seconds before `exp`, and drops one whatever its `exp` when an upload
under it fails in a class that can hide the store refusing it; `hf-xet`
fetches a new token through the refresh route when one of its requests
needs a token within 30 seconds of `exp`, and an idle client refreshes
nothing. The refresh route is a plain authenticated `GET` of the same
`xet-write-token` URL, with the Hub bearer frozen when the upload
commit is built. A bearer rotated while a commit
is in flight is therefore invisible to that commit and takes effect
from the next write, whose token is fetched afresh. The bearer travels
to the Hub only, on both routes; the store sees the write token alone.
A Hub that refuses the bearer on the refresh route is reported by the
client as a network-class failure, so the write is `Transient`, and
that request sits outside the plugin's refusal-epoch bookkeeping (see
"Threat model"). A repository's write token runs on the same two
clocks, fetched and refreshed at its own route. Observed behaviour of
the Hub: a token expires 900 seconds after it is minted, so a streamed
repository write still uploading when its token nears that is carried
past it by the client's refresh, which the content store accepts in the
middle of an upload (see "Streamed repository writes").

### Streamed writes

A `Body::Stream` reaches the plugin on `write` (the library, the REST
gateway, the CLI and the broker send it there) and on `write_stream`
(the copy and rename fallback and the Python binding call it); both run
the write above. A repository's streamed write is described under
"Streamed repository writes". The stream is pulled on the runtime's blocking pool,
never on its worker, and handed to `hf-xet` through a bounded queue of
two chunks, so the plugin itself holds at most four of the caller's
chunks: one being pulled, two queued, one being handed over.

`hf-xet` chunks and deduplicates each chunk as it arrives and cuts the
new content into xorbs of at most 64 MiB. A xorb is uploaded as soon as
it is cut, while the stream is still being read; the last one and the
shard that describes the file go at the commit. A stream of 64 MiB or
less of new content therefore reaches the store only at the commit, and
nothing reaches the bucket before the batch.

The client takes a chunk only when it has room. It holds one xorb per
upload in flight and one more that is cut and waiting for an upload
slot, and it takes no more of the stream while that one waits. The
number of slots is the connection's upload concurrency for the store
endpoint its write token names: it is shared by every write the
connection sends there, kept from one write to the next, starts at 2 by
default and adapts as uploads progress. The connection caps the
ceiling of that concurrency at 8 in the session's configuration, beside
the telemetry and Unix-socket settings, and lowers the client's floor
and starting value to 8 when they are higher; the process's `HF_XET_*`
environment can lower the ceiling and cannot raise it past 8. The
in-flight bound for a write is therefore at most nine 64 MiB xorbs,
(8 + 1) x 64 MiB = 576 MiB, plus the plugin's four chunks and the chunk
index, and less under a lower ceiling: a stream stops being
pulled once that window is full. The bound is per write, whether its
body is bytes, a local file or a stream. Writes that run at once on one
connection share the slots, eight at most, and each holds its own
waiting xorb, so `k` of them hold at most `8 + k` xorbs between them. Below the
ceiling the window is narrower: on a connection that has not uploaded
before, a stream stops being pulled after about 192 MiB of new content
plus four chunks. The client raises its concurrency on upload progress,
bytes leaving for the store, and not on the store's answers, so a store
that takes bytes and answers nothing still widens the window, up to the
ceiling and no further. The chunk index is about 40 bytes per 64 KiB of
stream, kept until the stream ends. A buffer the stream handed over
stays allocated until every chunk cut from it has been packed into a
xorb, so a stream that mostly deduplicates is held by its buffers
rather than by its new bytes.

The object's size is the byte count the client reports when the stream
ends; `size_hint` is not consulted. A zero-length stream lands exactly
as an empty `Body::Bytes` does. An error the stream yields is returned
unchanged, the upload is abandoned and nothing is committed or posted;
it never drops the cached write token, because it says nothing about the
store. A stream that stops without reporting its end is `Internal`,
never an end of stream.

A streamed write is checked after its batch as every bucket write is
(step 8 under "Writes and deletes"). A stream write the store confirms
as unserved cannot be uploaded again, since the stream is consumed and
never buffered, so that first confirmed `404` leads straight to the
final path lookup and store ask an unrepaired write ends with, and the
outcomes are the ones listed under "A write whose content the Hub lists
and does not serve". When the path still shows the write's hash and the
store still answers `404`, the object is deleted and the write answers
`Transient`. Content the store holds by then, at a path still showing
the hash, is kept and the write is `Ok`. An ask that gives no verdict
skips the deletion; the write answers `Transient`, and its message
follows from what the lookup showed, as listed there. The caller
repeats a failed write with a new stream. A first
check that gives no verdict leaves the accepted write `Ok` with its
readability unverified, as it does for every bucket write.

An abandoned stream, one that failed or was cancelled, leaves in the
store the xorbs already uploaded, which no file names. The write returns
without waiting for the client's background work: the client finishes
the xorb uploads in flight and also uploads any xorb it had already cut,
so up to nine xorbs, 576 MiB at a ceiling of 8 and about 192 MiB at the
default initial concurrency, stay in memory until the store answers them or
`hf-xet`'s attempts end, and a later write on the connection waits
behind them for upload slots. None of it reaches the bucket: nothing is
committed and no batch is posted.

### Copy and rename

`copy` and `rename` act within one bucket connection. Neither fetches a
write token and neither sends a request to the content store: the Hub
binds the destination to content it already holds, named by its Xet
hash. Both drop `CopyOptions::message` and `RenameOptions::message`,
because the `copyFile` and `deleteFile` lines have no annotation slot
(see "Messages"). A watch sees a copy as `Created` or `Modified` at the
destination and a rename as that event followed by `Deleted` at the
source (see "Subscriptions and watch").

A copy runs these steps; steps 1 to 5 send nothing, and step 6's
empty-cell refusal precedes any request:

1. The connection gate, in the layer, whatever the request carries: an
   address that routes nowhere → `NoRoute`; a source and a destination
   on two connections → `Unsupported` with the message `huggingface does
   not support cross-connection copy`; an anonymous connection →
   `Unsupported` with the
   write's next action; a `read_only` connection → `Unsupported` with
   the message `this huggingface connection is configured read_only`.
2. Pins. A bucket address carries no query, so a pinned source or
   destination, like any other key, is `InvalidArgument`.
3. Shapes. The bucket root or a directory address (trailing slash) at
   either end → `InvalidArgument` with the message `copy source is a
   directory` or `copy destination is a directory`.
4. The same object. A source and a destination that parse to one path →
   `Conflict` with the message `copy source and destination are the same
   object`. This is judged before the precondition refusals of step 5,
   so a copy onto itself answers `Conflict` whatever else it carries.
5. `if_dest` other than `Overwrite` → `Unsupported` with the message
   `Hugging Face Storage Buckets take no copy precondition on the
   destination`. The batch API carries no validator and the plugin does
   not look at the destination first: a copy overwrites, as a write
   does.
6. The live bearer, with the write's `AuthRequired` refusal when the
   cell is empty.
7. The source lookup. `POST …/paths-info` with `{"paths": [source]}`
   reads the source's `xetHash` and size. An empty answer is settled by
   the tree probe a delete uses: a directory prefix → `InvalidArgument`
   with the message `copy source is a directory`; a missing source →
   `NotFound`. A `directory` entry is refused the same way; an entry of
   a type the plugin does not recognise, an answer naming a different
   path, and a file entry without a Xet hash → `Internal`.
8. `if_source` is compared with the source's Xet hash, the etag `stat`
   reports for it; a mismatch → `PreconditionFailed` carrying
   `ErrorContext::Identity { new_etag }` with the hash found. An empty
   `if_source` is no precondition. The compare is made by the plugin, and it is not a look-then-act race:
   the `copyFile` line names the hash that was compared and no source
   path, so what lands at the destination is the compared content or
   nothing; a source overwritten in between changes neither.
9. The batch. Cancellation is checked once more, answering `Cancelled`
   with the message `cancelled before the batch was sent`; then `POST
   …/batch` with one
   `{"type":"copyFile","path":"<destination>","xetHash":"<hash>","mtime":<ms>,"sourceRepoType":"bucket","sourceRepoId":"<namespace>/<name>"}`
   line, posted to this connection's bucket and not interrupted once
   sent. `mtime` is the time of the copy in milliseconds since the
   epoch, and `sourceRepoId` is the connection's own `repo_id`. A
   `failed` entry for the destination whose `error` is `Failed to
   duplicate file from source repository: file not found in source
   repo` is settled by a second lookup of the source (see "A copy whose
   content the Hub does not find" below). A `failed` entry with any
   other `error` → `Internal` with a fixed sentence, since the Hub
   names a failed `copyFile` line in free text with no code; every
   other status maps as for a write. A lost answer is the
   `Transient` transport error, and the line is idempotent, so repeating
   the copy binds the same content once.
10. The result. `POST …/paths-info` for the destination reads the entry
    the result reports when its `xetHash` is the hash the copy bound.
    What any other read-back means (one the Hub refuses, one that
    answers empty, one that shows another hash, or an entry of a type
    the plugin does not recognise) depends on the batch answer's
    `succeeded` count:
    - The answer counts the line as succeeded (`succeeded` is 1 or
      more). The destination is bound, so the read-back cannot fail the
      copy: it is replaced by the committed facts, which are the hash as
      a `Strong` etag and as `hf.xet-hash`, the source's size, the
      copy's `mtime`, no checksum and no version.
    - The answer is accepted (`success`, and no `failed` entry for the
      destination) and its `succeeded` count is zero or absent. The
      answer does not say the destination is bound, so the read-back
      alone confirms it. The copy completes, reporting the bucket's
      entry, only when the read-back shows the destination carrying the
      copied hash. Any other read-back → `Internal` with the message
      `Hugging Face answered the Storage Bucket copy batch without
      reporting its line as applied, and the destination's read-back did
      not show the copied content` and the next action `The source is
      untouched and the destination's state is unknown: the Hub's answer
      does not say whether it holds the copy. Inspect the destination
      before relying on it or removing the source. Repeating the copy is
      safe.` The committed facts are never reported for such an answer,
      so the source's hash is not offered as the destination's etag
      unless the bucket shows it there.

A copy reports the destination as written only on one of those two
grounds: the Hub's count, or the bucket's own entry. A rename confirms
its copy on the same two grounds before it deletes the source, so
neither a rename nor a move built from `copy` then `delete` removes the
source on an answer that binds nothing. The
unconfirmed copy's `Internal` is not retryable, and it is not a
credential failure, so neither a retry layer nor the plugin's recovery
loop repeats the copy; repeating it is the caller's decision. A replay
the recovery loop does make, after a credential failure in the lookup
or the batch, runs the copy from the source lookup and judges the new
answer by the same rule.

**A copy whose content the Hub does not find.** The Hub can answer a
`copyFile` line `422` with the line under `failed` and the `error`
`Failed to duplicate file from source repository: file not found in
source repo`, although the lookup just before it read that hash from
the source. Nothing was bound. What follows is the Hub's behaviour as
observed against the live service, not a rule Hugging Face documents.
The line names content and no source path, and it was accepted
whenever an object of the bucket that the Hub serves held the hash,
whichever object that was. It was refused this way in two cases:

- The source was the bucket's last object holding the bytes, and
  another writer deleted it after the lookup and before the line
  arrived.
- The source was still listed, and the Hub did not serve its content.
  Its own `addFile` line had been accepted while the Hub was deleting
  the bucket's last other object holding the same bytes (the delete
  was posted 1 to 12 milliseconds ahead of the line). An object left
  this way is listed by paths-info and the tree and `stat` reports it
  with its hash, yet a read of it answers `NotFound` and a `copyFile`
  or `addFile` line naming its hash is refused, for as long as was
  watched (30 seconds and more). Uploading the same bytes again, to any path of
  the bucket, made the object readable and the line accepted, and both
  stayed so after that other path was deleted.

The plugin tells the two apart with one more lookup of the source, the
one a repeat of the operation would begin with: `POST …/paths-info`
and, on an empty answer, the tree probe.

- The source is gone → `NotFound`, with the message a copy of a
  missing source answers. Another writer deleted it; nothing is
  repeated.
- Anything else (the source is listed, with the copied hash or with
  another; it is now a directory prefix; the lookup fails) →
  `Transient` with the message `Hugging Face did not find the content
  to copy in the Storage Bucket and did not bind the destination;
  repeating the operation looks the source up again`. The message
  names no cause, because the Hub's text does not. The plugin makes
  one attempt; the host `retry` layer repeats a copy and a rename
  within its attempt budget, from the source lookup. A source replaced
  in between is then copied as it is found, or answered
  `PreconditionFailed` under an `if_source` it no longer matches. A
  source still listed whose content the Hub does not serve is refused
  again on every repeat until the same bytes are written to the bucket
  again. A copy still answering this `Transient` message after the
  retries, with a source that `stat` shows and a read answers
  `NotFound`, is consistent with that case; a timeout or another
  failure of the batch or the read is not. A caller that holds the
  source's bytes can then write them to a new path of the same bucket,
  which does not overwrite a source another writer replaced, and
  repeat the copy.

A write through this plugin whose check the store answers no longer
leaves such a source behind without saying so: it checks that the Hub
serves what it bound, and repairs or removes the object, or fails
naming what may remain (see "A write whose content the Hub lists and
does not serve"). A write whose first check gave no verdict is `Ok`
and can still leave one, and a source written by another client can
still be in that state. `copy`
and `rename` themselves send no served check. A `copyFile` line names
content the bucket already holds and uploads nothing, and the state
was only ever produced by an `addFile` line; whether a `copyFile` line
accepted during the same race can leave an unserved destination was
not tried.

A rename refused this way has sent no delete and leaves the source as
it was. Only that exact `error` is read this way: any other text, a
longer text that begins the same included, stays `Internal`. The
refused line is logged as a write's is, at `debug` (see "What a failed
batch line logs").

Because the line names content, a copy can also complete although
another writer deleted the source between the lookup and the batch:
when another object of the bucket holds the same bytes, the Hub binds
the destination to them, and the result is the copy of the source as
it was looked up. A rename in that position completes as well; the Hub
counted its delete of the already missing source as succeeded.

A rename runs the same steps with three differences. `if_source` →
`Unsupported` in step 5, with the message `a Hugging Face Storage Bucket
rename takes no source precondition; its delete of the source is
unguarded`: the delete that removes the source takes no validator, so
the plugin cannot hold the source to the etag the caller named. An
empty `if_source` is refused too. The
refusal messages name `rename` where a copy's name `copy`. And steps 9
and 10 are two batch requests, each confirmed before the rename goes
on: one `copyFile` line for the destination and, only once the
destination is confirmed bound to the copied hash, one
`{"type":"deleteFile","path":"<source>"}` line. It is
two requests
because a batch is not transactional, and the Hub does not say that a
failed copy holds back a delete in the same batch, so one batch could
remove the source's name without having created the destination's. A
failure of the copy batch is reported as it is and leaves the source
untouched.

The delete removes the source's only name, so `success` with no
`failed` entry is not enough to send it. The copy is confirmed on the
two grounds a copy reports its destination on:

- The copy batch's answer counts the line as succeeded (`succeeded` is
  1 or more). The delete is sent, with no read-back before it.
- The answer is accepted and its `succeeded` count is zero or absent.
  The rename reads the destination back with `POST …/paths-info`, as a
  copy does. When the read-back shows the destination carrying the
  copied hash, the delete is sent. Any other read-back (one the Hub
  refuses, one that answers empty, one that shows another hash, or an
  entry of a type the plugin does not recognise) → `Internal` with the
  message `Hugging Face answered the Storage Bucket rename's copy batch
  without reporting its line as applied, and the destination's
  read-back did not show the copied content; the delete of the source
  was not sent` and the next action `The source is untouched and the
  destination's state is unknown: neither the Hub's answer nor the
  read-back shows that it holds the copy. Inspect the destination
  before repeating the rename.` No delete is sent.

Cancellation is honoured until the copy batch is sent. Once the copy is
confirmed, the delete is sent regardless, because stopping there would
leave both names.

The delete batch is judged the same way, by its count or by the bucket:

- The delete batch's answer counts the line as succeeded → `Ok(())`,
  with no request after it.
- The answer is accepted and its `succeeded` count is zero or absent.
  The answer does not say the source's name is gone, so the rename
  looks the source up once with `POST …/paths-info`. An empty answer
  says no file is at the source → `Ok(())`. An answer that lists the
  source, an answer naming another path, and a lookup the Hub refuses
  or whose answer is lost → `CommitAmbiguous`.
- The delete batch fails in any way, a lost answer included →
  `CommitAmbiguous`, with no lookup after it.

When the copy was confirmed and the delete is not, the rename answers
`CommitAmbiguous`. The
destination holds the object, under the etag the error names. Whether
the source was deleted is unknown: a delete can be applied and still
report failure when its answer is lost. Inspect both addresses before
deleting either one. The source is still the renamed object only while
its etag is the one the error names, and a bucket delete takes no
precondition, so nothing makes that check and the delete one step: do
not delete the source if another writer may have replaced it. The
error's message names both paths and quotes, in the plugin's own
sentence and never the Hub's text, what left the delete unconfirmed:
the delete batch's failure or, for an answer that counts no operation
as succeeded, what the source's lookup showed (`Hugging Face answered
the Storage Bucket delete batch without reporting its line as applied,
and paths-info lists the source path`; `…, and the lookup of the source
failed`; `…, and paths-info answered for a different path than the
source`). Its next action reads `The
destination '<destination>' is committed with etag <hash>. Whether the
source '<source>' was deleted is unknown: a delete can be applied and
still report failure when its answer is lost. Inspect both addresses
before deleting either one. The source is the renamed object only while
its etag is still <hash>; a Storage Bucket delete takes no precondition,
so another writer can replace the source between that check and the
delete.`

The plugin does not replay a rename under its recovery loop. A retry
layer above it may repeat a rename that failed with a retryable code,
which is always a failure up to and including the copy batch, a lost
answer to that batch among them; the repeat looks the source up again
and posts the same idempotent line, so it converges.
`CommitAmbiguous` is not retryable. `supports_atomic_rename` is false
because the two requests can be observed, and can fail, apart.
`supports_server_side_rename` is false because the rename is the
plugin's own copy followed by a delete rather than one Hub operation;
`supports_rename` alone describes it, as on the `s3` and `gcs` plugins.

What a caller sees through a stack: `Unsupported` from `copy` or
`rename` is how the plugin declines. A stack that carries
`copy_rename_fallback` then emulates the operation with a read, a
streamed write and, for a rename, a delete: a copy between two
connections succeeds that way as a streamed transfer; a copy with
`if_dest` other than `Overwrite` still ends `Unsupported`, at the bucket
write, after the source read has been opened; a rename with `if_source`
ends `Unsupported` before any request, because a bucket root does not
advertise `supports_if_match_delete`. "Before any request" above
describes the plugin. The repository path is described under "Copy and
rename on a repository" in "Writes are commits".

### Conditional writes

A conditional bucket write (create-if-absent, or replace-if-unchanged)
is not available through this plugin: the bucket batch API carries no
validator. Hugging Face documents an S3-compatible gateway for Storage
Buckets on which `If-Match` / `If-None-Match` are honoured for
`PutObject`; ovstorage has not verified the gateway and documents no
recipe for it.

### Subscriptions and watch

Every Storage Bucket root added with a token advertises
`supports_watch_directory`, a `read_only` one included: watching is a
read. A bucket root added without credentials does not, and
`watch_directory` on it answers `Unsupported` before the prefix or the
options are read and before any request; the message says to remove the
connection and re-add it with a token.

`watch_directory` follows the Hub's live-follow stream for the bucket,
`GET /api/buckets/{namespace}/{name}/events`, and returns once the Hub
has sent the stream's `ready` event, so a change made after the call
returns is delivered. A watch starts from that moment, and a consumer
lists after the call returns. The first watch on a connection replays
nothing earlier: a change the Hub sends before `ready` on that stream
predates the watch and is dropped. A watch opened while the plugin is
reconnecting the connection's stream returns at once and may also
receive the changes of the reconnect gap, which its listing already
shows.

The Hub reports `add`, `update` and `delete`, which arrive as `Created`,
`Modified` and `Deleted`; `watch_directory_kinds` is those three. An
`update` is always `Modified`, never `MetadataChanged`. A change of any
other kind is reported as `Lapsed` (see "Reconnecting and `Lapsed`").
Observed behaviour of the Hub:

- An overwrite is an `update`, also when the bytes are identical.
- A copy is an `add` at the destination, or an `update` when the
  destination existed.
- A rename through this plugin is two batch requests (see "Copy and
  rename"), so it arrives as `Created` at the destination (`Modified`
  when the destination existed) and then `Deleted` at the source, never
  as one event.
- A batch request that changes many objects arrives as one event per
  object, spread over the seconds the Hub takes to apply it.
- A delete of a key that does not exist produces no event.

The stream names files only. A watch reports no event for a directory
prefix that appears or empties, and a non-recursive watch of `d/`
reports a change to `d/x` and nothing for a change to `d/sub/x`,
although a one-level listing of `d/` shows the inferred `d/sub/`. A
recursive watch reports every depth. A change to the key that names the
watched prefix itself (`d` for a watch of `d/`) is not reported at
either depth.

A bucket is flat, so whether anything exists under the prefix is not
checked and the plugin sends no request for the prefix itself. A prefix
can be watched before its first object exists, and a key given without
a trailing slash is watched as the prefix of the same name:
`watch_directory` answers neither `NotFound` for a prefix with nothing
under it nor `InvalidArgument` for an object. `NotFound` at open means
the bucket. A prefix that carries a query is `InvalidArgument` before
any request, as for every bucket address.

`include_metadata_changes` changes nothing, because the stream reports
no metadata-only change (a bucket object has no user metadata), and
`poll_interval` is ignored, because the stream is pushed.

What an event carries:

- A `Created` event carries the etag (the Xet hash) and the size the
  Hub's event names, and as its mtime the event's `mtime`, falling back
  to its `uploadedAt`: the rule `stat` and `list` apply to the object.
- A `Modified` event carries only what the Hub's event names. Observed
  behaviour of the Hub: an `update` names the fields that changed, so
  the etag is present when the content changed and the size when the
  size changed. The mtime is present when the event names one, and an
  absent field says nothing about the object's current value.
- When a rewrite clears an object's mtime the Hub's event carries a
  `null` mtime; the `Modified` event then reports the event's upload
  time, which is what `stat` reports for such an object.
- A `Deleted` event carries none of the three.
- The event time (`at`) of a `Created` or `Modified` event is the
  `uploadedAt` the Hub's event names, or the moment the plugin received
  the event when it names none or one that does not parse; a `Deleted`
  event's is always the moment the plugin received it.
- `version` is `None` on every event.

The plugin sends no request per event; a consumer that needs an object's
current facts calls `stat`. Hugging Face documents that the hash is
omitted for a reader without content read access; such a connection
sees no etag on any event. An event's address is built from the raw key
the Hub reports the way a listing builds it, so it equals the listed
address of the same object, percent-encoding included; a key that cannot
be spelled as an address under the connection's root is skipped with a
warning that names the key's length and not the key.

`watch_directory_max_lag` is 30 seconds. Hugging Face documents no
delivery bound. In ovstorage's own measurements on an open stream the
slowest delivery took a little over three seconds; the advertised
figure is a margin over that measurement, is advisory, and describes an
open stream: a change that lands while the plugin is reconnecting
arrives after the reconnect.

#### One stream per connection

Every watch on one connection shares one events stream through the SDK
`WatchCoalescer`, each filtered to its own prefix and depth. The first
watch opens the stream, with one request, and a further watch sends
none; the stream closes when the last watch ends, and a watch opened
after that opens a new stream, which starts from its own `ready`. The
Hub's stream is a broadcast, so sharing it is a matter of cost (one
long-lived connection and one request budget per bucket connection),
not of correctness. Adding a connection opens no stream.

Cancelling a watch ends that watch, and cancelling one that is still
waiting for `ready` answers `Cancelled` and closes the request.
Removing the connection ends every watch on it and closes the stream. A
consumer that falls 256 events behind receives `Lapsed` in place of
what it missed; other watches are unaffected. A `Lapsed` from the
stream itself reaches every watch on the connection, whatever its
prefix.

#### Reconnecting and `Lapsed`

Observed behaviour of the Hub: it sends a comment line every 30 seconds,
it ends every stream 20 minutes after the stream opened, and a
connection can be cut at any time. The plugin treats a stream that
delivers no byte for 75 seconds as dead, and bytes that arrive after
that deadline are discarded unread. However a stream ends, the plugin
reopens it itself and the watches stay open: at once after a stream
that had been live for 30 seconds, and otherwise after a delay that
starts at one second and doubles to 60 seconds, each lengthened by up
to a quarter. A reopen that gets no response head within 30 seconds, or
no `ready` in time, is another failed attempt. A stream opened without a
cursor has 20 seconds from its response head to send `ready`. A stream
opened by cursor carries the replay before its `ready`, so its 20
seconds start over each time the replay advances: at each `changes`
frame it completes, and each time a further 64 KiB of events has
arrived. A keep-alive comment does not count. There is no limit on the
replay as a whole: each frame completed is delivered and moves the
cursor forward, so a replay that keeps arriving at that rate is kept
however long it takes. One that stops, or that brings less than 64 KiB
in 20 seconds without completing a frame, is dropped and asked for
again from the cursor it had reached, until the cursor is too old to
send; the watches receive nothing from it meanwhile. Bytes that
complete no `changes` frame start the 20 seconds over only until 8 MiB
of them have arrived, the size limit of one frame, so a session that
completes no frame waits short of `ready` no longer than a frame of
that size takes at that rate, about 43 minutes. The `Lapsed` for 60 seconds without a live
stream is sent while a replay is still arriving, as at any other time:
the 60 seconds run from the end of the previous stream, so the `Lapsed`
can come between two frames of the replay. No other follows it when the
resume is confirmed.

The plugin reopens from the cursor of the last frame it received, sent
back byte for byte, and the Hub replays the changes that were missed
before its `ready`: such a reconnect is invisible to the watch. The
plugin treats a resume as exact only when the Hub's `ready` names the
cursor the plugin sent or the cursor of the last change it replayed;
otherwise it opens a new stream without a cursor and reports `Lapsed`.

Observed behaviour of the Hub: it refuses a cursor 15 minutes after it
issued it, whether or not anything changed since, and resuming does not
renew one. The plugin stops sending a cursor 16 minutes after it first
received it and leaves the refusal of a younger one to the Hub.
ovstorage found no other request by which the Hub shows that nothing
was missed. So when a stream ends and the cursor is past that window,
the plugin opens a new stream without a cursor and reports `Lapsed`
once the new stream is live, and the consumer relists.

**A bucket that has been quiet for longer than the Hub's cursor window
reports `Lapsed` when its stream is recycled.** The cursor of a quiet
stream is the one its `ready` carried, and the Hub recycles a stream
after 20 minutes, so a watch on a bucket that does not change reports
`Lapsed` about every 20 minutes, three times an hour, for as long as
the bucket stays quiet. A stack that sets `watch_invalidation = true`
over such a bucket sweeps the bucket's cached subtree each time. A
stream that stays open delivers however long the bucket has been quiet.

The watch also reports `Lapsed`:

- when the Hub refuses the cursor (a `reset` event, or a `400`), or its
  `ready` does not confirm it;
- when the last `ready` carried no cursor to resume from;
- after a frame the plugin cannot read, or one larger than 8 MiB: the
  stream is closed and a new one opened without a cursor;
- beside a frame's readable changes when the frame also holds a change
  of a kind the plugin does not know, at most once in 20 seconds. An
  event whose name the plugin does not know is ignored;
- when no stream has been live for 60 seconds;
- when the connection's token was replaced and a change read under the
  previous one was dropped after the cursor had moved past it (see
  "Credentials and availability").

A `Lapsed` from this plugin means that continuity could not be shown,
not that a change is known to have been missed. It carries no `since`
instant. It is sent once the new stream is live, so a consumer that
relists then is covered from that moment, on the same footing as a new
watch. The one exception is the `Lapsed` sent after 60 seconds without
a stream: it comes before the stream is back, and is followed by
another when the stream then reopens without a cursor and by none when
the cursor resumes it.

The cursor is held in memory, is never logged, and never crosses the
Layer boundary. Each `Lapsed` is an `info` event on the log target
`ovstorage.huggingface.watch` with a `lapse_reason` field, one of
`cursor_refused`, `cursor_unconfirmed`, `cursor_aged`, `no_cursor`,
`unreadable_frame`, `unknown_change`, `outage` and `token_replaced`; a
resume that
replayed changes is a `debug` event on the same target with a
`replayed_entries` field.

#### Credentials and availability

The stream is authorized when it is opened, so a change is handed to
the watches only while the connection's token is the one the change was
read under. When a token is installed on the connection the plugin
compares it with the one the stream was opened under; when they differ
it closes that stream and reopens it at once under the new token, from
the same cursor while the cursor is inside the Hub's window and with
`Lapsed` otherwise. The watches opened before the change stay open.

The plugin makes the comparison before it takes each frame of the
stream, before it queues each change, and while a change waits for room
in its queue, which holds 256; it makes it once more as the last step
before a change is put on the watches' own queues, and
`update_connection_credentials` does not return until the one change
that step may have had in hand has been put there. So once
`update_connection_credentials` has returned, no change read under the
previous token is put on any watch's queue, and a watch opened after it
receives none: such a watch joins the shared stream without a request
of its own, and what it receives was read under the new token. What the
plugin cannot take back is a change already on the queue of a watch
that was open before the token was replaced: that watch can still read
up to 256 of them.

What is dropped is not lost. A frame the plugin had not yet taken is
replayed by the resume under the new token, exactly. A change that was
dropped after its frame was taken, or after it was queued, is behind the
cursor, so the watches are told `Lapsed` once, when the new stream is
live, with `lapse_reason = token_replaced`. Installing the token the
connection already holds changes nothing.

A `401` to a reopen under the connection's current token ends every
watch on the connection with `AuthRequired`, and a `403` ends them with
`PermissionDenied`. A `401` to a request whose token has since been
replaced is retried at once under the new one; a first open repeats
that at most twice and then answers `Transient`.

A stream is opened only under a token. A connection whose token the Hub
rejected when it was added, and that has been given no other since,
holds no live token: its root advertises the watch, as every tokened
bucket root does, and `watch_directory` on it answers `AuthRequired`
before any request, with the next action to supply a token with
`update_connection_credentials`. The plugin does not send the events
request without a token, which on a public bucket would open the
anonymous stream it does not serve. A connection parked by a rejected
rotation still holds the token it proved earlier, and watches under it.

The bit describes the root kind and is decided without a request: the
plugin makes no request when a connection is added, so it does not
probe the events route then. When the Hub answers the events route of
an existing bucket with `404` or `410`, or answers it with `405`, `501`
or anything else that is not an event stream, an open fails with
`Transient`. Once that answer has come to at least five opens spread
over at least five minutes, with no stream live for 30 seconds in
between, an open fails with `Unsupported` and the next action to list
the bucket on the cadence the caller needs. An `Unsupported` from an
advertised watch is the fallback the cache layers document: the root
falls back to TTL-only invalidation. A missing bucket answers
`NotFound` at open, and a redirect, which is not followed, answers
`NotFound` with the update-`repo_id` hint.

Once a stream is established, the same answers, and a bucket that
answers as missing or moved, are retried like an outage, and end the
watches with `Unsupported` or `NotFound` only by the same rule: five
answers over five minutes. A stream that keeps ending on a frame the
plugin cannot read ends the watches with `Internal` by that rule too.

A `503` or a `429` means the Hub is not serving the stream for the
moment. An open answers `ResourceExhausted` naming the delay in
seconds: the `Retry-After` the Hub sent, at most 120 seconds, or 10
seconds when it sent none or one that works out to no wait. The plugin
sends no further open on that connection before the delay has passed;
an open made earlier gets the same answer with the time that remains.
On a reconnect the plugin waits
itself and the watches see nothing: the `Retry-After` delay, at most
120 seconds, when that is longer than the reconnect delay, and the
reconnect delay otherwise, so a `Retry-After` of zero or an HTTP date
already past never brings the next request forward. A transport
failure, a `408`, a `500`, a `502` and a `504` or higher are
`Transient` at open and are retried on a reconnect, as is a stream that
ends before its `ready`.

Hugging Face documents that a public bucket's stream needs no token,
and the events route of a public bucket answers a request without one
with the stream's `ready` event. ovstorage has not verified that an
anonymous stream delivers changes, so a connection added without
credentials neither advertises nor serves a watch.

## Generated URL spellings

`hf://{plural}/{repo_id}/…` is the connection's only canonical address
form; the Hub's own URLs for the same repository are the **alias
layer's** job. So that an operator does not have to author them, each
connection advertises the URL prefixes it accepts as alternate spellings
of its root (`org.omniverse.ovstorage/accepted-url-spellings` on its
connection row), and an alias layer composed above installs one
**hidden** alias rule per spelling at registration — addressable,
reported with `visible = false` so listings of visible roots keep
showing the canonical form only, withdrawn with the connection, marked
`org.omniverse.ovstorage/alias-derived-from` in `list_connections`
output, and evicted by an explicit alias rule you author on the same
prefix. See "Generated aliases" in [configuration.md](../configuration.md)
for the alias-layer and authorization semantics.

The spellings follow the Hub's own URL layout — a model sits at the site
root, a dataset under `datasets/`, a space under `spaces/`, a Storage
Bucket under `buckets/` — which is the same path the plugin resolves
file content against. With the default
endpoint every connection accepts six origins — `https://` and `http://`
on `huggingface.co`, on `www.huggingface.co`, and on the Hub's short
domain `hf.co` — so for the model `acme/demo` the canonical root
`hf://models/acme/demo/` also answers as:

- `https://huggingface.co/acme/demo/`
- `http://huggingface.co/acme/demo/`
- `https://www.huggingface.co/acme/demo/`
- `http://www.huggingface.co/acme/demo/`
- `https://hf.co/acme/demo/`
- `http://hf.co/acme/demo/`

A dataset connection accepts `https://huggingface.co/datasets/acme/demo/`
and a space `https://huggingface.co/spaces/acme/demo/`, each with the
same five alternate origins. A bucket connection accepts
`https://huggingface.co/buckets/acme/demo/` and the same five —
`http://huggingface.co/buckets/acme/demo/`,
`https://www.huggingface.co/buckets/acme/demo/`,
`http://www.huggingface.co/buckets/acme/demo/`,
`https://hf.co/buckets/acme/demo/` and `http://hf.co/buckets/acme/demo/`
— as spellings of `hf://buckets/acme/demo/`. A loopback `endpoint` (the
hermetic-test seam) accepts exactly its own shape, path included —
`http://127.0.0.1:8080/acme/demo/`, or
`http://127.0.0.1:8080/buckets/acme/demo/` for a bucket — and no
`huggingface.co` twin. The
`http://`, `www.` and `hf.co` forms are spellings only: an alias rule
selects inbound addresses, and every request this connection sends goes
to its configured endpoint over the transport that endpoint names.

The `?revision=` pin rides through a generated rule, so
`https://huggingface.co/acme/demo/config.json?revision=main` reaches the
plugin as `hf://models/acme/demo/config.json?revision=main`, and results
— pinned `list` children, `versioned_address` — project back onto the
caller's spelling with the pin intact. Any other query key makes the
generated rule stand aside and the address falls through to whatever
else routes it, normally `NoRoute`: the shared carried-query allowlist
exists so a credential-bearing URL is never re-served with a connection's
own credentials, and it admits only the version selectors the backends
read. A carried key this backend does not read (`?versionId=`) rides
through the rule unchanged and is refused by the backend with
`InvalidArgument`, exactly as on `hf://`. On a bucket spelling every
carried key, `?revision=` included, reaches the plugin and is refused the
same way: a Storage Bucket has no revisions to pin.

A spelling names exactly the address its canonical form names: the
repository root and the paths beneath it. The Hub's web-view and download
URLs are not unwrapped — `https://huggingface.co/acme/demo/blob/main/config.json`,
`…/resolve/main/config.json` and `…/tree/main/weights` are read as the
in-repository paths `blob/main/config.json`, `resolve/main/config.json`
and `tree/main/weights` at the connection's default revision, which
normally answers `NotFound`; write such an address as
`https://huggingface.co/acme/demo/config.json?revision=main` instead. A
download link's `?download=true` is not a carried key, so for
`https://huggingface.co/acme/demo/resolve/main/config.json?download=true`
the generated rule stands aside and the address falls through to
whatever else routes it — normally `NoRoute`, or an `http` connection
that covers the origin. `https://huggingface.co/api/…`, the search
pages, and namespace pages name different resources and are never
aliased. For the same reason a model whose namespace is `api`,
`buckets`, `datasets`, `models` or `spaces` gets no web spelling: those
are the site-root segments this plugin already addresses something else
under — its bucket, dataset and space spellings and its API requests —
so the prefix such a model would derive names one of those rather than
any model (the Hub reserves the names, so no such model exists); its
`hf://` root is unaffected. The spellings are a property of a connection, so a Hub URL
for a repository no connection serves matches no generated rule and
falls through the same way — normally `NoRoute`. The repository id is
matched as configured — only the host is case-folded — so
`https://huggingface.co/Acme/Demo/` matches no rule for a connection
configured as `acme/demo`.

An `http` connection rooted at the site origin (`https://huggingface.co/`)
does not outrank a generated repository rule: the rule is the more
specific prefix, so repository URLs still reach this plugin, and only
the addresses the rule declines fall through to that connection. An
`http` connection rooted at or below the repository prefix is at least
as specific and takes those addresses instead.

Authorization is untouched. Policy evaluates the caller-supplied address
before alias resolution, so a grant on `hf://models/acme/demo/` does not
cover `https://huggingface.co/acme/demo/`; each origin is its own scope,
granted alongside the canonical form exactly as for an alias you author
by hand.

## Layer-to-API mapping

A repository connection maps as follows; the bucket mapping sits under
"Storage Buckets".

| Layer slot | Hub endpoint |
|---|---|
| `stat` | `POST /api/{plural}/{repo_id}/paths-info/{rev}` (repo root: `GET …/revision/{rev}`). Requesting `MTIME`, `VERSION`, `SYSTEM_METADATA` or a versioned address sends `expand=true` and reports `versioned_address = …?revision=<lastCommit.id>` for files. Without expansion, a 40-hex sha the caller pinned is echoed and a ref such as `main` is not; the repository root answers `None`. |
| `read` | `GET /{resolve_prefix}{repo_id}/resolve/{rev}/{path}` |
| `list` | `GET /api/{plural}/{repo_id}/tree/{rev}/{path}` (`recursive=true` server-side; `Link: rel="next"` pagination followed in-backend, same-origin only). Requesting the same fields or a versioned address sends `expand=true` and pins each file with its `lastCommit.id`; directories answer `None`. The Hub answers a tree lookup of a file path and of a missing path alike (`404`), so a `404` on a sub-path is followed by one `POST …/paths-info/{rev}` of the prefix: a file there is a type mismatch (`InvalidArgument`), an answer naming some other path is `Internal`, anything else stays `NotFound`. |
| `list_stream` | The same tree walk, yielding one decoded Hub page at a time and following `Link: rel="next"` only as the consumer advances. |
| `list_versions` | `GET /api/{plural}/{repo_id}/commits/{rev}` |
| `get_latest_version` | `GET /api/{plural}/{repo_id}/revision/{rev}` (+ paths-info for file facts) |
| `write` | `POST /api/{plural}/{repo_id}/preupload/{rev}` classifies the file; under `IfDestExists::Fail` or `MatchEtag`, `GET …/revision/{rev}` reads the branch head and `POST …/paths-info/{head}` (`expand: false`) the destination; for `uploadMode = lfs`, `POST {endpoint}/{resolve_prefix}{repo_id}.git/info/lfs/objects/batch` (`application/vnd.git-lfs+json`; operation `upload`, transfers `basic` and `multipart`, `hash_algo` `sha256`, the content's sha256 and size, `ref.name` the revision) answers the upload plan, then one `PUT` of the whole content to the upload href, or one `PUT` per part followed by a completion `POST {"oid", "parts": [{"partNumber", "etag"}]}` to that href, then a verify `POST {"oid", "size"}` when the plan offers one; `POST /api/{plural}/{repo_id}/commit/{rev}` (`Content-Type: application/x-ndjson`, a `header` line then one `file` line carrying a regular file's content as base64, or one `lfsFile` line carrying an LFS file's `path`, `algo: sha256`, `oid` and `size`; the Hub may also append a line to `.gitattributes` in that commit, see "Classification by `preupload`") publishes the commit; an inline commit answered `400` as binary content is followed by the LFS requests above and a second commit carrying the `lfsFile` line; `POST …/paths-info/{commitOid}` with `expand: true` reads the entry the result reports, with its last-commit id, title and date (a read-back the Hub refuses or answers empty is replaced by the committed facts, never reported as a write failure). A byte-identical rewrite stops after `preupload` (and after the precondition check, when there is one) and reports the entry at the head, read with `expand: false` and so without `mtime` or `hf.last-commit.*` (see "Writes are commits"). A `Body::Stream` that ends within its first 10 MiB sends these same requests. A longer one sends `preupload`, `GET …/revision/{rev}` and `POST …/paths-info/{head}`, `GET /api/{plural}/{repo_id}/xet-write-token/{rev}`, the `hf-xet` upload to the Xet content store, and the `commit` with one `lfsFile` line, and no Git LFS batch (see "Streamed repository writes"). |
| `delete` | `GET …/revision/{rev}` reads the branch head `H`, then `POST …/paths-info/{H}` the destination there; a missing file ends here with `Ok(())`. Otherwise `POST …/commit/{rev}` with a `header` line naming `parentCommit: H` and one `deletedFile` line, under `if_match` or not: a `deletedFile` at a path another writer has since turned into a directory would remove that tree, and the head check turns that race into a `412` the plugin re-judges at the new head. |
| `copy` | `GET …/revision/{rev}` reads the branch head `H`; `POST …/paths-info/{H}` the source (at the pinned revision when the source address carries one). A regular file ends here with `Unsupported`. For an LFS file, `POST …/paths-info/{H}` the destination together with each directory path above it, `POST …/preupload/{rev}` for the destination's ignore classification, then `POST …/commit/{rev}` naming `parentCommit: H` with one `lfsFile` line naming the destination path and the source's `oid` and `size`; no LFS batch call and no upload. `POST …/paths-info/{commitOid}` (`expand: true`) reads the entry the result reports. A destination that already holds the object ends after the two lookups with no commit. |
| `rename` | `GET …/revision/{rev}`, `POST …/paths-info/{H}` for the source, `POST …/paths-info/{H}` for the destination together with each directory path above it, `POST …/preupload/{rev}` for the destination's ignore classification, then one `POST …/commit/{rev}` naming `parentCommit: H`, with a `deletedFile` line for the destination when a file is there and one `file` line carrying `path` and `oldPath` and no content. |
| `write_stream` | The `write` row, whatever the body kind. On a connection that does not write: no request, `Unsupported` before the request is judged (the bit is false). |
| `watch_directory` | No request: `Unsupported`, answered by the layer for a repository connection before the prefix or the options are read (the bit is false; the Hub publishes a change feed for Storage Buckets only). |
| `write_redirect`, `create_directory`, `delete_directory`, `update_metadata` | No request: `Unsupported` (the trait defaults; the matching bits are false). |

### Content cache routing

The revision, tree, and commits API GETs, and a bucket's info and tree GETs,
route as metadata through the content cache (`Cache-Control: no-cache,
no-store`, so a bearer-authorized answer is never stored). `POST paths-info`,
which serves `stat` on a repository and a bucket alike, brackets every
guarded write and every delete, looks up both ends of a repository copy or
rename, and looks up the source of a bucket copy or rename, stays direct:
it carries
a body, the reference cache's nginx bypasses and never stores any write-method
request, and the client-library reference proxies only `GET` and `HEAD`, so
routing it through the cache would spend a body-carrying round trip for no
cache benefit. Resolve GETs and their same-origin hops also route as metadata;
off-origin LFS CDN hops route as payload data. The bearer token is attached
before transmit-time routing, while an off-origin CDN hop carries only its
completed signed URL. The connection-time `/api/whoami-v2` credential check
stays direct. The write side is write-class traffic: `POST preupload`,
`POST commit`, the Git LFS batch `POST`, every upload `PUT` to a URL the batch
answer supplies, and the LFS completion and verify `POST`s always go direct,
whatever cache is configured, and no proxy ever sees a commit body or an
uploaded byte; the bearer rides them only when the URL is on the connection's
own endpoint, so an off-origin upload URL carries none. A write token's
`GET` (a bucket's `…/xet-write-token`, a repository's
`…/xet-write-token/{rev}`) and a bucket's `POST …/batch` (a write's, a
delete's, a copy's and both of a rename's) are write-class traffic too and
always go direct, and so are the requests of a bucket write's served
check, which the plugin sends to the Xet content store itself (`GET
{casUrl}/v1/reconstructions/{hash}` and, after a `404`, the same route
for a segment that is no hash), so that no cache stands in for the
store's own answer; an upload to the Xet content store, a bucket write's or a
streamed repository write's, is made by the `hf-xet` client
on its own HTTP/1.1 connections, which the plugin's cache routing never sees.
Observed behaviour of the content store: the client's requests to `casUrl`
carry the store's token, and each xorb goes to the URL an upload grant names
without it (see "Threat model"). The head
`GET …/revision/{rev}` a guarded write or any delete reads is the same metadata
GET `get_latest_version` makes, so with a
cache configured it takes the cache route with `no-cache, no-store` like
every other API GET. A bucket delete's prefix probe is a tree GET and routes
the same way. The events stream of a bucket watch always goes direct, as does
the one bucket-info `GET` a watch sends when the events route answers `404`
or `410`: a stream that stays open for twenty minutes cannot pass a hop that
buffers or idles out, and that lookup must be the Hub's own answer. Against an `https://`
cache the cache-routed client negotiates `h2` or `http/1.1` by ALPN and stays
on HTTP/1.1 for a plain `http://` cache URL.

A request to a plain-`http://` URL, whether a Hub endpoint or a hop it
redirects to, never uses the cache: it goes direct, because no cache can tell
a cleartext origin from a rewritten `https://` one (see
[Content cache](../configuration.md#content-cache-usd-content-cache)).

For LFS responses with a SHA256 identity and an explicit CDN `Expires` grant,
the connection retains up to 128 signed URLs for at most 60 seconds, stopping
reuse 30 seconds before the grant expires. Each read first resolves against
the Hub with metadata caching disabled; only a matching content hash, size,
resolve address, range, and bearer can reuse a grant. Bearer changes clear the
retained URLs. A rejected reused URL is evicted and the freshly resolved URL
is tried once. Signed query fields remain part of the proxy's cache key. A
bucket read is retained the same way: its grant is keyed by the bucket
`resolve` URL and the Xet-hash etag the `302` reports, and the off-origin hop
onto the Xet bridge CDN is the data-class hop.

A CDN hop never carries `If-Match`: the plugin settles `if_match` against the
identity the resolve reports, before any CDN hop. usd-content-cache's default
policy stores only a `GET` carrying `If-Match`, so it fetches every CDN read,
pinned or not, from the CDN; caching pinned Hugging Face reads is being
designed. A cache configured to store unpinned reads as well keys them on the
retained signed URL.

Every API, resolve, and CDN hop makes one attempt. The host `retry` layer
owns retries and replays the authorized resolve chain when a read fails. It
keeps its own budget whether or not the content cache is configured; set
`max_attempts` and `max_delay_ms` on that layer to change it. Without that
layer a dropped cache connection or retryable 5xx fails on its first attempt. A rejected reused CDN grant can still fall back once to the
fresh URL obtained by that read's successful authorization. A commit is the
one request the plugin never leaves to a retry wrapper: a commit whose answer
was lost, or answered with a 5xx, is reconciled against the branch head when
the write carried no precondition, and otherwise reported as
`CommitAmbiguous`, never as `Transient` (see "Writes are commits"). The
events stream of a bucket watch is the other exception: the plugin reconnects
it itself (see "Reconnecting and `Lapsed`").

Each cache-routed hop emits a `huggingface: content-cache response` debug
event with `content_cache.status`, `content_cache.via`, `content_cache.age`,
`http.method`, `http.version`, and the redacted origin `url`. Signed query
fields are omitted. Direct requests (`whoami-v2`, `paths-info`, `preupload`,
`commit`, the Git LFS batch, upload, completion and verify requests, the
`xet-write-token` request of either root kind, a bucket's `batch`
requests, and a bucket watch's events `GET` and bucket-info lookup) emit
none, and the `hf-xet`
client's requests to the content store are not the plugin's to report.

paths-info reports a missing path as `200` with an **empty array**;
the plugin maps that to `NotFound`. On a repository, `stat` treats a
trailing slash as a hint only — paths-info answers the entry's real kind
either way.
`list_stream` walks the native same-origin `Link` cursor lazily, retaining
one provider page and a fixed-size continuation-cycle window; no caller
paging field exists, so a bounded collection stops pulling and is reported
as truncated rather than hiding the tail. `list_versions` follows the Hub's
commit-history `Link` cursor privately and streams the result. For repository stat and list, `MTIME`, `VERSION`, `SYSTEM_METADATA` or `versioned_address=true` requests the Hub's `expand=true`. Expansion adds per-entry last-commit facts at extra provider cost. Requesting only `CONTENT_TYPE` leaves expansion off.

Versioning is the git model: **versions are repository commits.**
`list_versions` returns the commit history of the connection's default
revision (newest first) — an address pin selects a version and never
filters the walk, so a pinned input still sees the full history. Each
entry is pinned onto the input address and carries only truthful
per-commit facts (`version`, `mtime`, `modified_by`, the commit title
as `hf.commit.title` system metadata) — per-commit file size/etag are
unknown to the commits API and never fabricated. Adjacent versions of
a file may be byte-identical, and a pin predating the file answers
`NotFound` on dereference. `get_latest_version` resolves the effective
revision to its immutable commit sha, reads the entry at that sha, and
returns the object pinned to it — so the reported `version`, the entry
facts, and the pinned address are one consistent snapshot even if the
ref advances mid-call, and the address matches the form `list_versions`
emits. Every `list_versions` and `get_latest_version` entry returns
`versioned_address` equal to its own `?revision=<sha>` address.
`get_latest_version` pins the resolved head sha while `stat` and `list` pin
`lastCommit.id` — both immutable, and different strings for one entry. A
`write` is one more commit in that history: its result carries the new
commit's id as `version`, and the commit's summary is what
`list_versions` reports as `hf.commit.title`.

## Identity, streaming, and redirects

The SPI etag is the LFS content sha256 for LFS-backed entries (the
`resolve` 302 reports the same value in `x-linked-etag`) and the git
blob oid otherwise (the non-LFS `resolve` answer reports it as
`ETag`), so a `stat → read if_match=etag` round-trip holds on both
paths. Tree and paths-info results declare these content-addressed LFS and Git
object ids `Strong`. Direct reads derive strength from the standard HTTP
`ETag` syntax: a conformant quoted tag is `Strong`, an explicit `W/` tag is
`Weak`, and a bare or malformed tag is `Unspecified`. LFS entries also carry a
`sha256` checksum. Direct-read response headers such as `x-repo-commit` are
republished as system metadata; credential/session headers never are.

Whole-object and open-ended ranged reads stream. When the requested data is
longer than one part, the plugin can fetch it with parallel ranged GETs.
For a complete object, the plugin checks the assembled bytes at EOF using the
Hub's LFS SHA-256 when available, or a valid `Content-MD5` from the initial
response. A mismatch ends the stream with `ContentChecksumMismatch`.
Partial reads skip this check. Bucket Xet identifiers remain object identities.
When the Hub response varies on `Authorization`, the reader finishes on the
initial response even if the connection token changes. For a split read, each
request to the Hub, including grant renewal, must carry the credential used by
the original Hub request. A change ends the read with `ObjectModified`.
Ranged requests follow relative Hub redirects with that credential and the
original validator. To accept a different Hub path, the reader requires a
repeated Git object ID or SHA-256 ETag, or a matching content hash supplied by
the Hub on the redirect. A redirect to a CDN requires a matching Hub-issued
content identity. The CDN receives the guarded range without the Hub bearer.
If the CDN redirects the range probe or rejects it with HTTP 400, 401, 403, 404, 410, or 416,
the read finishes on its original response. If a reused grant redirects a later
part or returns one of those statuses, the plugin requests one fresh grant from
the Hub for that range. The Hub must repeat the original LFS or Xet content
hash, and the CDN response must satisfy the original HTTP validator. If the
fresh request receives one of those statuses, the read fails. After a
successful range, later parts reuse the replacement URL.
A CDN read without a Hub-issued content hash or with a cache-routed
final URL finishes on the original response. If a direct CDN read renews onto
the cache route, it fetches the unread suffix in one guarded request.
Cache-routed Hub reads also use one stream. See
[Parallel ranged reads](../configuration.md#parallel-ranged-reads) for the
part size, concurrency limit, and validator requirements.

A closed range
buffers under the smaller of the range length and the caller's
`max_bytes`, so a large range with a small cap cannot allocate the
whole range before the cap is enforced. An over-cap read is refused with
`ReadCapExceeded`. An origin that answers a
ranged request with `200` is refused with `Unsupported` before any
body is buffered, and a `206` whose `Content-Range` does not select
the requested interval is refused rather than returning bytes from the
wrong offset. Inverted ranges are refused at the plugin boundary with
`InvalidArgument`. Reads honor cancellation mid-body.

`resolve` answers with `3xx` redirects and the plugin **follows them
in-process** rather than delegating a `ReadResult::Redirect` to the
host follower. A **same-origin** hop (often a relative `Location`: the
resolve-cache path for non-LFS files, or a renamed repository) is
followed with the bearer re-attached; an **off-origin** hop is the
signed CDN URL for an LFS file, followed **without** a bearer (its
signature is the grant), and a later hop back to the Hub's origin carries
the bearer again. The chain is bounded to five hops. Every `http` or
`https` target is followed, whatever its host or port, because a hop that
leaves the Hub's origin has no credential to disclose. Two targets are
refused for what they would fetch: a scheme other than `http` and `https`
(notably `file://`), and a cloud instance-metadata endpoint, whether it is
written as one or is a name that resolves to one on the direct route, so a hostile
endpoint cannot steer the read at a local file or at the instance's own
credentials. Any other host this process can reach, one on its private
network included, can be the target of such a hop; where that matters,
restrict the process's egress. A read hop that leaves the Hub's origin
sends no Hub bearer and no request body; of the caller's request it still
sends the byte range that was asked for, on a cleartext hop too. An upload
is held to a narrower rule on its transport, because it sends the caller's
data as its body: the batch endpoint chooses the destination, and an
off-origin one must be `https`, with `http` to a loopback host admitted
only when the configured endpoint is itself cleartext loopback. The
caller's `if_match` and a whole-object `max_bytes` settle
against the 302's `x-linked-etag`/`x-linked-size` (for a bucket, `x-xet-hash`; see below) before the CDN is
fetched; an object exceeding `max_bytes` is refused with `ReadCapExceeded`.

Following in-process (rather than delegating a redirect) is what keeps
the read's reported identity consistent with `stat`: the LFS canonical
etag is the content sha256 the 302 carries in `x-linked-etag`, which
the CDN response itself does not carry, so only an in-process follow
can report it. For an LFS read the returned `ObjectInfo` therefore
takes its etag, size, `sha256` checksum, and `x-repo-commit` version
from the 302's linked headers, while the byte stream comes from the
CDN response.

A bucket read walks the same chain: `GET /buckets/{namespace}/{name}/resolve/{path}`
answers a `302` onto the Xet bridge CDN carrying `x-linked-etag`,
`x-linked-size` and `x-xet-hash`, the plugin takes the identity from
`x-xet-hash` (the quoted `x-linked-etag` is the same hash and stands in
only when the explicit header is absent), settles `if_match` against it
before the hop, and the CDN serves ranges (`206`). The returned
`ObjectInfo` carries the Xet content hash as a `Strong` etag and as
`hf.xet-hash` system metadata, with no `sha256` checksum and no `version`
(see "Storage Buckets").

## Writes are commits

This section is the repository path, where every write ends in a
commit. A Storage Bucket has no commits: its writes bind content
through the bucket's batch endpoint, as described under "Writes and
deletes" in "Storage Buckets". Both upload through the Hub's Xet
content store, a bucket always and a repository for a streamed body
longer than 10 MiB.

A repository connection that carries a token, serves a branch, and is
not configured `read_only` implements `write`, `write_stream`,
`delete`, `copy` and `rename`. Every
mutation is one git commit on the connection's `revision`, made with
the Hub's commit API: `POST …/preupload/{rev}` classifies the file, a
file the Hub classifies as `lfs` is uploaded through the Hub's Git
LFS batch API (see "Git LFS uploads") or, for a streamed body longer
than 10 MiB, through the Xet content store (see "Streamed repository
writes"), and one NDJSON `POST
…/commit/{rev}` publishes it atomically — a regular file inline in a
`file` line, an LFS file as an `lfsFile` line naming the object just
uploaded — and `writes_are_atomic` is true because the Hub applies a
commit whole or not at all. The commit is the version.
`WriteResult.info.version` is the new commit's id (the same string
`list_versions` lists and `get_latest_version` pins),
`versioned_address` is `None` on this backend's write results, and the
entry's etag is the identity `stat` reports for it, declared `Strong`:
the git blob oid of the bytes written for a regular file, their sha256
for an LFS file. Size, `mtime` and the `hf.*` system metadata come from
one `POST …/paths-info/{commitOid}` after the commit, sent with
`expand: true` so the Hub includes the entry's last-commit facts:
`mtime` is that commit's date, and `hf.last-commit.id` and
`hf.last-commit.title` name it. The result therefore carries what
a `stat` requesting `MTIME` and `SYSTEM_METADATA` reports for the path while that commit is
the last to touch it, except `versioned_address`. Every lookup made
before the commit, and the one a lost answer is reconciled with, is
sent with `expand: false`: it judges the entry's kind and etag only.
That read-back cannot fail a write that has landed: when the Hub
refuses it or answers it empty, the failure is logged at debug and the result is
built from the facts the plugin already holds about the file it
committed — a regular file's git blob oid as a `Strong` etag and as
`hf.oid`, an LFS file's sha256 as a `Strong` etag and as its `sha256`
checksum, the size, `ObjectKind::File`, and the commit id as `version`
— with no `mtime`, no `hf.last-commit.*` and no `versioned_address`.

```toml
[[ovstorage.connections]]
backend_kind = "huggingface"
display_name = "demo-model"
config = { repo_id = "acme/demo", revision = "main" }
credentials = { token = "${HF_TOKEN}" }
```

With a write-scoped token that connection advertises the write bits;
add `read_only = true` to the `config` table to keep it on the read
set whatever the token can do.

### Two phases: cancellation stops at the send

Every mutation runs in two phases. Everything before the commit — the
refusals below, `preupload`, loading or uploading the bytes, the
precondition at the branch head, the byte-identical elision — is raced
against the caller's cancellation token and can be abandoned at any
point: nothing on the branch has changed (an LFS object uploaded and
never committed is referenced by nothing), so a cancelled preparation
answers `Cancelled` with nothing to reconcile. An inline commit the Hub
refuses as binary content applied nothing, so the LFS upload that
follows it is preparation again and is raced the same way. The commit
phase is not raced. Cancellation is re-checked immediately before every commit
`POST` — the first send and each re-armed send after a `412` alike —
and a token already cancelled
there answers `Cancelled` with no commit sent. A commit that has been
sent is always settled: its answer is read, or reconciled when the
answer is lost (see "A commit whose answer is lost"), and that outcome
is the one reported, whatever the token does meanwhile. A caller that
cancels late may therefore still receive the write's success, its
`Conflict`, or its `CommitAmbiguous`; it never receives `Cancelled` for
a commit whose fate is unknown, because a commit abandoned mid-flight
is exactly the one a retry turns into a duplicate. `delete`, `copy` and
`rename` follow the same discipline.

A streamed body longer than 10 MiB has a phase between the two: its
upload to the Xet content store. It is not abandoned mid-call the way
the preparation is, because the `hf-xet` client's calls must run to
their end; it honours cancellation itself instead, before the upload
starts, between and during the chunks, and up to the client's commit at
the store, and answers `Cancelled` with nothing committed (see "Streamed
repository writes"). The client's commit at the store is settled once
begun; the Hub commit that follows is the commit phase above.

### What is refused before the wire

On a connection added without a token the layer refuses `write`,
`write_stream`, `delete`, `copy` and `rename` with `Unsupported` before
the body or the wire is touched:
the connection has no credential a mutation could carry, and its root
advertised no write bit. The refusal names the missing token — `this
huggingface connection was added without a token, so it cannot write`,
`cannot delete`, `cannot copy` or `cannot rename` — with a next action
that names the root's kind:
`add the connection with a write-scoped token to modify the repository`
on a repository root, `add the connection with a write-scoped token to
modify the Storage Bucket` on a Storage Bucket root. On a tokened
repository connection the backend judges a write in the order that
spends the least, and each of these refusals happens before any request
reaches the Hub (a Storage Bucket write has its own, shorter list under
"Writes and deletes"):

- an address carrying `?revision=` → `InvalidArgument` (a pin is a
  read modifier; a commit lands on the configured revision);
- the repository root, or a directory address (trailing slash) →
  `InvalidArgument` with the message `write target is a directory`;
- a non-empty `user_metadata` map → `Unsupported`. The Hub stores no
  per-object user metadata, so the keys are refused rather than
  silently dropped; `opts.message` is not affected, because it has a
  native slot (see "Messages");
- the connection gate: a `read_only` connection, a 40-hex commit sha,
  or a `refs/…` revision → `Unsupported` with a next action (drop the
  key; configure a branch name). The gate and the advertised set are one
  predicate over the parsed configuration — the same test that lowers
  the capability bits answers the refusal, so the two cannot drift, and
  a host that honours the bits never reaches it. The gate runs before
  the body is inspected, so a `Body::LocalFile` is never opened and a
  `Body::Stream` never pulled on such a connection. The `write_stream`
  slot applies the same gate before the request is judged at all,
  matching `supports_write_stream = false` on such a root.

`Body::Bytes`, `Body::LocalFile` and `Body::Stream` are accepted, on
`write` and on `write_stream` alike. A stream is pulled only once every
refusal above has passed; the Layer contract forbids spooling one to
learn its size or its identity, so it is read ahead a bounded prefix
and, past it, uploaded as it is read (see "Streamed repository
writes"). After its first pull no answer of the plugin's own to a
streamed write is `Unsupported`; an error the stream itself yields is
returned with the code its source gave it.

The layer hands a
local file through unchanged — it is not converted into a stream — and
the plugin reads it only once the connection gate has passed: the size
and the first 512 bytes are sampled ahead of `preupload`. A path the
Hub classifies as a regular file is then read whole for the commit. A
path it classifies as LFS is read twice and never held whole in memory:
one digest pass reads the file sequentially to compute the sha256 and
size the batch request announces, and one upload pass streams it to
the upload URL in bounded slices, hashing the bytes again as they
leave. The bytes committed must be the file the Hub classified: the
full read, or the digest pass, must have the same size and the same
leading bytes as the sample, or the write answers `ObjectModified` with
the message `the local file changed while it was being written` and no
commit is sent. The file's size is checked again before the upload
pass begins, and a size that differs answers `ObjectModified` with the
message `the local file changed while it was being written`; the
digest and byte count of the uploaded stream must equal the digest
pass's, or the write answers `ObjectModified` with the message `the
local file changed while it was being uploaded` and no commit is sent.
A change past the sampled prefix cannot alter the classification — the
Hub judged the size and the first 512 bytes, and both still hold — so
such a regular file is committed as read. A file the plugin cannot
open or read, on either pass, is `InvalidArgument`, a fault in the
caller's argument rather than in the Hub.

### Classification by `preupload`

`POST /api/{plural}/{repo_id}/preupload/{rev}` carries
`{"files": [{"path", "size", "sample"}]}`, `sample` being the base64 of
the file's first 512 bytes, and the Hub answers how it would take the
path: `uploadMode` (`regular` or `lfs`, from the repository's
`.gitattributes`, the sample and the declared `size`), `shouldIgnore`
(the repository's ignore rules exclude the path), and the `oid` of the
content already at the path when there is one — a regular file's git
blob oid, an LFS file's sha256.

Observed behaviour of the Hub on a path no `.gitattributes` pattern
tracks: with a sample it reads as text, a declared size up to
10,485,760 bytes is `regular` and a larger one is `lfs`; with a sample
it reads as binary, a declared size up to 100,000 bytes is `regular`
and a larger one is `lfs`; an empty sample is read as not binary. A
path a pattern tracks was classed `lfs` at 10 bytes. The classification
sees no more of the content than the sample, so the declared size is
taken as given. The plugin always declares the file's real size and
sends its first 512 bytes. A streamed body longer than 10 MiB is the
one exception: its size is not known when it is classified, so the
plugin declares the caller's `size_hint`, or the bytes read so far,
either of which is above 10,485,760 bytes and so classed `lfs` whatever
the sample.

- `shouldIgnore` → `InvalidArgument`. The Hub's own client silently
  drops such a file from the commit; the plugin refuses instead, so a
  write neither reports success for a file that client would never
  create nor creates it. A `copy` and a `rename` ask the same
  classification for their destination and refuse an ignored one the
  same way, before any commit. Observed behaviour of the Hub: the
  classification is advisory. The commit endpoint accepts a file at an
  ignored path and keeps it, and the classification does not follow
  git's matching in every case (a `dir/` pattern did not exclude
  `dir/x`). The refusal is the plugin's policy, shared by `write`,
  `copy` and `rename`: it keeps the plugin in step with the Hub's
  client, and it is not a guard against a lost file.
- `uploadMode = regular` → committed inline. The `file` line carries
  the content as standard base64 with `"encoding": "base64"`. The
  classification reads only the declared size and the first 512 bytes,
  and the commit can refuse content the classification passed.
  Observed behaviour of the Hub: a 154,112-byte file whose first 512
  bytes are text and whose remainder is random bytes was classed
  `regular`, and its inline commit was refused with `400`, no
  `x-error-code`, and an `error` text opening `Your push was rejected
  because it contains binary files`; an inline commit of 153,600 random
  bytes was refused the same way, and a 1,536-byte binary file was
  accepted inline. The plugin answers that refusal once by the LFS
  path: the bytes it already holds are digested, uploaded as under
  "Git LFS uploads" and committed as one `lfsFile` line, so arbitrary
  bytes round trip. A guarded write's
  precondition is judged again at the branch head before the upload,
  and that head is the `parentCommit` of the second commit;
  cancellation is honoured again until that commit is sent. The refusal
  is recognised by those opening words in the `x-error-message` header
  or the body's `error` string and by nothing else, and the Hub's text
  is never reported. The result is an LFS entry: its etag is the
  content's sha256. A payload the Hub will not take answers `413`,
  mapped to `Unsupported`: a backend limit, not malformed input.
- `uploadMode = lfs` with a non-empty file → uploaded with Git LFS,
  then committed as one `lfsFile` line carrying the `path`, `algo:
  sha256`, the content's sha256 as `oid`, and the `size` (see "Git LFS
  uploads"). The Hub reports that sha256 as the entry's `lfs.oid`, and
  `stat` and the write result report it as the etag.
- any other `uploadMode`, or none, with a non-empty file → `Internal`
  with the message `Hugging Face preupload answered an unrecognised
  upload mode`, and no commit is sent. For a non-empty file only
  `regular` and `lfs` are read as permission to commit; an answer this
  plugin does not recognise is a Hub answer it cannot act on, never a
  licence to guess.
- An empty file is always committed inline as a regular blob, whatever
  `uploadMode` says and whatever pattern its path matches, as the Hub's
  client does.
- A streamed body longer than 10 MiB is committed as one `lfsFile` line
  whatever `uploadMode` says; `shouldIgnore` refuses it like any body,
  and an `uploadMode` that is neither `regular` nor `lfs` is
  `Internal`.

Observed behaviour of the Hub: when no `.gitattributes` pattern tracks
the path, the Hub appends the line `<path> filter=lfs diff=lfs
merge=lfs -text` to the branch's `.gitattributes` in the same commit as
the `lfsFile` line, so that file's content, etag and last commit change
with the write. A path a pattern already tracks (a `*.bin` path was
observed) leaves `.gitattributes` unchanged. A `delete` of the written
file leaves the line in place, and while the line is present
`preupload` classes the path `lfs` (observed for a 366-byte text
file). The plugin sends no line for `.gitattributes` and never removes
one. A streamed body longer than 10 MiB is always an `lfsFile` line, so
at a path no pattern tracks it always has this effect.

### Git LFS uploads

A non-empty file the Hub classifies as `lfs` is uploaded before it is
committed, through the repository's Git LFS batch API — the protocol
the `huggingface_hub` client speaks for an LFS file, which the Hub
accepts on Xet-backed repositories as well. For bytes, a local file
and a stream that ends within its first 10 MiB the steps run in the
order that spends the least, and nothing is uploaded before the write is
judged: the precondition is settled at the branch head first (see
"Preconditions are a compare-and-swap on the branch head"), then the
digest pass computes the sha256 and size, then a byte-identical
rewrite is elided (see "Byte-identical rewrites commit nothing"), and
only then is the Hub asked where the bytes go. A write refused for a
precondition, or for any reason under "What is refused before the
wire", sends no batch request and no byte. A longer stream sends no
batch request at all.

1. `POST {endpoint}/{resolve_prefix}{repo_id}.git/info/lfs/objects/batch`
   with `Accept` and `Content-Type: application/vnd.git-lfs+json`, the
   bearer, and the body `{"operation": "upload", "transfers": ["basic",
   "multipart"], "objects": [{"oid": "<sha256>", "size": N}],
   "hash_algo": "sha256", "ref": {"name": "<revision>"}}`. The `xet`
   transfer is never offered. Observed behaviour of the Hub: offered
   `xet`, the batch names that transfer and its upload action points at
   the repository's `xet-write-token` route. The plugin reaches that
   route itself for a streamed body longer than 10 MiB and offers
   nothing here. The answer names the transfer and, per
   object, its `actions`.
2. An object answered with no `actions` is one the Hub already stores:
   nothing is uploaded, and the write goes straight to the commit. An
   object answered with an `error` is `InvalidArgument` with a sentence
   that names only the error's numeric code — the Hub's own text is
   never echoed — and nothing is uploaded or committed.
3. A basic transfer is one `PUT` of the whole content to
   `actions.upload.href`, with an explicit `Content-Length`. A
   multipart transfer is announced by a string `chunk_size` in the
   action's `header` map beside the part URLs, each under an all-digit
   key the plugin reads as a decimal part number, leading zeros not
   significant (the Hub was observed to send five-digit zero-padded
   keys, `00001` to `00020` for twenty parts); the plan is checked
   before the first `PUT` — `chunk_size` above zero, the part numbers
   exactly 1 to N, each once, with N the size divided by `chunk_size`
   rounded up — and a plan that fails the check is
   `Internal` with the message `Hugging Face LFS batch answered a
   multipart plan this plugin cannot follow`, with no `PUT` sent. Each
   part is one `PUT` of its slice, in order, with an explicit
   `Content-Length`; the `ETag` of each answer is kept verbatim, quotes
   included, and a part answered without one is `Internal`. The parts
   are then completed with one `POST` to `actions.upload.href` carrying
   `{"oid": "<sha256>", "parts": [{"partNumber": 1, "etag": "…"}, …]}`
   under the LFS content type. Observed behaviour of the Hub: an object
   of up to 16,000,000 bytes is answered with the basic transfer, and a
   larger one with the multipart transfer under `chunk_size`
   `"16000000"`.
4. When the answer offers `actions.verify`, one `POST` to its `href`
   with `{"oid": "<sha256>", "size": N}` closes the upload. Observed
   behaviour of the Hub: a basic answer offers `actions.verify`, and a
   multipart answer does not.
5. The commit carries one `lfsFile` line, and a `412` re-arm re-sends
   the commit alone: the object is uploaded once, however many times
   the branch moves.

Every href the batch answer supplies — the upload href, each numbered
part URL, the verify href — is judged before any request is sent to
it: an href on the connection's own origin, or an `https` href, is
used; `http` to a loopback host is admitted only when the configured
endpoint is itself cleartext loopback — the hermetic-test seam — so
with the production `https` endpoint only `https` or same-origin
targets are used (see "Threat model"). A refused href is
`PermissionDenied`, its message ending `only https or same-origin
targets are used`, and no `PUT` is sent; an href carrying userinfo is
refused before any request as `Internal`, with the message `Hugging
Face LFS batch answered an upload target carrying credentials`, so a
request to an off-origin target carries no `Authorization` header of
any kind. The bearer is attached
to an href only when it is on the connection's own endpoint — a
same-origin completion or verify URL carries it, an off-origin
presigned `PUT` never does, its signature being the grant. The entries
of an action's `header` map are read for the multipart plan and are
not forwarded to any request. A `3xx` answer from any href is
`Internal` with the message `Hugging Face upload target answered a
redirect, which this plugin does not follow`; the upload client never
follows one. A non-`2xx` answer to a `PUT`, the completion or the
verify maps through the status table under "Error mapping" — an
off-origin target's answer by its status alone, its headers never read
as Hub semantics, so a store's `401` is `PermissionDenied` — a
non-`2xx` batch answer likewise, and a `2xx` batch answer whose body
cannot be decoded is `Internal`; in every case no commit is sent, and a
repeated write starts over. A local file's parts are streamed and
counted as they leave, so a target that answers one of its `PUT`s
before the part has left in full is judged by that answer: a refusal
maps through the table like any other (an expired presigned URL's
`403`, a throttle's `503`), and a success is `Internal`, since the
store cannot have judged bytes it never read; no commit is sent either
way. The caller's bytes leave as one buffer the plugin cannot watch, so
their `PUT` is judged by its status alone. A local
file that fails to read during the upload pass is reported as the
local-file error, never as a transport fault. The batch `POST` is
bounded like every other API request; the `PUT`s, the completion and
the verify carry no total timeout, because a part is as large as the
Hub's plan makes it and a slow link is not a failure — the caller's
cancellation token is what abandons one (see "Two phases: cancellation
stops at the send").

A `Body::Bytes` content is hashed once and its parts are zero-copy
slices of the same buffer; a `Body::LocalFile` is read twice, as
described under "What is refused before the wire". A streamed body
longer than 10 MiB is hashed by `hf-xet` as it is uploaded. The result
of an LFS write reports the sha256 as its etag and as its `sha256` checksum,
and the new commit as its `version`.

A commit the Hub then refuses because its store does not hold the
object is `Transient`, and is logged with whether the batch offered an
upload (see "A commit refused for a missing LFS object").

### Streamed repository writes

`write` and `write_stream` accept a `Body::Stream` ("Streamed writes"
under "Storage Buckets" says which host sends a stream to which slot).
A stream carries neither its size nor its identity, and the Layer
contract forbids spooling one to learn them, so the plugin reads ahead
a bounded prefix and lets the stream's length choose the path.

The prefix is 10 MiB (10,485,760 bytes). Observed behaviour of the Hub:
that is the size up to which `preupload` classifies a file by its
content, and above which it answers `lfs` whatever the content. Once
every refusal under "What is refused before the wire" has passed, and
before any request, the stream is pulled on the runtime's blocking pool
until it ends or more than 10 MiB has been pulled; an empty chunk is
skipped. This is a read-ahead, not a buffer of the object: it holds at
most 10 MiB and the one chunk that crossed that line. Chunks shorter
than 64 KiB are joined as they are held, and a held buffer shorter
than 128 KiB gives back capacity it does not use, so a stream of very
small or half-filled chunks costs little more than its bytes; a chunk
of 128 KiB or more is held as it arrived, and none is split.

A stream that ends within the prefix, a zero-length one included, is a
file whose bytes and size are in hand. It is written exactly as a
`Body::Bytes` of those bytes is, with the same requests: `preupload`
with the real size and sample, the ignore refusal, the `regular` or
`lfs` path, the precondition, the byte-identical elision, the commit,
and the Git LFS upload for content the Hub refuses inline as binary.
Nothing reaches the Xet content store.

A stream that outruns the prefix is uploaded to the Hub's Xet content
store as it is read and committed as an LFS file:

1. `POST …/preupload/{rev}` with the first 512 bytes as the sample and,
   as `size`, `WriteOptions::size_hint` when the caller gave one that is
   not below the bytes already pulled, otherwise the bytes pulled so
   far: a lower bound. `shouldIgnore` refuses the write before anything
   is uploaded. `uploadMode` must be `regular` or `lfs` but does not
   choose the path: the file is committed as an `lfsFile` line either
   way. Observed behaviour of the Hub: a `revision` that names no
   branch is refused here (`404`, `RevisionNotFound`), which the plugin
   answers `NotFound` before the destination is read or anything is
   uploaded.
2. `GET …/revision/{rev}` and `POST …/paths-info/{head}` read the
   destination at the branch head. Under `IfDestExists::Fail` or
   `MatchEtag` the precondition is judged there and that head is the
   commit's `parentCommit`, as for any guarded write. Without one, only
   the entry's kind is judged, so a directory at the path is
   `InvalidArgument` before the upload, and no `parentCommit` is named.
   Nothing past the prefix has been pulled.
3. `GET /api/{plural}/{repo_id}/xet-write-token/{rev}` with the bearer,
   the revision as one percent-encoded segment, answers `{casUrl, exp,
   accessToken}`. The answer's shape, the `casUrl` rule, the
   per-connection cache and what discards a cached token are those of a
   bucket's write token (step 5 under "Writes and deletes"), and the
   same URL is the refresh route `hf-xet` is given. A connection whose
   live token cell is empty answers `AuthRequired` here.
4. The upload. The prefix goes to `hf-xet` first, in order, and the
   stream is not pulled again until the client has taken all of it;
   then the rest of the stream goes through the queue and under the
   window "Streamed writes" describes. The client is asked to compute
   the content's SHA-256: it hashes the bytes as it takes them and
   records the digest in the shard entry that registers the file. No
   Git LFS batch request is sent. The client's commit at the store has
   completed before the Hub commit is sent.
5. `POST …/commit/{rev}` with one `lfsFile` line whose `oid` is the
   SHA-256 the client reports when the stream ends and whose `size` is
   the byte count it reports, never the `size_hint`. A client that
   reports no digest, or a size that differs from the bytes it was
   handed, fails the write `Internal` and nothing is committed. When
   `preupload` named that digest at the path already, the write returns
   the entry at the branch head without a commit. `WriteOptions::message`,
   the `parentCommit` compare-and-swap and its re-arm, the lost-answer
   rules and the read-back are those of any LFS write; a re-arm
   re-posts the commit and uploads nothing again.

Observed behaviour of the Hub: it accepts an `lfsFile` line for content
it has received only through the Xet content store, and refuses one for
content its store does not hold (`400`, no `x-error-code`, an `error`
text opening `Your push was rejected because an LFS pointer pointed to
a file that does not exist`). The plugin answers that refusal
`Transient`, with nothing committed, and logs it (see "A commit refused
for a missing LFS object"). A write that reports success has therefore
landed a commit whose content the Hub serves. The Hub does not compare
the declared `size` with the object, which is why the size committed is
the client's own count. Content the store already holds is not sent
again, whichever root it arrived through: a stream of an object a
Storage Bucket holds uploads only the record that carries its SHA-256.
A write token expires 900 seconds after it is minted; the client
fetches a new one at the same route when a request needs one within 30
seconds of that, and the store takes the rest of the upload under it.

The in-flight bound is the bucket's, (8 + 1) x 64 MiB plus the plugin's
four chunks and the chunk index, plus the prefix: 10 MiB and one chunk.

An error the stream yields is returned unchanged, in the prefix and
past it; nothing is committed, and it never drops the cached write
token. A cancellation is honoured while the prefix is read, during the
requests that precede the upload, throughout the upload up to the
client's commit at the store, during the read that judges a
byte-identical rewrite, and before each commit `POST`; it answers
`Cancelled` and nothing is committed. A stream that failed or was
cancelled during its upload leaves in the store the content already
uploaded, which no commit names, exactly as an abandoned bucket stream
does; so does a write whose commit then fails (`Conflict`, a refused
precondition at a re-arm, a Hub refusal). A streamed write cannot be
repeated without a fresh stream. Once its stream has been pulled, no
answer of the plugin's own is `Unsupported`: a Hub answer the status
table reads that way is `Internal`. An error the stream itself yields
is not the plugin's answer and keeps the code its source gave it,
`Unsupported` included.

Three things differ from a write of the same bytes as `Body::Bytes`. The
content is uploaded to the Xet content store, and no Git LFS batch
request is sent. Its byte-identical rewrite is recognised only after
the upload, which transfers nothing the store already holds but still
reads the whole stream. And a precondition that stops holding while it
uploads is reported after the upload.

What is committed does not differ. A stream longer than 10 MiB is an
`lfsFile` line whatever `uploadMode` says, and a sized body of that
length is one because the Hub was observed to class it `lfs`; so for
either body, at a path no `.gitattributes` pattern tracks, the Hub
appends that path's line to `.gitattributes` in the same commit (see
"Classification by `preupload`").

A connection whose `revision` names a tag cannot be told from one on a
branch (see "Token scope"), and the Hub refuses its commit; for a
stream longer than 10 MiB that refusal may follow the upload.

A `copy_rename_fallback` layer sends an emulated copy or rename here as
a stream on `write_stream`, with the source's size as `size_hint` and
the caller's `if_dest` and message; a rename's source is deleted by
that layer only after this write has answered success.

### A commit refused for a missing LFS object

The Hub can refuse a commit with `400` because its LFS store does not
hold an object the commit names (see "Streamed repository writes" for
the answer as observed). A write whose commit names an LFS object
answers that `Transient`, a write committed inline, whose commit names
none, `Internal`, and a native repository copy or rename `NotFound`,
each in fixed words (see "Error mapping"). A copy or a rename the host
emulates with `copy_rename_fallback` is a read and a write, and answers
what its destination write answers.

A write puts its object into the store, or is told by the LFS batch
that the store holds it, before it commits. The case observed against
the live Hub is a store that stopped holding the object in between.
Observed behaviour of the Hub, not a documented rule: an object
permanently deleted from the repository's LFS store (`POST
/api/{plural}/{repo_id}/lfs-files/batch`, the Hub's request for
deleting LFS files) is gone at once, whichever branches name it. A
batch sent after the deletion offers the upload again, a commit naming
the object is refused again when it is re-posted without an upload,
and the whole write repeated uploads the object and lands. That held
for an object the write had uploaded, for one the batch had answered
as held, and for one a streamed write had uploaded through the Xet
store. Deleting a branch does not do this: an object only a deleted
branch named, and one uploaded and never committed, were still held,
and a commit naming them was accepted, 25 minutes later. The Hub sends
the same text for an object that never reached its store (see
"Streamed repository writes"), so the refusal does not by itself say
which happened.

The write's message is `Hugging Face did not find the object the
commit names in its LFS store (HTTP 400) and committed nothing;
repeating the write uploads it again`. Repeating the whole write is
safe: nothing was committed, and a repeat judges the write's
precondition again at the branch head. The plugin returns on this
refusal without repeating anything; the host `retry` layer can then
repeat a `Body::Bytes` write as a whole, within its attempt budget and
with its backoff. A
`Body::LocalFile` or `Body::Stream` write is not replayed by that
layer, so its caller sees `Transient` and repeats the write itself. A
write still refused this way after several repeats, with nothing
deleting objects from the repository's store, is not this case: the
uploads are not reaching the store the commit reads, and repeating
further does not help.

The refusal is also one event on the log target
`ovstorage.huggingface.backend`,
with the message `huggingface commit: the Hub answered that its LFS
store does not hold an object the commit names`, for every operation
whose commit draws it: a write of bytes, of a local file or of a
stream, a copy and a rename. The error the caller gets carries none of
it. The event is `debug` for a write that answers `Transient`, one
attempt's refusal that a repeat may still land, and for a copy or a
rename, whose answer is `NotFound`; it is `warn` when the operation
answers `Internal`. Its fields
are `commit.op` (`write`, `copy` or `rename`), `commit.status` (the
HTTP status), `commit.request_id` (the answer's `x-request-id`, empty
when absent: the id Hugging Face support looks a request up by),
`lfs.path` (the path the operation writes: a copy's or a rename's
destination), `lfs.oid` and `lfs.size` (the SHA-256 and the size of
the object), `lfs.source` and `lfs.reason` (the Hub's text).
`lfs.source` says how the object reached the store in this operation:

| `lfs.source` | Meaning |
|---|---|
| `uploaded` | The LFS batch offered an upload and the write sent the bytes. |
| `already held` | The LFS batch offered no upload, the Hub's way of saying its store holds the object, and the write sent nothing. |
| `xet` | A streamed write that went beyond the 10 MiB read-ahead and uploaded the content through the Xet store; no LFS batch was sent. A shorter stream is written as its bytes would be and is what that write is: `uploaded`, `already held`, or `none` when it is committed inline. |
| `copied` | A copy, or a rename of an LFS file: the object is the one the source entry names, and nothing was uploaded. |
| `none` | The commit names no LFS object the operation knows: a write committed inline, or a rename of a regular file or of an LFS file whose object id is not a hex SHA-256. `lfs.oid` is empty and `lfs.size` is absent. |

An `already held` beside this refusal means the batch answered that
the store held the object and the commit then answered that it does
not. For a write and a copy, `lfs.oid` and `lfs.size` are what the
commit's `lfsFile` line names. A rename's line names neither, so they
are the source entry's: its SHA-256, and its size or `0` when the
entry states none. The Hub decides the refusal by its own reading of
the commit, so the plugin records it whatever the commit carried: a
delete refused this way would be logged as `none` with `commit.op`
`delete`. The SHA-256 is the etag `stat` reports for the file and is
no secret. `lfs.path`, `commit.request_id` and `lfs.reason` are logged
by the rules given for a failed batch line under Storage Buckets,
`lfs.reason` by those of `batch.failure.reason`: a URL is `<url>`, a
query string, a token and the words of a quoted `Authorization` header
are `<redacted>`, and a value is at most 200 characters, so the Hub's
sentence is cut short.

### Byte-identical rewrites commit nothing

The identity of the content being written is computed locally: for a
regular file the git blob oid (the SHA-1 of `blob <length>\0` followed
by the bytes, the same id the Hub reports as a regular file's `oid`),
for an LFS file the sha256 of the bytes (the id `preupload` reports
as an LFS file's `oid`, and paths-info as its `lfs.oid`). When
`preupload` reports that identity already at the path, the write makes
no commit: it reads the branch head and returns the entry there, with
the head commit as its `version`, and an LFS write sends no batch
request and no byte. That entry is read with `expand: false`, so an
elided write's result carries no `mtime` and no `hf.last-commit.*`;
a `stat` requesting `MTIME` and `SYSTEM_METADATA` reports them, under the commit that last
changed the file rather than the head. This is the elision the
`huggingface_hub` client performs too, and it keeps a re-upload of
unchanged content from adding an empty commit to the history. A
precondition is still judged before the elision, so
`IfDestExists::Fail` against an existing path answers `AlreadyExists`
even when the bytes match. The elision is distinct from the upload the
batch answer skips: an object the Hub already stores under the same
sha256 is not transferred again, but the commit that places it at this
path is still made.

A streamed body longer than 10 MiB has no identity until it has been
uploaded. When the digest the upload reports is the one `preupload`
named at the path, the write returns the entry at the branch head
without a commit in the same way. An unguarded write reads the head
then; a guarded one uses the entry its precondition was judged on, so a
write under `IfDestExists::Fail` always commits. The upload itself
transfers nothing the store already holds.

### Messages

`WriteOptions::message` is the commit's native annotation. Its first
line, trimmed, is the commit `summary`; the remaining lines, trimmed,
are the `description`, omitted when empty. A missing message or a
blank first line takes the default summary `Upload <path> with
ovstorage`, because the Hub requires a non-empty summary on every
commit. `delete` has no message slot and commits as `Delete <path>
with ovstorage`. `CopyOptions::message` and `RenameOptions::message`
are recorded the same way on a repository; without one a copy commits
as `Copy <source> to <destination> with ovstorage` and a rename as
`Rename <source> to <destination> with ovstorage`. A regular-file copy
a `copy_rename_fallback` layer emulates is a `write`, so its default
summary is the write's. The message is never stored as an `x_ov_message`
user-metadata entry — the Hub keeps no per-object user metadata — and
`list_versions` reads the summary back as `hf.commit.title` system
metadata. A Storage Bucket write has no slot either — its batch line
carries a path, a hash and an `mtime` — so it drops the message, and
so do a bucket copy and rename, whose `copyFile` and `deleteFile` lines
have none; the code says so in a comment (see "Writes and deletes" and
"Copy and rename" under "Storage Buckets").

### Preconditions are a compare-and-swap on the branch head

`IfDestExists::Overwrite` commits without a `parentCommit`: the commit
applies on whatever the branch holds. An unguarded stream longer than
10 MiB reads the head and the destination once before its upload, to
refuse a directory there; it names no `parentCommit`. A `delete` names
one even without
`if_match` (see [Delete](#delete)). A `rename` and a `copy` name one
always (see "Copy and rename on a repository"). An empty etag is no
validator a
caller can have copied from an answer, so `IfDestExists::MatchEtag("")`
and a delete's `if_match = ""` are refused with `InvalidArgument`
before any request or file I/O, rather than read as "any content" (which
would pass on a present path and fail on an absent one). `IfDestExists::Fail`,
`IfDestExists::MatchEtag` and a delete's `if_match`
are judged at a head the commit then names, so a commit that lands has
applied on exactly the state that was checked:

1. `GET …/revision/{rev}` reads the branch head `H`.
2. `POST …/paths-info/{H}` reads the destination at `H`, and the
   precondition is judged there: a directory at the path →
   `InvalidArgument`; an entry of a kind this plugin does not recognise →
   `Internal`; `Fail` with the path present → `AlreadyExists`;
   `MatchEtag` with the path absent → `NotFound`; an etag
   that differs → `PreconditionFailed` carrying
   `ErrorContext::Identity { new_etag }` with the etag found. The etag
   compared is the entry's own — the git blob oid, or the LFS sha256 —
   never the head commit, so a commit elsewhere in the repository does
   not fail an unrelated write.
3. The commit names `parentCommit: H`.

The Hub answers `412` when the branch moved past `H` between the check
and the commit. The plugin consumes that status itself: it re-reads
the head, judges the precondition again at the new head, and
re-commits. At most three attempts are made; a branch that moves on
every one answers `Conflict` with a next action to repeat the write
when the branch is quieter. The bound is a correctness bound as much as
a cost bound: a precondition that stopped holding at the new head is
reported, never retried past. The `PreconditionFailed` a caller sees is
therefore always the plugin's own etag judgement, with the current
etag attached; a commit's `412` never reaches a caller.

The bound of three commits counts each commit line separately: a write
whose inline commit is refused as binary content starts a new count for
its `lfsFile` commit. A copy or rename judges both ends again at each
new head and rebuilds its commit from what it finds there.

A guarded stream longer than 10 MiB is judged after its prefix has
been read and before anything more is pulled or uploaded, and the head
judged there is the commit's `parentCommit`. That head is read before
the upload, so a branch that receives any commit while a long upload
runs answers the commit with `412`. The re-arm meets it: it reads the
new head, judges the precondition there and re-posts the commit, and
uploads nothing again. A precondition that still holds costs one head
read, one `paths-info` and one commit `POST` per move, and the write
lands; a branch that moves on all three attempts answers `Conflict`. A
precondition that stops holding at a new head is reported
(`AlreadyExists`, `NotFound` or `PreconditionFailed`) after the upload.
In the last two cases nothing on the branch changed, the uploaded
content stays in the store named by no commit, and the stream has been
consumed: it cannot be replayed, so a repeat needs a fresh one.

### A commit whose answer is lost

A commit `POST` waits 90 seconds, past the Hub's own budget for
applying one, so a slow commit is not abandoned while the Hub is still
working on it. A transport failure after the body left — a timeout, a
reset, a dropped connection — leaves the commit's fate unknown, and
the plugin does not report it as `Transient`: a retry layer would
replay a `Transient` write, and a commit that had landed would land
twice. A 5xx answer to the commit `POST` is treated exactly like a
dropped connection, whatever the status — `500`, `502`, `503` and
`504` alike — because the Hub's gateways answer for a commit the Hub
may still be applying; it never takes the `Transient`,
`ResourceExhausted` or `DeadlineExceeded` the general table gives
those statuses, and its message carries the mapped status only, never
the response body. A `2xx` whose body the plugin cannot decode, or
whose `commitOid` is not a 40-hex commit sha, is a lost answer too: the
Hub recorded a commit it did not name to the plugin, so the answer is
lost rather than the commit, and it is reconciled rather than reported
as a failure a retry would repeat. A write's or a delete's commit
answered `408` or `429` keeps its plain code (`DeadlineExceeded`,
`ResourceExhausted`), on the understanding that the Hub answers those
before it processes the commit, so a retry layer may replay them. That
is an assumption: no `408` or `429` answer to a commit has been
observed. Were one issued after the commit applied, a replayed delete
or unguarded write would arrive at the same state and a replayed
guarded write would be refused by its own precondition; no object
would be lost. A copy's or a rename's commit answered `408` is a lost
answer, and one answered `429` keeps `ResourceExhausted` on the same
understanding (see the single-shot paragraph below).

A write without a precondition, and every delete, reconciles once, with
one `GET …/revision/{rev}` for the branch head and one `POST
…/paths-info/{head}` for the destination there; a write whose path
holds the committed content's id (a regular file's git blob oid, an
LFS file's sha256) is a success, reported as that entry with the head
commit as its `version` and, the lookup being `expand: false`, without
`mtime` or `hf.last-commit.*`, and a delete whose path is absent is a
success. A rename without a precondition reads the head and looks up
both paths there: it is a success when the source is absent and a file
at the destination carries the etag the source had when it was judged.
A copy without a destination precondition reads the head and looks up
the destination: it is a success when a file there carries the copied
object's sha256, reported as that entry with the head as its
`version`; a copy's `if_source` does not change this, because the
commit names the content that was compared. Anything else — the path
absent or holding other bytes for
a write, the path still present for a delete, a source still present
or a destination without the object for a rename or a copy, or a head
read or lookup
that itself fails — is `CommitAmbiguous`, with a next action to `stat`
the path (a copy's destination; for a rename, both paths) on the
branch before repeating the operation. A write under
`IfDestExists::Fail` or `MatchEtag` is not reconciled by content: a
competing writer of the same bytes under the same precondition leaves
the head identical whether this commit or theirs applied — the loser's
commit was answered `412`, and when that answer is the one lost, the
head shows the winner's blob — so crediting the bytes would report two
successes for one exclusive create or one compare-and-swap. Nothing the
Hub exposes tells the two commits apart, so the plugin reports
`CommitAmbiguous` at once, without reading the head, with a next action
to `stat` the path and judge any repeat under a precondition on the
state found; the content may be in place from this write or from a
concurrent one. The same holds for a copy under `Fail` or `MatchEtag`
and for a rename under those or under `if_source`: `CommitAmbiguous` at
once, naming both paths. A connect
failure, which happens before any byte is written, is the plain
transport error it looks like, and so is a lost answer to `preupload`,
to a Git LFS upload request, to the write-token `GET` or to an `hf-xet`
upload, because none of them changes the branch. Once a commit is acknowledged,
nothing that follows can fail it: when the `POST
…/paths-info/{commitOid}` read-back that fills in the result errors or
answers empty, the result is built from the committed facts instead
(see the opening of "Writes are commits").

`write` and `write_stream` run outside the connection's replaying
recovery loop (the body is consumed once), but the Hub's answers still count as credential
evidence, under the shared promotion bookkeeping every cloud plugin
uses. Acceptance is per operation: the write installs its own evidence
sink around itself, and the transport credits that sink when the Hub
answers one of the write's bearer-carrying requests with a `2xx` or a
routed verdict (`409`, `412`, `416`), the verdicts only an authenticated
request can earn; a neighbouring request on the same connection
vindicates nothing. Refusal is per connection: a `401` to any
bearer-carrying request bumps the connection's refusal epoch, and the
write promotes only if the epoch did not move while it ran and the
instance that ran it is still installed. So a `401` anywhere in the
write — `preupload`, a head read, the commit or the read-back — vetoes
the promotion even when another request in the same write was accepted,
and a bearer revoked between two requests of one write is not promoted
on the strength of the earlier one. A `404`, a `429` or a 5xx counts for
nothing either way, and so does any answer to a request sent without a
bearer. The `hf-xet` client's own requests, to the content store and to
the token refresh route, are not the plugin's: they credit nothing and
bump no epoch. A connection parked at add time sends no bearer at all — the
token is installed on the live cell only once verification proves it —
so until its credentials are updated no write can promote it. A
repository `copy` and `rename` run once, like a write, under the same
evidence bookkeeping: a replayed rename would look up a source its own
commit moved, and a replayed copy under `Fail` would answer
`AlreadyExists` to its own commit. A retry layer above may repeat
either on a retryable code. None is answered while a commit's fate is
unknown: a commit answered `408` or `5xx`, or not answered, is
reconciled against the branch head or reported `CommitAmbiguous`. A
commit answered `429` is reported as rate limiting, on the
understanding that the Hub's limiter answers before the commit is
processed. `delete`
and a bucket `copy` run under the recovery loop, which they can because
every request they send is idempotent. The loop replays a copy only
after a credential failure, so the `Internal` a copy answers when
neither the batch answer nor the read-back confirms the destination is
not replayed (see "Copy and rename" under "Storage Buckets"). A bucket
`rename` runs once,
like a write, under the same evidence bookkeeping: the plugin does not
replay it under its recovery loop, because a replay after the copy
landed would look up a source that may be gone. A retry layer above the
plugin may still repeat a rename that failed with a retryable code,
which can only be a failure up to and including its copy batch; the
repeat looks the source up again and posts the same idempotent line, so
it converges. A copy batch that neither its answer nor the read-back
confirms is `Internal`, and a failure after the copy was confirmed is
`CommitAmbiguous`; neither is retryable.

### Delete

`delete` refuses a pinned address and a directory address exactly as
`write` does, then passes the same connection gate. It reads the branch
head `H` first and the destination at `H`, with or without `if_match`
(an empty `if_match` is refused with `InvalidArgument`, exactly as for
a write), so a missing file is an idempotent success: it answers
`Ok(())` without a commit, because the post-condition already holds. A
directory at the path → `InvalidArgument`; an entry of a kind this
plugin does not recognise → `Internal`, guarded or not, since a
`deletedFile` is never sent at an object the plugin cannot tell from a
tree. Under `if_match` the same holds for an absent path — the
post-condition is already true, so the delete answers `Ok(())` without
a commit — and a present path whose etag differs → `PreconditionFailed`
with the current etag. The commit then carries one `deletedFile` line
and names `parentCommit: H`, guarded or not: a `deletedFile` line at a
path another writer has since turned into a directory would remove that
whole tree, and the head check turns that race into a `412` that is
re-judged at the new head, where the directory is refused with
`InvalidArgument` and nothing is committed. The re-arm is bounded
exactly like a write's. A commit the Hub answers with `404` and
`x-error-code: EntryNotFound` means the file went away between the look
and the commit; the delete answers `Ok(())`. A `write` whose commit gets
the same answer reports `NotFound`.

### Copy and rename on a repository

`copy` and `rename` act within one repository connection; a source and
a destination on two connections answer `Unsupported`. Both refuse,
before any request and in this order: a pinned destination, and for a
`rename` a pinned source → `InvalidArgument`; the repository root, a
directory address (trailing slash) or a path with an empty segment, at
either end → `InvalidArgument`; the same path at both ends →
`Conflict`, whatever the options carry; an empty etag in `if_source`
or in `IfDestExists::MatchEtag` → `InvalidArgument`. A `copy` whose
source carries a pin is not a copy onto itself, whatever its
destination. The empty-segment refusal answers only a caller that
drives the layer directly: the host's canonical address form collapses
an empty segment before the plugin sees the address, so through a
stack or the CLI `a//b` arrives as `a/b` and the operation proceeds on
that path.

Both then read the branch head `H` and judge the two ends there with
one `POST …/paths-info/{H}` each, the source first (a pinned `copy`
source is looked up at its pin instead). A missing source →
`NotFound`; a directory as the source → `InvalidArgument`; `if_source`
that differs from the source's etag → `PreconditionFailed` carrying
the etag found. The destination's lookup names every directory path
above it as well, and a destination that lies under a file →
`InvalidArgument`. `IfDestExists::Fail` with anything at the
destination, a file or a directory → `AlreadyExists`; under
`Overwrite` and `MatchEtag` a directory there → `InvalidArgument`;
`MatchEtag` with nothing there → `NotFound`, and with another etag →
`PreconditionFailed` carrying the etag found. Last, one `POST
…/preupload` naming the destination path, the source's size and an
empty sample asks whether the repository's ignore rules exclude the
destination, as a write does; an excluded destination →
`InvalidArgument` and no commit is sent, so a copy or a rename creates
no path a write refuses to create. An answer the plugin cannot judge
(an entry whose type is neither a file nor a directory, an entry for a
path that was not asked, a source file without an object id, a
`preupload` answer without the ignore classification) → `Internal`,
and no commit is sent. A head read, a lookup or a `preupload` the Hub
refuses maps through the general table, with one exception: a status
that table maps to `Unsupported` (`405`, `413`, a `4xx` it does not
list) → `Internal`, because `Unsupported` from a copy or a rename
tells a `copy_rename_fallback` layer to emulate the operation.

Every commit of a copy or a rename names `parentCommit: H`, with or
without a precondition. What was judged (the kinds of both ends, the
paths above the destination, the ignore rules, the etags) holds for
the tree at `H` only, so a commit that lands has applied to exactly
that tree. A `412` runs the whole judgement again at the new head and
rebuilds the commit from it, at most three commits in all, then
`Conflict`. Observed behaviour of the Hub: it checks a commit's lines
against the tree of the commit named as parent and then compares that
commit with the branch head, so whatever another writer changed after
`H` answers `412` and nothing is applied. The Hub accepts a rename
whose destination is a directory and replaces the directory and
everything under it with the file. The plugin never sends one: it
refuses a directory destination found at `H`, and a directory that
appears after `H` makes the commit a `412`.

A rename is one commit: a `file` line carrying the destination as
`path` and the source as `oldPath`, with no content, preceded by a
`deletedFile` line for the destination when a file is there. The Hub
applies the commit whole or not at all, so the source disappears and
the destination appears in one step, for a regular file and an LFS
file alike, and no byte passes through the plugin. No intermediate
state exists to observe or to be left behind: a rename the Hub
refuses leaves both paths as they were, and there is never a moment at
which both names, or neither, hold the file. Directories above the
destination are created as needed, and a rename that moves the last
file out of a directory removes the directory, as a delete does: a
repository holds no empty directory.

A copy of an LFS file is one commit with an `lfsFile` line naming the
destination path and the source's sha256 and size. The Hub already
holds the object, so nothing is uploaded and no LFS batch request is
sent; a file already at the destination is replaced by that line,
with no `deletedFile` line. A destination that already holds the
object is left as it is and no commit is made; `IfDestExists::Fail` is
judged first, so under it such a destination is `AlreadyExists` like
any other. The source may carry a `?revision=` pin: it is read
at that revision, which restores a file from an earlier commit, onto
its own path included. Observed behaviour of the Hub: the object
needs no reference on the branch, so a file deleted or overwritten
there is restored this way for as long as the repository's LFS store
keeps the object; once it does not, the copy answers `NotFound`. A
copy of a regular file answers `Unsupported` after the head read, the
source lookup and the `if_source` compare (a stale `if_source` is
`PreconditionFailed` for either kind of source), before the
destination is looked up and before any request that changes the
repository:
the commit API can place a regular file only by carrying its bytes. A
stack that carries `copy_rename_fallback` then reads the source with
the caller's `if_source` and writes the destination as a streamed
write with the caller's `if_dest` and message. A file of at most 10 MiB
is committed as its bytes would be; a longer one is uploaded to the Xet
content store and committed as an LFS file, whose etag is the SHA-256
of its content (see "Streamed repository writes"). The object is not
held whole unless the source read hands it over in one piece.

Observed behaviour of the Hub on `.gitattributes`. A copy to a path no
pattern tracks makes the Hub append that path's line to
`.gitattributes` in the same commit, as an LFS write does (see
"Classification by `preupload`"), so that file's content, etag and
last commit change with the copy. A rename moves the file as it is
stored and never edits `.gitattributes`: an LFS file stays an LFS file
at any destination, for a listing, a `stat` and a read alike, but a
destination no pattern tracks gets no line, and a line the Hub wrote
for the source path stays behind. A regular file renamed onto a path
a pattern tracks stays a regular file. Reads through the plugin return
the file's content in both cases. A git checkout does not, as observed
with git-lfs 3.8.1 on a clone of such a branch: an LFS file renamed to
a path no pattern tracks checks out as its pointer text, for as long
as no pattern tracks the path, and git-lfs reports a regular file
renamed onto a tracked path as a file that should have been a pointer.

A copy's result describes the destination: its entry read at the new
commit with `expand: true`, like a write's, or, when that read-back
cannot be made, the facts the plugin holds about the object it
committed (its sha256 as etag and checksum, its size, the commit as
`version`). A read-back the Hub answers with no entry is not that
case: the Hub is stating that the commit it accepted does not hold the
destination, and the copy answers `Internal`, never a success. A copy
that committed nothing reports the destination's entry at `H`, with
`H` as its `version` and without `mtime` or `hf.last-commit.*`.
`rename` returns nothing.

Neither operation answers `Unsupported` for a commit the Hub refused
or for one whose fate is unknown, and neither answers a retryable code
while a commit's fate is unknown, so a `copy_rename_fallback` layer
never emulates an operation the Hub refused and a retry layer never
repeats a rename that may have landed. Within one connection that may
mutate, a rename answers `Unsupported` on no path. A copy answers it
for one reason, a source that is a regular file, and that decline can
follow a commit in one case: the commit was answered `412`, or `404
EntryNotFound` or the occupied-path `409` on a branch that has moved,
each of which applies nothing, and the judgement at the new head finds
the source replaced by a regular file. The copy is then declined as it
is at a first judgement, and a `copy_rename_fallback` layer performs
the whole of it.

The streamed write an emulation ends in keeps the same rule from its
first pull on: no Hub answer to it is reported as `Unsupported` once
the source was read. One case remains in which an emulated copy or
rename answers `Unsupported` after a read: the source's own read stream
yielded that code, which is returned as the source gave it; nothing is
committed and a rename's source is kept.

### Token scope

The token's scope is not probed. `whoami-v2` proves the token is live,
and the write bits are derived from the configuration — a tokened
repository connection on a branch, and a tokened Storage Bucket
connection, advertise `supports_write` whether the token is read- or
write-scoped, the way an S3 connection advertises writes a bucket
policy may deny. A read-scoped token, or one without write access to
this repository, is refused by the Hub on the first request that would
change the repository — `preupload` for a write, a rename or a copy
of an LFS file, the commit for a delete — with `403` →
`PermissionDenied`; nothing is committed, and the
connection keeps serving reads. A streamed body longer than 10 MiB also
asks for a write token after `preupload`; a refusal there maps through
the same table and nothing is uploaded. On a Storage Bucket the first such
request is the write-token `GET` for a write and the batch `POST` for a
delete, a copy or a rename; the Hub's refusal maps through the same table, and nothing
reaches the content store. A tag cannot be
told from a branch syntactically, so a connection whose `revision` names
a tag advertises writes too, and the Hub's refusal to commit onto it is
mapped at write time the same way. For a streamed body longer than 10
MiB that refusal may follow the upload.

## Capability bits

The bits are derived per root from the parsed configuration and from
whether the connection carries a token, once at add time. The
installed row and a `probe` preview derive them the same way, and
`update_connection_credentials` installs a new token without changing
them (a shape change between anonymous and tokened is refused).

| Root | Bits and fields raised from `Capabilities::empty()` |
|---|---|
| Repository, anonymous | The read set: `supports_list`, `supports_recursive_list`, `has_real_directories`, `supports_version_listing`, `version_list_order = Some(Newest)`. |
| Repository, tokened, `read_only = true` | The read set. |
| Repository, tokened, `revision` a 40-hex commit sha or a `refs/…` name | The read set. |
| Repository, tokened, `revision` a branch (a tag is indistinguishable and counts as one) | The read set plus `supports_write`, `supports_write_stream`, `supports_delete`, `writes_are_atomic`, `supports_no_overwrite_write`, `supports_if_match_write`, `supports_if_match_delete`, `supports_copy`, `supports_rename`, `supports_server_side_rename`, `supports_atomic_rename`. |
| Storage Bucket, anonymous | `supports_list`, `supports_recursive_list`. |
| Storage Bucket, tokened, `read_only = true` | `supports_list`, `supports_recursive_list`, `supports_watch_directory` (`watch_directory_kinds` created, modified, deleted; `watch_directory_max_lag = 30s`). |
| Storage Bucket, tokened | `supports_list`, `supports_recursive_list`, `supports_write`, `supports_write_stream`, `supports_delete`, `supports_copy`, `supports_server_side_copy`, `supports_rename`, `writes_are_atomic`, `supports_watch_directory` (`watch_directory_kinds` created, modified, deleted; `watch_directory_max_lag = 30s`). |

On a repository root `wants_list_backed_stat` is deliberately false
(paths-info is the real stat) and so is
`populates_subdirectory_metadata` (directory entries carry no truthful
size, and mtime only under `expand=true`). On a repository's write set
`supports_write_redirect`, `supports_create_directory`,
`supports_delete_directory`, `supports_server_side_copy` and the
metadata bits stay false: the Hub hands out no upload URL a caller
could be sent to, directories are implied by the paths under them, and
the Hub keeps no per-object metadata to patch. `supports_write_stream`
is true: a streamed body is read ahead 10 MiB and, past that, uploaded
as it is read (see "Streamed repository writes"). `supports_rename`, `supports_server_side_rename` and
`supports_atomic_rename` are true: a rename is one commit, applied
whole or not at all, and no byte leaves the Hub. `supports_copy` is
true and `supports_server_side_copy` is false: a copy of an LFS file
is one commit naming an object the Hub already holds, with no upload,
but a copy of a regular file is declined with `Unsupported`, and a
`copy_rename_fallback` layer then moves its bytes through the host and
reports the emulation in its own event. The bit describes the root,
and on this root the mechanism depends on the kind of the source.

On a bucket root `has_real_directories` is false because bucket
directories are key prefixes the tree collapses (entries are
`ObjectKind::DirectoryInferred`), and the version bits are false
because a bucket keeps no history — `list_versions` and
`get_latest_version` answer `Unsupported` before any request. On a
tokened bucket root the precondition bits (`supports_no_overwrite_write`,
`supports_if_match_write`, `supports_if_match_delete`) stay false
because the bucket batch API carries no validator (see "Writes and
deletes"). `supports_server_side_copy` is true: a copy is one batch
line and no byte passes through the host. `supports_rename` is true
while `supports_server_side_rename` and `supports_atomic_rename` stay
false: a rename is the plugin's own copy followed by a delete, two
requests, and the mechanism and guarantee bits never describe that
(see "Copy and rename"). A repository rename is one commit, so there
all three rename bits are true. The redirect, directory and metadata
bits stay false as on a repository. Every bucket root added with a
token carries the watch set, a `read_only` one included, and a bucket
root added without one does not (see "Subscriptions and watch").
`watch_directory_kinds` has no metadata-changed entry: a bucket object
carries no user metadata. No repository root carries the watch set.

Every slot whose bit is false self-gates with a typed `Unsupported`
before any wire traffic; `write`, `write_stream`, `delete`, `copy` and
`rename` do the same on a root that does not advertise them: any root
that advertises the read set only. `watch_directory` does the same on a
repository root and on an anonymous bucket root. For `write_stream`,
`copy`, `rename` and `watch_directory` that refusal comes before the
request is judged at all, so an address that would otherwise be
`InvalidArgument` is `Unsupported` there too. That describes the plugin's own slots. Observed under a
stack that carries `copy_rename_fallback`: the wrapper advertises
`supports_copy` over a root that offers the read set only and emulates
the `copy`, so it reads the source through the plugin before the
plugin's `write` answers `Unsupported`, and nothing is committed; a
`rename` there is refused by the wrapper before any request.

## Error mapping

The HTTP baseline: 401 → `AuthRequired` (with auth context, reason
`hf_unauthorized`); 403 → `PermissionDenied` (final — no auth
context); 404/410 → `NotFound`; 405 → `Unsupported`;
412 → `PreconditionFailed` (carrying the response etag);
400 → `InvalidArgument` (a malformed request); 409 → `Conflict`;
413 → `Unsupported` (a payload the Hub will not take is a backend
limit — the same bytes are fine for a backend without it); 422 →
`InvalidArgument` (the Hub rejected the request body);
416 → `InvalidArgument`; 408/504 → `DeadlineExceeded`;
429/503 → `ResourceExhausted`; other 5xx → `Transient`. The host retry
wrapper owns retries, as described under
[Content cache routing](#content-cache-routing). Several write-side answers
are read before that table: a commit's `412` is the `parentCommit`
compare-and-swap, which the commit engine re-arms and finally reports
as `Conflict`; a commit's `404` with `x-error-code: EntryNotFound` is
`Ok(())` for a delete and `NotFound` for a write; and a commit's 5xx —
`503` and `504` included — is a lost answer, reconciled exactly like a
dropped connection (the head is read once; the written blob at the
head, or the path absent for a delete, is success; anything else is
`CommitAmbiguous` with a next action), never the retryable code the
table gives it, and its message never carries the body. A commit's
`400` whose `x-error-message` or body `error` opens with the Hub's
binary-content words is not `InvalidArgument`: a write falls back to
LFS once (see "Classification by `preupload`"), and where no fallback
applies the answer is `Unsupported` with the message `Hugging Face
refused the write: the commit carries binary content the repository
stores only through LFS (HTTP 400)` and the next action to track the
path with LFS. A write's commit answered `400` opening with the Hub's
missing-LFS-object words is `Transient` when the commit names an LFS
object, with the message `Hugging Face did not find the object the
commit names in its LFS store (HTTP 400) and committed nothing;
repeating the write uploads it again`, and `Internal` when it names
none, with the message `Hugging Face refused the write: its LFS store
does not hold the object the commit names (HTTP 400); nothing was
committed`; nothing is committed either way, and the refusal is logged
(see "A commit refused for a missing LFS object"). A commit's `2xx`
whose body cannot be decoded, or whose
commit id is not a 40-hex sha, is reconciled like a lost answer rather
than reported as a failure. A
write's or a delete's commit answered `408` or `429` keeps the table's
code, on the understanding, not observed, that the Hub answers those
before it processes the commit (see "A commit whose answer is lost").
For a copy or a
rename, whose commit always names the head it judged: a commit
answered `404 EntryNotFound`, or `409` with the Hub's words for an
occupied path, is judged again at the new head when the branch has
moved; on an unmoved head the first is `NotFound`, and the second is
`AlreadyExists` for a rename under `IfDestExists::Fail` and `Conflict`
otherwise, with nothing committed and no second attempt. Any other
`409` is `Conflict`. A copy's or a rename's commit answered `400`
opening with the Hub's
missing-LFS-object words is `NotFound` with the message `Hugging Face
refused the copy: the repository's LFS store does not hold the
source's object (HTTP 400)` (or `the rename`), and is logged (see "A
commit refused for a missing LFS object"); one opening with its
binary-content words is `Conflict`. A commit answered `408` is treated
as a lost answer. A status the table above maps to `Unsupported` is
`Internal` for a copy or a rename, whether it answers the commit or
one of the operation's own lookups (the head read, a paths-info
lookup, `preupload`): an `Unsupported` there would make a
`copy_rename_fallback` layer emulate an operation the Hub refused or
never judged.
Observed behaviour of the Hub, for every commit this plugin sends: a
path with a `.git` segment is refused with `400`, or `422` at the top
level, and a commit on a connection whose revision is a tag is refused
with `400`; each is `InvalidArgument` and nothing is committed. A Git
LFS upload's answers are read the same way: a
non-`2xx` to the batch `POST`, a part `PUT`, the completion or the
verify `POST` maps through the table and no commit is sent, an
off-origin target's answer by its status alone — its headers are not
read as Hub semantics, so a store's `401` is `PermissionDenied`; a
per-object `error` in the batch answer is `InvalidArgument` naming
only the error's numeric code; a `3xx` from an upload target, a
multipart plan the plugin cannot follow, a part answered without an
`ETag` and, for a local-file part, a success answered before the part
has left in full are `Internal` (a refusal answered early maps by its
status like any other); an upload target carrying userinfo is
`Internal` too; a local file that fails to read during the upload pass
is the local-file error, never a transport fault; and an upload target
the scheme rule under "Git LFS uploads" refuses is `PermissionDenied`. A
Storage Bucket write's answers are read the same way: a tokened
connection whose live token cell is empty is `AuthRequired` before any
request; a write-token answer of the wrong shape is `Internal`; a
`casUrl` the scheme-and-userinfo rule under "Writes and deletes"
refuses is `PermissionDenied`; an `hf-xet` failure maps by its class —
a network failure, a timeout or a storage-side failure `Transient`, a
rate limit `ResourceExhausted`, a refused credential
`PermissionDenied`, a local I/O failure `InvalidArgument` when the
local file being written can no longer be opened and read and
`Internal` otherwise, a cancellation `Cancelled`, anything else
`Internal` — never carrying the client's text; a batch `200` or `422`
with a `failed` entry for the path is, for a write, `InvalidArgument`
when the entry's `error` begins `Invalid file path:`, `Transient` when
it is `File not found in Xet storage` (the Hub did not find the
uploaded content in its Xet store; repeating the write uploads it
again) and `Internal` otherwise, `Internal` for a delete, and for a
copy's destination `NotFound` or `Transient` when it is `Failed to
duplicate file from source repository: file not found in source repo`
(a second lookup shows the source gone, or does not) and `Internal`
otherwise, never carrying the entry's `error` text, which is
logged instead, at `warn` when the operation is `Internal` and at
`debug` otherwise;
`success == false` or a `422` without such an entry, and a `2xx` whose
complete body cannot be decoded, are `Internal`, while a `422` whose
body cannot be decoded is the table's `InvalidArgument`; every other
batch status maps through the table, a `3xx` as the renamed-or-moved
`NotFound` below with the batch body never re-posted; and a batch
answer lost on the wire, a `2xx` body cut short included, is the
`Transient` transport error, never reconciled, because the line is
idempotent. A write whose accepted line bound content the Hub does not
serve (the Xet store answers `404` for the bound hash) and that is not
repaired by uploading again is `Transient`, or the code of a repeat
that itself failed, with the object removed; no other answer to a
write's first check, a store `401`, `403`, `429` or `5xx` included,
and no failure of it, changes the write's outcome, and a repeat that
cannot be checked is `Transient` with nothing removed (see "A write whose content the Hub lists
and does not serve"). A streamed write adds three: the stream's own error is
returned as the stream gave it and never drops the cached write token;
a stream that stops without reporting its end is `Internal`; a
cancellation at any point before the commit is `Cancelled`. A
repository write that uploads through the content store reads its
token answer, its `casUrl` and the client's failures by the same rules,
with four of its own: a client that reports no SHA-256, or a size that
differs from the bytes it was handed, is `Internal` and nothing is
committed; a commit the Hub refuses because its store does not hold
the object is `Transient`, the caller's to repeat; a connection with no
live token is
`AuthRequired` at the token step; and once a stream has been pulled, a
status the table reads as `Unsupported` is `Internal`. A bucket
copy or rename adds: a missing source `NotFound`; a source that is a
directory `InvalidArgument`; an `if_source` that does not match the
source's Xet hash `PreconditionFailed` carrying the hash found (copy
only); the same path at both ends `Conflict`; `if_dest` other than
`Overwrite`, `if_source` on a rename, and ends on two connections
`Unsupported`; a `copyFile` line the Hub refuses because it does not
find the content in the bucket `NotFound` when a second lookup shows
the source gone and `Transient` otherwise, with nothing bound and no
delete sent; a copy whose batch the Hub answers as a success while
counting no operation as succeeded, and whose read-back does not show
the destination carrying the copied hash, `Internal`, with the source
untouched and the destination's state unknown; a rename whose copy
batch the Hub answers as a success
while counting no operation as succeeded, and whose read-back does not
show the destination carrying the copied hash, `Internal`, with no
delete sent; and a rename whose copy landed and whose delete was not
confirmed (a delete batch that fails or whose answer is lost, or one
answered as a success while counting no operation as succeeded when the
source's lookup does not show the source gone) `CommitAmbiguous`,
naming both paths and the hash the copy
bound, with the source's state reported as unknown. A repository copy
or rename adds: a missing source `NotFound`; a source or destination
that is a directory, and a destination that lies under a file,
`InvalidArgument`; a destination the repository's ignore rules exclude
`InvalidArgument`; `IfDestExists::Fail` against a destination that
exists, file or directory, `AlreadyExists`; `MatchEtag` against an
absent destination `NotFound`; an etag that differs at either end
`PreconditionFailed` naming the end and carrying the etag found; the
same path at both ends `Conflict`; a pinned rename source or a pinned
destination `InvalidArgument`; a path with an empty segment
`InvalidArgument` (for a caller that drives the layer directly; the
host collapses the segment for every other); a copy of a regular file
`Unsupported`, with no commit applied, and ends on two connections
`Unsupported` before any request; an empty etag
`InvalidArgument`; a lookup or `preupload` answer the plugin cannot
judge `Internal`, before any commit; a lost commit answer
`CommitAmbiguous` naming both paths, unless the operation carried no
precondition (a copy's `if_source` does not count as one) and the
branch head shows its outcome; a copy whose accepted commit does not
hold the destination `Internal`. A
3xx from a JSON API endpoint — a bucket's batch `POST` included —
means the repository or bucket has been renamed or moved and maps to
`NotFound` with an update-`repo_id` hint; the API client follows no
redirect, so no body is re-sent. The Hub's sanitized
`x-error-code` header refines messages: `GatedRepo` maps to
`PermissionDenied` with accept-the-conditions guidance;
`RepoNotFound` / `RevisionNotFound` / `EntryNotFound` keep `NotFound`
with the code named. The Hub hides private repositories behind 404, so
an anonymous miss adds a supply-a-token hint to the message — the code
stays `NotFound`, never `AuthRequired`, because no drivable auth flow
exists. A Storage Bucket the Hub will not show to an anonymous request
— private, or no such bucket — answers 401 instead of 404; on an
anonymous connection the plugin maps that 401 to `NotFound` with the
same hint, because an anonymous connection holds no credential to
re-verify, while a tokened connection's 401 keeps the `AuthRequired`
baseline. Error messages never echo provider body text or request URLs:
the Hub's JSON error bodies are not read into a message, and only the
sanitized `x-error-code` token is named.

A bucket watch reads the answers to its two requests by its own table,
because the events stream is reconnected by the plugin and one error
ends every watch on the connection. At the call that opens the
connection's stream:

| Answer | `watch_directory` returns |
|---|---|
| A repository root, or a bucket root added without credentials | `Unsupported`, before any request. |
| A prefix that carries a query | `InvalidArgument`, before any request. |
| `200` with `Content-Type: text/event-stream`, then `ready` | The stream. |
| `401` under the connection's current token | `AuthRequired`. |
| The connection holds no live token: the Hub rejected the one it was added with | `AuthRequired` with the next action to supply a token, before any request. |
| `403` | `PermissionDenied`. |
| `404` or `410` on the events route, and the bucket lookup answers `404` or `410` | `NotFound`. |
| `404` or `410` on the events route of a bucket the lookup finds; `405`, `501`, a `200` of another media type, or any other status the route gives in place of a stream | `Transient`; `Unsupported` once the answer has come to five opens over five minutes. |
| A `3xx`, from either request | `NotFound` with the update-`repo_id` hint; the redirect is not followed. |
| `429` or `503` | `ResourceExhausted` naming the delay; further opens are answered locally until it has passed. |
| `408`, `500`, `502`, `504` and above; a transport failure; no response head within 30 seconds; no `ready` within 20 seconds of the head; a stream that ends, or that the Hub resets, before `ready` | `Transient`. |
| A frame before `ready` that cannot be read | `Transient`; `Internal` once that has come to five opens over five minutes. |
| `400` | `Internal`. |
| The call is cancelled before `ready`, or the connection is removed while the call is in flight | `Cancelled`. A call made after the removal answers `NoRoute`. |

Once the stream is established nothing the plugin can retry reaches the
watches as an error:

| Event | What the watches see |
|---|---|
| The stream ends, by the Hub's `reconnect` event, a closed or reset connection, or 75 seconds without a byte | Nothing while the cursor resumes the stream; otherwise `Lapsed` after the new stream's `ready`. The stream continues. |
| The Hub refuses the cursor (`reset`, or `400` to a cursor request), or its `ready` does not confirm it | `Lapsed` after the new stream's `ready`. |
| A stream opened by cursor whose replay, before `ready`, completes no `changes` frame and brings less than 64 KiB of events for 20 seconds | Nothing: the cursor the replay had reached is sent again. `Lapsed` once 60 seconds have passed without a live stream. |
| A token is installed that differs from the one the stream was opened under | Nothing while no change the plugin had counted as delivered was dropped; otherwise `Lapsed` after the new stream's `ready`. The stream is reopened at once under the new token. |
| A frame that cannot be read, or one larger than 8 MiB | `Lapsed` after the new stream's `ready`; `Internal`, ending the watches, once sessions have ended that way five times over five minutes with no stream live for 30 seconds in between. |
| A frame that holds a change of a kind the plugin does not know | The frame's readable changes and `Lapsed`, at most once in 20 seconds. The stream stays open. |
| A reopen answered `429`, `503`, `408`, `500`, `502`, `504` or above, or not answered | Nothing; `Lapsed` once 60 seconds have passed without a stream. |
| A reopen answered as a route that is not a feed, or as a missing or moved bucket | Retried the same way; `Unsupported` or `NotFound`, ending the watches, once the answer has come five times over five minutes. |
| A reopen answered `401` under the current token, or `403` | `AuthRequired` or `PermissionDenied`, ending every watch on the connection. |
| A reopen answered `400` to a request that named no cursor | `Internal`, ending the watches. |
| The connection is removed | Every watch ends. |
| The stream's task stops for any other reason | `Internal` with the message `the bucket watch stopped unexpectedly`. |

A `401` to an events request or to the bucket lookup on a connection
with a live token bumps the connection's refusal epoch, as it does for
any bearer-carrying request. The stream is opened and reopened outside
any operation, so an accepted answer to it credits no operation and
promotes no parked connection. Messages never carry
the Hub's body, and a frame that fails to decode is reported by its
classification, position and length.

## Threat model

The connection's Hub token lives in process memory for the lifetime of
the connection, and the bearer travels only to the configured
endpoint's origin. A same-origin hop carries it — a resolve redirect
onto the Hub's own resolve cache, or a Git LFS completion or verify URL
the batch answer places on the Hub — and an off-origin target never
does, whether it is the signed CDN URL a read follows or the presigned
upload URL a write is handed: on both, the signature in the URL is the
grant.

A Git LFS write acts on URLs the Hub's batch answer supplies — the
upload href, the numbered part URLs of a multipart plan, the verify
href — and a hostile or compromised endpoint could name any target
there. Every such href is judged before a request is sent to it: a
target on the connection's own origin, or an `https` target, is used;
`http` to a loopback host is admitted only when the configured
endpoint is itself cleartext loopback — the hermetic-test seam — so
with the production `https` endpoint only `https` or same-origin
targets are used; a `file://` path, a cleartext `http` URL to a
link-local, internal or (on that endpoint) loopback address, or any
other scheme is refused with `PermissionDenied`, and no byte of the
content leaves the process. An href carrying userinfo is refused
before any request, as `Internal`, so a request to an off-origin target carries no
`Authorization` header of any kind, and an off-origin target's error
answer is mapped by its status alone — its headers are never read as
Hub semantics, so a store's `401` is `PermissionDenied`, never a
prompt to re-verify the token. A `3xx` answer from an upload target is
refused rather than followed, so a target that passed the rule cannot
steer the bytes onward to one that would not. The `header` map a batch
action carries is read for the multipart plan alone — `chunk_size` and
the part URLs — and none of its entries is forwarded to a `PUT` or
`POST`: a presigned URL carries its own authorization in its query, so
no server-supplied header name or value reaches a request this plugin
sends.

A Storage Bucket write, and a repository write of a streamed body
longer than 10 MiB, hand the content to `hf-xet`, which uploads it
to the URL the Hub's write-token answer names as `casUrl`, and a
hostile or compromised endpoint could name any target there. The URL
is judged before the client is built, by the rule a Git LFS write
applies to the hrefs above: an `https` target is used; `http` to a
loopback host is admitted only when the configured endpoint is itself
cleartext loopback — the hermetic-test seam — so with the production
`https` endpoint only an `https` store is used; a `file://` path, a
cleartext `http` URL to a link-local, internal or (on that endpoint)
loopback address, any other scheme, a URL that is not absolute, or a
URL carrying userinfo is `PermissionDenied`, the refusal names the
rule and never the URL, and no byte of the content leaves the process.
Observed behaviour of the content store: for each xorb the client asks
`casUrl` for an upload grant and sends the xorb to the URL that grant
names, with the grant's headers and without the store's write token.
The rule above judges `casUrl`; where a grant points is the store's
choice.
A streamed write pulls the caller's stream on the runtime's blocking
pool and hands each chunk to the client. A bucket write pulls no chunk
before the token and the store URL have been admitted; a repository
write pulls its 10 MiB prefix before its first request and nothing
further until they have been.
Two credentials are in play and each travels one way. The Hub bearer
goes to the configured endpoint only —
the write-token `GET` of either root kind, a bucket's batch `POST`s, a
repository's `preupload`, head read and commit, the `paths-info` reads,
and the
refresh `GET` the client makes of the same write-token URL, whose
headers are frozen at commit build — and never to the content store;
the store's write token goes to `casUrl` only, as the `Authorization`
bearer of the client's requests and of the requests the plugin
itself sends there, a bucket write's served check (`GET
{casUrl}/v1/reconstructions/{hash}` and, after a `404`, the same route
for a segment that is no hash, to the `casUrl` the rule above
admitted, the header marked sensitive, and with the store's token
also when the store shares the endpoint's origin), and never to the
Hub. `hf-xet`'s refresh
`GET` sits outside the plugin's refusal-epoch bookkeeping (see "A
commit whose answer is lost"): a Hub `401` to it bumps no epoch and
arrives from the client as a network-class failure, `Transient`, so a
bearer revoked mid-commit is seen, and the connection parked, at the
plugin's next Hub request of its own, the batch `POST` or the next
token `GET`. A store that refuses the write token arrives the same
way, as `Transient`, and the refused token is dropped from the
connection's cache, so the next write asks the Hub for a fresh one;
`PermissionDenied` covers a presigned-URL expiry
and a credential-helper failure (`XetError::Authentication`). The
write-token answer
sets no request header and names no other target: `casUrl` is the one
URL read from it and the token the one credential, so there is no
analogue of the LFS `header` map to refuse forwarding. The client
reads the process's `HF_XET_*` environment when its configuration is
built; the plugin then fixes the settings the rules above and the
memory bound under "Streamed writes" rely on — the Unix-socket path,
which would carry every store request, token included, over a local
socket as cleartext, is cleared, telemetry is disabled, and the upload
concurrency ceiling is capped at 8 — so the environment steers neither
the socket path nor telemetry and can lower the ceiling but not raise
it past 8, while the rest of it (retry counts, timeouts) still applies.
Neither credential is logged: the token answer is not logged, the client's
error text — which can carry the store URL and a token — is never
put in an error message or in a plugin log event (a client failure is
logged at debug by its variant name and the error code it maps to,
nothing else), and the plugin's debug events name routes, not
credentials. The client's telemetry,
which would post a usage summary under the store's token to
`{casUrl}/v1/telemetry` after every commit, is disabled in the
session's configuration, so the store receives dedup probes, xorb
grant and upload requests, shard registrations, and a bucket write's
served check, and nothing else.
The client's cache directory is plugin-owned, under the process's
temporary directory rather than the user's cache root, holds shard
records rather than content, keeps its shard cache within 64 MiB, and
is removed with the connection. A bucket copy or rename names its
source bucket on the wire as `sourceRepoId`; the value is always the
connection's own configured `repo_id`, never one taken from an address
or from the Hub, so a copy cannot be pointed at another repository.

Provider response bodies are never interpolated into error text. The
Hub's JSON error bodies are not read into a message and only the
sanitized `x-error-code` token is named (see "Error mapping"); a failed
batch, part, completion or verify request is reported by its mapped
status alone; and a per-object `error` in a batch answer is reported
by one sentence naming only its numeric `code`, never by its
`message`. Three answers are classified by fixed words of the Hub's
free text: a commit's `400`, whose
`x-error-message` header and at most 16 KiB of whose body are read for
the opening words of the binary-content refusal and of the
missing-LFS-object refusal; a commit's `409`, read the same way for
the opening and closing words of the Hub's occupied-path sentence,
which only a copy or a rename acts on (a write or a delete reports the
table's `Conflict` either way); and a `failed` entry of a bucket batch
answer, whose `error` is read for `Invalid file path:`. None of these
texts reaches an error message. Two reach a log event, bounded and
redacted as "Writes and deletes" describes for a failed batch line:
the missing-LFS-object text as `lfs.reason` (see "A commit refused for
a missing LFS object") and a failed batch entry's `error` as
`batch.failure.reason`; the others are tested and then dropped. Direct
requests emit no
content-cache debug event, and the
events cache-routed hops emit omit signed query fields, so neither a
retained CDN grant nor a presigned upload URL reaches a log through
them.

A bucket watch holds one long-lived request under the connection's
bearer. The bearer on the events stream, and on the bucket lookup a
watch can send, travels only to the configured endpoint, and a redirect
is not followed. The stream is closed when the last watch ends and when
the connection is removed, and a stream opened under a token that has
been replaced is closed and nothing further read from it is delivered.
Event paths are server-supplied; each becomes an address only by being
joined under the connection's root, and one that does not resolve under
it is dropped with a warning that names its length. The cursor is
server-supplied too: it is sent back only as the `cursor` query of the
same route, percent-encoded, and is never parsed or logged. Error and
log text for a frame that fails to decode reports its classification,
position and length, never its content. A frame is limited to 8 MiB; a
larger one is treated as unreadable and the stream is closed.

## Deferred capabilities

- A native `copy` of a regular repository file: the commit API can
  place one only by carrying its bytes, so the plugin answers
  `Unsupported` and a `copy_rename_fallback` layer reads and writes it.
  Renaming or copying a directory, and a copy or rename between two
  connections.
- `watch_directory` on an anonymous Storage Bucket connection: Hugging
  Face documents that a public bucket's stream needs no token, and the
  stream opens without one; ovstorage has not verified that it delivers
  changes.
- A precondition on a Storage Bucket write or delete, `if_dest` on a
  bucket copy or rename, and `if_source` on a bucket rename: the bucket
  batch API carries none (see "Conditional writes").
- A bucket copy between two connections (the Hub's `copyFile` line can
  name another bucket or a repository as its source); the plugin
  answers `Unsupported` and a `copy_rename_fallback` layer streams the
  object instead.
- Uploading a sized body (`Body::Bytes`, `Body::LocalFile`) that the
  Hub classes `lfs` through the Xet content store: it goes through the
  Git LFS batch API, which the Hub accepts on Xet-backed repositories.
- A streamed body longer than 10 MiB as a regular git blob: it is
  committed as an LFS file, since committing it inline would mean
  holding it whole.
- A `?revision=` pin as a write, delete, copy or rename target, or as
  a rename source; a mutation lands on the connection's configured
  branch only.
- `create_pr`: committing onto a pull-request ref instead of the
  branch.
- `watch_directory` on a repository, `check_access`, `update_metadata`,
  enterprise/private endpoint overrides, one-connection-many-repos
  dynamic roots, and unwrapping the Hub's `/blob/`, `/resolve/` and
  `/tree/<rev>/` web-view URL forms (with their `?download=` query)
  into pinned addresses.

Caching belongs to the cache wrapper layer, not this plugin.
