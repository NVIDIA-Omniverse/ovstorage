---
name: ovstorage-user-choose-a-backend
description: Use when selecting the right ovstorage backend plugin for a task or deciding which route to configure.
license: CC-BY-4.0
version: "0.1.0"
author: NVIDIA Omniverse
tags: [ovstorage, routing, backend]
tools: [Read]
compatibility: Requires ovstorage MCP tools or equivalent library calls. Backend-specific plugins and credentials are user-supplied.
---

# Choose a Backend

## Goal

Pick a backend kind whose address shape, capabilities, and credential model
match the storage task.

## Available backends

| Backend | Use when | Address shape | Notes |
|---|---|---|---|
| `file` | Data is on a local or mounted filesystem visible to this process | `file:///absolute/path` | Best for local smoke tests, dev fixtures, and direct POSIX semantics. |
| `http` | Data is read from an HTTP(S) endpoint | `https://host/path` | Read-oriented and URL-shaped; confirm write/list support before depending on it. |
| `omniverse-storage-service` | Targeting a deployed Omniverse Storage Service | gRPC; configured via `address` | Needs `address` — either a discovery root (host of `/api/v2/services` or `/api/v1/services`, and `/api/v1/auth-config`) with OIDC credentials, or a `grpc://` / `grpcs://` storage endpoint dialed directly. See per-backend section below. |
| `s3` | AWS S3 or S3-compatible object stores (MinIO, R2, B2, custom endpoint) | `s3://<bucket>/<key>` | `aws_access_key_id` + `aws_secret_access_key` (+ optional `aws_session_token`), or `file_path` + `profile` for a shared credentials file; ambient `AWS_*` and `~/.aws/credentials` apply only when the connection names them, and no credentials means anonymous. |
| `gcs` | Google Cloud Storage | `gs://<bucket>/<object>` | `service_account_key` (JSON blob) or ADC `file_path`; accepts `service_account`, `authorized_user`, `external_account` (WIF), and `impersonated_service_account` JSON; no IMDS. |
| `azure` | Azure Blob and ADLS Gen2 (HNS-aware accounts) | `azure://<account>/<container>/<path>` | One of `account_key`, `sas_token`, service principal, or workload identity. |
| `huggingface` | Hugging Face Hub repositories (models, datasets, spaces; reads, plus writes — inline, Git LFS, or a streamed body through the Xet content store — deletes, renames and LFS-file copies as Hub commits) and Storage Buckets (reads, plus writes, streamed or not, through the Hub's Xet content store, deletes, copies and renames through its batch API, and a directory watch on a Storage Bucket added with a token) | `hf://{models\|datasets\|spaces}/<namespace>/<name>/<path>` (optional `?revision=<ref>` pin), or `hf://buckets/<namespace>/<name>/<path>` with `repo_type = "bucket"` (no query; a bucket is flat and unversioned); under an `alias` layer also the Hub's own URL, `https://huggingface.co/<namespace>/<name>/<path>` for a repository and `https://huggingface.co/buckets/<namespace>/<name>/<path>` for a bucket | Single `token` (descriptor default `${HF_TOKEN}`); anonymous serves reads of public repositories and public buckets. A tokened repository connection on a branch — not `read_only`, not a commit sha or `refs/` revision — advertises `write`, `write_stream`, `delete`, `copy` and `rename`, each one Hub commit (a `copy` of a regular file answers `Unsupported`, which a `copy_rename_fallback` layer emulates); a `?revision=` pin is a read target, and a `copy` source may carry one. A tokened bucket connection (not `read_only`) advertises `write`, `write_stream`, `delete`, `copy` and `rename` too; the one precondition it honours is `if_source` on `copy`. |
| `opendal` | Long-tail backends fronted by OpenDAL (services compiled in: `fs`, `s3`, `webdav`) | `opendal://<service>/<path>` (configurable prefix) | Driver-specific; `s3` uses bare `access_key_id` / `secret_access_key`, `webdav` uses `password`. |
| `nucleus` | NVIDIA Omniverse Nucleus content-collaboration server | `omniverse://server[:port]/path` (with optional `?<branch>&<checkpoint>` selector) | Four credential methods (`access_token`, `sso`, `userpass`, `api_token`); refresh token persisted in OS keyring for warm-continue where the server issues one. |
| `broker` | Reaching an existing `ovstorage-broker` deployment (not recommended for new deployments) for per-call authz, broker-side caching, credential isolation | No scheme of its own — address roots are published by the upstream broker (typically `s3://`, `gs://`, `azure://`, `omniverse://`, `file://`) | Single config key `address` (HTTPS discovery, direct gRPC, UDS, or named pipe). One credential method: `client_credentials` (OIDC client ID + secret) for headless deployments; interactive PKCE / device flow drives via `Factory::authenticate`. |

## Backend-specific notes

### `omniverse-storage-service`

A Omniverse Storage Service deployment, accessed over gRPC with
OIDC bearer-token auth. Configure with:

- `address` — where the service is. Either an HTTP root that serves
  `/api/v2/services` (or `/api/v1/services`) and `/api/v1/auth-config`, from which the plugin
  discovers the gRPC endpoint and the OIDC client; or a `grpc://` /
  `grpcs://` storage endpoint, dialed directly with no discovery
  service and no OIDC.
- `oidc_client_name` (optional, default `"default"`) — picks an entry
  from `auth-config.clients`.

Credentials arrive via OAuth (PKCE for browser, device flow for
headless). See
[`ovstorage-user-authenticate-to-backend`](../ovstorage-user-authenticate-to-backend/SKILL.md)
for the auth flow.

Pick this backend when you have an existing Omniverse Storage Service deployment;
otherwise pick a cloud or file backend.

This backend is the client-side adapter for reaching an existing service
deployment. Deploying the service is outside ovstorage: the
[Omniverse Storage Developer Guide](https://docs.omniverse.nvidia.com/ovstorage/ovstorage-guide/latest/index.html)
covers the service's API contracts and deployment, and no broker is needed in
front of the service.

### `s3`

AWS S3 and S3-compatible object stores. Addresses are
`s3://<bucket>/<key>`; the configured `bucket` is authoritative, so
the prefix lives in the address, not the connection config. Config
keys:

- `bucket` (**required**) and `region` (**required**).
- `endpoint` — optional; required for `minio`, `b2`, and `custom`
  compatibility profiles.
- `compatibility_profile` — enum (`aws`, `minio`, `r2`, `b2`,
  `custom`; defaults to `aws`, or `custom` when `endpoint` is set).
  Selects addressing style and signing region per the matrix in
  [`plugin-s3.md`](../../docs/public/plugin-storage/plugin-s3.md);
  this is the knob to flip for R2 (`auto` signing region) or B2
  (path-style + `auto`).
- `force_path_style` (bool), `force_request_payer` (bool).
- `profile` — optional label that is part of the connection's
  identity only. It does not select credentials; the credential
  `profile` field below does.
- `sqs_queue_url` / `sqs_max_messages` / `sqs_wait_seconds` /
  `sqs_visibility_timeout` for `watch_directory`.

Credential fields are all optional, and the plugin reads only
these — never `AWS_*` environment variables or `~/.aws/credentials`
on its own:

- `file_path` + `profile` — read that AWS shared credentials file
  (`~/` expands) and take the keys from the section named by the
  credential `profile` (default `default`).
- Otherwise `aws_access_key_id` + `aws_secret_access_key`, with
  optional `aws_session_token`; the pair is required together.
- Neither: the connection is **anonymous** (unsigned, read-only),
  even when `AWS_*` variables are exported.

To use exported variables, reference them as `${AWS_ACCESS_KEY_ID}`
(and so on) in a declared connection's `credentials` table, or map
them into the bundle in host code. IMDS, AWS SSO, and STS role
assumption are **not** implemented — operators materialise a
static-key profile out-of-band.

### `gcs`

Google Cloud Storage. Addresses are `gs://<bucket>/<object>`. Config
keys:

- `bucket` (**required**).
- `project_id` — optional; surfaced for operator clarity only.
- `service_account` — optional; named entry in the credential chain.
- `endpoint` — optional; for GCS-compatible deployments (e.g.
  `fake-gcs-server`).
- `pubsub_subscription` /  `pubsub_pull_max` for `watch_directory`.

Credentials are `service_account_key` (an ADC JSON blob of `type:
service_account`, `authorized_user`, `external_account`, or
`impersonated_service_account`) or `file_path` (ADC JSON file on
disk, same four types; defaults to
`~/.config/gcloud/application_default_credentials.json`).
Only `service_account` creds can mint V4 signed URLs; reads under
every other credential type pull bytes through the JSON download
endpoint instead. The GCE/GKE metadata server, the AWS /
`executable` `external_account` source flavors, and workforce
(user-identity) federation are not implemented in-process.

### `azure`

Azure Blob and Azure Data Lake Storage Gen2 (HNS-aware). Addresses
are `azure://<account>/<container>/<path>`. The Azure plugin
**rejects unknown config keys** (`CONFIG_KEYS` is a strict
whitelist), so don't add a `prefix` field. Config keys:

- `account` (**required**) and `container` (**required**).
- `endpoint_suffix` — optional; default `core.windows.net` (override
  for sovereign clouds).
- `blob_endpoint` — optional full blob-tier URL (scheme, host, port,
  path prefix); overrides `endpoint_suffix` for that tier. Use
  `https://` for real custom, private-link and sovereign endpoints.
  `http://127.0.0.1:10000/devstoreaccount1` is the **Azurite emulator**
  form and is emulator-only.
- `dfs_endpoint` — the same for the ADLS Gen2 `dfs` tier. May be set
  on its own (the blob tier then stays on `endpoint_suffix`); an HNS
  connection that sets `blob_endpoint` must set this too.
- **Prefer `https://`.** A plain-`http://` endpoint is accepted with
  any credential mode and on any host — `http://azurite:10000` is a
  supported emulator shape, and needs no extra key. On a non-loopback
  host the connection logs a `warn`, because object bytes and metadata
  cross the link in the clear, a caller `sas_token` is readable in the
  request URL, an OAuth token in the `Authorization` header, and the
  redirect-following read and write paths hand out a five-minute
  Service SAS that can travel in the clear. Use `http://` only for an
  emulator; for real custom, private-link and sovereign endpoints use
  `https://`.
- `hierarchical_namespace` — bool; set to `true` for ADLS Gen2 HNS
  accounts. `instantiate` checks this matches the account's actual
  mode.
- `change_feed_enabled` / `change_feed_segment_lag_seconds` /
  `change_feed_poll_interval_seconds` for `watch_directory` (flat
  Blob accounts only).

Credentials are picked from four distinct methods, in this
resolution order: `account_key` (Shared Key signing) → `sas_token`
(appended verbatim) → workload identity (`federated_token_file` +
`client_id` + `tenant_id`) → service principal (`client_id` +
`client_secret` + `tenant_id`). Managed Identity / IMDS, Azure CLI
session reuse, and the rest of the `DefaultAzureCredential` chain
are not implemented in-process.

### `huggingface`

Hugging Face Hub repositories (read, and written as Hub commits) and
Storage Buckets (read, and written through the Hub's Xet content
store). One connection serves one repository or
one bucket. Repository addresses are
`hf://{models|datasets|spaces}/<namespace>/<name>/<path>`, with an
optional `?revision=<ref>` query pinning any address to a git revision
(a pinned address is a read target: a mutation on it is refused with
`InvalidArgument`); bucket addresses are
`hf://buckets/<namespace>/<name>/<path>` and take no query at all — a
bucket is flat and unversioned, so every
query key is refused with `InvalidArgument`. When an `alias` layer sits
above the backend, the Hub's own URL resolves as well — `https://` or
`http://`, on `huggingface.co`, `www.huggingface.co` or `hf.co`,
prefixed `datasets/`, `spaces/` or `buckets/` for those types — with
`?revision=` carrying through on a repository; the Hub's `/blob/`,
`/resolve/` and `/tree/` web-view links are not unwrapped. Config keys:

- `repo_id` (**required**; `namespace/name`).
- `repo_type` — optional; `model` (default), `dataset`, `space`, or
  `bucket` (a Storage Bucket).
- `revision` — optional; a repository connection's default revision
  (default `main`). It does not apply to a bucket: any value other than
  the default is refused when the connection is added. Writes need a
  branch: a connection on a 40-hex commit sha or a `refs/…` name keeps
  the read set.
- `read_only` — optional bool; `true` keeps a tokened repository or
  bucket connection on the read set whatever its token can do.

The single credential is `token` (a `hf_…` access token; read scope
serves every read, and a mutation needs write scope on the repository
or bucket), with a descriptor
default of `${HF_TOKEN}`; an empty bundle connects anonymously and
serves reads of public repositories and public buckets. A tokened
repository connection on a branch advertises `write`, `write_stream`,
`delete`, `copy` and `rename`. A write and a delete are
one Hub commit each — a regular file rides inline, and a file the
Hub classifies as LFS, by a `.gitattributes` pattern or by its content
and size, is uploaded with Git LFS first — with
`if_dest` and `if_match` enforced through the commit's `parentCommit`,
the `message` as the commit summary and description, and the returned
`version` the commit sha. A rename is one commit too, atomic, for a
regular file and an LFS file alike. A copy is native for an LFS file
only, one commit with no upload; a copy of a regular file answers
`Unsupported`, which a `copy_rename_fallback` layer emulates by
reading the source and writing the destination as a streamed write. A
streamed body is accepted: one that ends within 10 MiB is written as
its bytes would be, a longer one is uploaded to the Hub's Xet content
store and committed as an LFS file. A non-empty
`user_metadata` map answers `Unsupported`. The plugin does not
probe the token's scope — a read-scoped token is refused by the Hub at
commit time with `PermissionDenied`. A tokened bucket connection
advertises `write`, `write_stream`, `delete`, `copy` and `rename` too:
a write uploads the content to the
Hub's Xet content store through the Hub's own `hf-xet` client and binds
the path to the content's hash with one batch request, a streamed
body is uploaded chunk by chunk, a copy within the bucket is one batch
line, and a rename is a copy then a delete and is not atomic, a delete
reads
the path with `paths-info`, removes a present file with one batch
line, answers `Ok(())` when nothing is there, and refuses a directory
prefix with `InvalidArgument`, `info.etag` is the file's Xet content
hash and `info.version` is `None`. A bucket write takes no precondition — an
`if_dest` other than overwrite and a delete's `if_match` answer
`Unsupported` before any request — and drops the `message`.
Metadata updates and directory creation answer `Unsupported`; a
directory watch works on a Storage Bucket added with a token, over the
Hub's live-follow stream, and answers `Unsupported` on a repository and
on a bucket added without a token; a watch on a bucket that does not
change reports `Lapsed` about every 20 minutes, so relist on it; a copy of a regular repository file answers
`Unsupported` (a `copy_rename_fallback` layer emulates it);
version listing walks a repository's commit history and answers
`Unsupported` on a bucket.

### `opendal`

Long-tail backends fronted by Apache OpenDAL. Pick a `service` —
the descriptor's enum advertises **only** the services this workspace
compiles in, namely `fs`, `s3`, and `webdav`. Other OpenDAL services
(http, sftp, hdfs, etc.) are not enabled and will be rejected at
`instantiate`. Config keys:

- `service` (**required** enum: `fs` | `s3` | `webdav`).
- `endpoint` — optional; passed through to the chosen driver.
- `config_json` — optional flat JSON string-map of driver knobs
  (`bucket`, `region`, `root`, `username`, ...).
- `prefix` — optional URL; route prefix shown to callers (defaults
  to `opendal://<service>/`).

Credentials are a fixed shared set: `access_key_id` +
`secret_access_key` (for the OpenDAL `s3` driver), `password` (for
WebDAV), and `private_key`. Note that the OpenDAL `s3` driver uses
the **bare** `access_key_id` / `secret_access_key` names — not the
`aws_*`-prefixed names that the first-party `s3` plugin uses — so
the credential shapes are not interchangeable. For S3-shaped
storage that needs the full conditional-write / version-listing
capability set, prefer the first-party `s3` plugin.

### `nucleus`

NVIDIA Omniverse Nucleus is the content-collaboration server for
the Omniverse platform. Pick this backend when:

- You have an Omniverse Nucleus server deployed (`omniverse://`
  URLs).
- You need checkpoint-based versioning (Nucleus tracks per-path
  checkpoint history; `list_versions` enumerates them newest-first
  and an `?&<checkpoint>` URL selector pins reads to a specific
  checkpoint).
- You need ACL-aware permissions on `stat`
  (`populates_effective_permissions_on_stat = true`).

Configuration is minimal: `server` (the `host[:port]` of the
Nucleus server) is the only required key. `endpoint` overrides
SOWS discovery for production session establishment; `prefix`
scopes which paths the backend instance serves (default `/`);
`use_lft` (default `true`) gates the LFT redirect path for bulk
bytes.

`if_match` on this backend is an opaque etag string — Nucleus's
mutating omni1 method that carries a conditional (`update_asset`)
accepts only an etag. Pass `if_match: Some(etag_string)`. The
checkpoint selector lives in the URL (`?&<N>`), not in `if_match`.

See [`ovstorage-user-authenticate-to-backend`](../ovstorage-user-authenticate-to-backend/SKILL.md)
for the four credential methods (`access_token`, `sso`, `userpass`,
`api_token`) and the keyring-backed refresh-token warm-continue. An
`access_token` is passed directly to ConnLib authorization; when it expires,
the caller supplies a replacement through credential update.

### `broker`

Routes traffic through an upstream `ovstorage-broker` daemon. The
broker holds long-lived cloud credentials, enforces per-call
authorization, runs broker-side metadata + byte caching, and keeps
credentials off the calling host. The broker is not recommended for new
deployments: pick this backend only to reach a broker that already exists,
and otherwise configure a direct backend in-process. Where a broker already
exists, route through it when:

- You want a credential boundary: the calling process holds only
  short-lived broker bearers, not S3 / GCS / Azure keys.
- You want per-call authorization (allow / deny / audit) against a
  configured built-in authorization policy.
- You're running zero-trust fleets, workload-identity-federated
  deployments, or want a shared metadata cache in front of the
  cloud.

Configuration is minimal: `address` (broker discovery URL or direct
gRPC endpoint) is the only required key. Accepted shapes:

- `https://broker.example.com` — HTTPS discovery (fetches
  `/api/v2/services` for the broker endpoint, falling back to
  `/api/v1/services`).
- `http://localhost` — plaintext-HTTP discovery (honored only for
  `localhost`, IP literals, and `.local` hosts).
- `grpc+tls://host:port` / `grpc+tcp://host:port` — direct gRPC,
  skipping discovery.
- `/path/to/socket` — Unix domain socket.
- `pipe:NAME` — Windows named pipe.

Optional `oidc_client_name` (default `"default"`) selects an entry
from the broker's published `auth-config.clients.<name>` when the
deployment publishes auth-config under a non-default key.

Address roots come from the broker on `ListAddressRoots` after
`instantiate`. The library merges them into the routing table; the
per-route capability profile mirrors the upstream plugin's profile
field-by-field (so a brokered `s3://corp-prod/` route advertises
the same `supports_recursive_list`, `supports_version_listing`,
`version_list_order`, `watch_directory_kinds`,
`redirect_size_threshold`, etc. it would in Direct mode).

See [`ovstorage-user-authenticate-to-backend`](../ovstorage-user-authenticate-to-backend/SKILL.md)
for the `client_credentials` credential method and the
broker-driven interactive PKCE / device flow.

## Recipe

1. Run [`ovstorage-user-getting-started`](../ovstorage-user-getting-started/SKILL.md) and confirm
   the backend kind appears in `backend_kinds`. That list is the layers this
   stack declares, so a kind you know the library supports — `file` included —
   is absent until the config declares a layer for it.
2. Match the address root you need to the backend's URL scheme and configured
   `address_roots`. A public `s3://`, `gs://` or `azure://` address may be
   readable with no route of its own when the host grants an anonymous
   fallback for that scheme — read-only, and anonymous in the strict sense
   (no credential of any kind is attached); the sign is a hidden `s3:///`
   root in the doctor report. Every mutation through it answers
   `Unsupported`, so configure a connection when you need to write.
3. Check capabilities before relying on writes, recursive list, directory
   delete, watches, or optimistic concurrency.
4. Follow [`ovstorage-user-authenticate-to-backend`](../ovstorage-user-authenticate-to-backend/SKILL.md)
   before first use if the descriptor has credential fields.

## References

- [`docs/public/library-rust/README.md`](../../docs/public/library-rust/README.md) for route
  and connection setup.
- [`docs/public/plugin-storage/README.md`](../../docs/public/plugin-storage/README.md) for
  plugin capability vocabulary.
- [`plugin-file`](../../docs/public/plugin-storage/plugin-file.md)
  and [`plugin-http`](../../docs/public/plugin-storage/plugin-http.md)
  for backend-specific semantics.
- [`plugin-services-client`](../../docs/public/plugin-storage/plugin-services-client.md)
  for the `omniverse-storage-service` backend.
- [`plugin-s3.md`](../../docs/public/plugin-storage/plugin-s3.md) for
  AWS S3 and S3-compatible object stores.
- [`plugin-gcs.md`](../../docs/public/plugin-storage/plugin-gcs.md)
  for Google Cloud Storage.
- [`plugin-azure.md`](../../docs/public/plugin-storage/plugin-azure.md)
  for Azure Blob and ADLS Gen2.
- [`plugin-opendal.md`](../../docs/public/plugin-storage/plugin-opendal.md)
  for OpenDAL-fronted long-tail backends.
- [`plugin-nucleus.md`](../../docs/public/plugin-storage/plugin-nucleus.md)
  for the Omniverse Nucleus content-collaboration server.
- [`plugin-broker.md`](../../docs/public/plugin-storage/plugin-broker.md)
  for the broker-client cdylib.
