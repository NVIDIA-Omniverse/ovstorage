<!--
SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0
-->

# content-cache-proxy

A buildable stand-in for a usd-content-cache deployment: the nginx forward
proxy that storage-core's CI runs its whole integration suite through. The
`ovstorage` live suite routes storage-origin reads through it when
`OVSTORAGE_CONTENT_CACHE_URL` is set, both locally and in the
`live (content-cache)` leg of the cloud-live workflow.

## Provenance, and the rule for changing these files

`Containerfile`, `nginx.conf`, and `entrypoint.sh` are vendored from the
internal `storage-api-cicd-containers` repository, component `nginx-proxy`,
release tag **`nginx-proxy-0.0.23`** (commit `82a43821`). Apart from the two
`SPDX-` comment lines (and the blank line after them) this repository adds at
the top of each, the three files are that release, byte for byte. The registry
that publishes the built image is not reachable from GitHub-hosted runners,
which is why the source is vendored and the image is built on the runner
instead.

storage-core's `test-linux-x86_64-proxy` CI job and local compose file still
pin `nginx-proxy-0.0.22`. `0.0.23` differs from it in six ways:

- `nginx.conf` keys the cache on `$http_host` (host plus any explicit port)
  instead of `$host`, so origins on one host that differ only by port never
  share an entry.
- `nginx.conf` stores only a `GET` carrying `If-Match`, keyed with its value,
  and bypasses every other read without storing it. That is usd-content-cache's
  default policy (`requiresVersioning: true`): an unpinned read always reaches
  the origin, and a read pinned to an etag is cached under it.
- `nginx.conf` verifies the origin's certificate as production
  usd-content-cache does (`proxy_ssl_verify on`, the image's
  `/etc/ssl/certs/ca-certificates.crt`, `proxy_ssl_verify_depth 2`), and sends
  and verifies the bare `$host` instead of `$http_host`. `0.0.22` leaves
  verification at nginx's default of `off`.
- `nginx.conf`'s access log records the request path without its query, and
  drops the Referer, instead of logging `$request` and `$http_referer`: a
  signed URL carries its credential in the query and stays valid after the
  line is written. In place of the query it logs only the non-secret keys that
  tell metadata from payload (`arg_alt`, `arg_comp`, and `has_list_type`,
  `has_versions`, `has_versioning`, `has_location` as `0`/`1`).
- `nginx.conf` writes its error log to the FIFO `/tmp/nginx-error.fifo`
  instead of `/var/log/nginx/error.log` (the base image's link to stderr), and
  `entrypoint.sh` creates the FIFO and copies it to stderr through an `awk`
  filter that rewrites every query string, up to the next space, to
  `?<redacted>`. nginx's error log quotes a failed request's request line,
  upstream URL, and Referer, and `0.0.22` passes them through unfiltered.
- `Containerfile`'s `HEALTHCHECK` connects to both IPv4 listeners with `nc -z`.
  `0.0.22`'s `wget http://localhost:8080/` can never pass: busybox `wget`
  tries `::1` first, which the IPv4-only listeners refuse, and over IPv4 the
  request is forwarded back to the proxy's own plain listener and answered
  `502`.

Do not tune the proxy otherwise: a change to how the cache keys, bypasses, or
forwards headers belongs upstream first, and then arrives here as a bump of the
tag above. To check the vendored copy against a checkout of the upstream
repository:

```sh
UPSTREAM=/path/to/storage-api-cicd-containers
for f in Containerfile nginx.conf entrypoint.sh; do
  diff -B <(grep -v '^# SPDX-' "tools/docker/content-cache-proxy/$f") \
          <(git -C "$UPSTREAM" show "nginx-proxy-0.0.23:nginx-proxy/$f") \
    && echo "$f: in sync"
done
```

When bumping: replace the three files, update the tag and commit in this
README and `UPSTREAM_TAG` in `tools/ovtasks/_content_cache_proxy.py`, bring the
comparison with storage-core's pin up to date, and re-run
`make lint-content-cache-proxy`, which checks the properties the suite and the
tooling rely on (below) are still present in the new configuration. The base image is pinned by tag exactly as upstream pins
it.

## What the suite and the tooling rely on

Facts about `nginx.conf` that the harness, the ovtasks module, and the CI
assertions are built on. Each is checked by `make lint-content-cache-proxy`.

- Two listeners: **8080** plain and **8443** TLS, with a self-signed
  `CN=localhost` certificate that `entrypoint.sh` mints at container start. It
  cannot be pinned ahead of time, so a client of the 8443 listener must turn
  proxy-hop certificate verification off (`OVSTORAGE_CONTENT_CACHE_TLS_VERIFY=false`)
  or use 8080.
- Absolute-form forward proxying with **no CONNECT**: `proxy_pass
  https://$http_host` always talks HTTPS to the origin named by the `Host`
  header, whatever scheme the request line carried. A client that tries to
  tunnel gets an error, and the cache never sees that traffic.
- **Origin certificates are verified**: `proxy_ssl_verify on` against the
  system CA bundle at depth 2, with the bare `$host` as the name. An origin
  whose certificate is expired, self-signed, untrusted, or for another name is
  answered `502`, logged as `upstream SSL certificate verify error` (or `does
  not match`) in the error log.
- Every response carries **`X-Cache-Status`** (`HIT`, `MISS`, `BYPASS`,
  `EXPIRED`, `STALE`, `UPDATING`, `REVALIDATED`). The readiness probe keys on
  it, and the plugins surface it as the `content_cache.status` field.
- The access log is the `with_headers` format, one line per request with a
  `cache=<status>` field, written to the container's stdout. `docker logs` is
  therefore the record of what went through the cache, and
  `content_cache_proxy.py check-logs` reads it and prints only host, method,
  response status, cache status, and how it classified the line. The access
  log never records a query string or a Referer: each line carries the
  request path, the `alt` (GCS) and `comp` (Azure) query values, and whether
  S3's `list-type`, `versions`, `versioning`, or `location` key was present,
  which is all `check-logs` needs to tell metadata from payload. `verify`
  refuses a `log_format` that names `$request`, `$request_uri`, `$args`,
  `$query_string`, `$http_referer`, a credential header, or any `$arg_` but
  those two. nginx's error log quotes a failed request's request line,
  upstream URL, and Referer, so it is written to a FIFO that `entrypoint.sh`
  filters: every query string becomes `?<redacted>` before the line reaches
  the container's stderr, and the TLS and upstream diagnostics survive. The
  command still never echoes unparsed lines. Each required backend must show a
  successful payload GET HIT and a metadata BYPASS; the HIT is a repeat of a read pinned with `if_match`,
  which the live suite's write/stat/read scenario performs. A backend named in
  `OVSTORAGE_CONTENT_CACHE_HEADER_AUTHORIZED_BACKENDS` authorizes its payload
  reads in a request header, so they go direct to the origin: it must show
  the metadata BYPASS and no successful payload GET at all. A backend named in
  `OVSTORAGE_CONTENT_CACHE_UNCACHED_PAYLOAD_BACKENDS` sends its payload reads
  through the proxy without `If-Match`, pinned or not, so the proxy never
  stores one: it must show the metadata BYPASS, and every successful payload
  GET it shows must be a BYPASS too. Hugging Face payloads may use the `hf.co`
  CDN/Xet domains; its live fixture must include a file that redirects to a
  data CDN.
- Cache policy: only a `GET` carrying an `If-Match` value is looked up and
  stored, 200/206/301/302 for 30 s and 403/404 for 1 s. That is
  usd-content-cache's default (`requiresVersioning: true`). A `GET` without
  `If-Match`, any `HEAD`, any request with a `Cache-Control` value, and
  `POST`/`PUT`/`DELETE`/`PATCH` bypass the store and are never stored (writes
  through the proxy are allowed, unlimited body size). The key is the method,
  `$http_host` (host and port), the request URI, and the `Range`, `If-Match`,
  and `If-Modified-Since` values. Header names containing characters outside
  `[A-Za-z0-9-_]` are silently dropped by nginx on the way to the origin.

## Deployment trust

The fixture terminates the client's proxy TLS hop and opens its own TLS
connection to the origin, which it verifies the way production
usd-content-cache does: [`proxy_ssl_verify on`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_ssl_verify)
against the image's system CA bundle (Alpine's `ca-certificates-bundle`, part
of the base image), hostname-checked against the bare `$host`. The depth of 2
admits two intermediate certificates. Azure Blob's chain needs both (a
Microsoft TLS G2 RSA issuing CA under Microsoft TLS RSA Root G2, cross-signed
by DigiCert Global Root G2), as does the probe origin `example.com`; S3, GCS,
`huggingface.co`, and the Hub's `hf.co` CDN hosts need one. A depth of 1
fails Azure. The client's `content_cache_tls_verify` setting governs only the
client-to-proxy hop.

The cache key excludes header credentials, and the fixture ignores origin
Cache-Control. Deploy it within a shared trust scope where readers may reuse
the same cached objects. A cached response does not re-check the current
caller's origin authorization. Cache policy and principal isolation belong to
the deployed UCC; the client transport preserves the selected policy.

## Running it

```sh
make content-cache-proxy-up        # build + run + wait for readiness
# check-logs reads the Hugging Face fixture variables too, so export them
# rather than passing them to the suite alone. The read fixtures are a public
# dataset and a public Storage Bucket of one name; the type is needed
# because an unset one is a model.
export OVSTORAGE_HUGGINGFACE_REPO_ID=nvidia/ovstorage-cicd-public
export OVSTORAGE_HUGGINGFACE_REPO_TYPE=dataset
export OVSTORAGE_HUGGINGFACE_PUBLIC_BUCKET=nvidia/ovstorage-cicd-public
OVSTORAGE_REQUIRE_LIVE_BACKENDS=azure,s3,gcs,huggingface,huggingface-public-bucket \
  make test-integration-live-content-cache
# Hugging Face CDN reads never carry If-Match, so they are never stored.
export OVSTORAGE_CONTENT_CACHE_UNCACHED_PAYLOAD_BACKENDS=huggingface
# Only when GCS runs on a keyless credential (application-default authorized
# user, workload identity federation, impersonation). With a service-account
# key add gcs to the uncached list above instead.
# export OVSTORAGE_CONTENT_CACHE_HEADER_AUTHORIZED_BACKENDS=gcs
OVSTORAGE_REQUIRE_LIVE_BACKENDS=azure,s3,gcs,huggingface,huggingface-public-bucket \
  python tools/ovtasks/content_cache_proxy.py check-logs
make content-cache-proxy-down
```

Four labels share the Hub's hosts: `huggingface`, `huggingface-public-bucket`,
`huggingface-write` and `huggingface-bucket`. `check-logs` counts them as one
backend and then asks two things of the Hub lines: none may be anything but a
`GET` or a `HEAD`, because a Hub write goes direct to the origin, and each
label that is named must have a metadata `BYPASS` of its own, so no target's
lines stand in for another's. The variables that name each target's
repository or bucket must be exported for `check-logs` as they were for the
suite; a named label whose variable is missing stops `check-logs` with an
error.

When `huggingface` is named, one Hub line must be a metadata `BYPASS` for the
repository named by `OVSTORAGE_HUGGINGFACE_REPO_ID` and
`OVSTORAGE_HUGGINGFACE_REPO_TYPE`, under `/api/<type>s/<id>/` or the
repository's `resolve/` route. An unset type is a model, so a dataset fixture
needs the type exported as well.

`huggingface-public-bucket` is the live target that reads a public Hugging
Face Storage Bucket anonymously. When it is named, as in the recipe above,
one Hub line must be a metadata `BYPASS` for the bucket named by
`OVSTORAGE_HUGGINGFACE_PUBLIC_BUCKET`, under `/api/buckets/<id>/` or
`/buckets/<id>/resolve/`. A bucket whose id only starts the same does not
satisfy the rule. Its listings and resolve requests cross the proxy as
metadata and its CDN reads as payload, none of them stored.

`huggingface-write`, the live target that writes to a Hugging Face repository,
may be added to both lists. When it is named, one Hub line must be a metadata
`BYPASS` for the repository named by `OVSTORAGE_HUGGINGFACE_WRITE_REPO_ID` and
`OVSTORAGE_HUGGINGFACE_WRITE_REPO_TYPE`.

`huggingface-bucket`, the live target that writes to a Hugging Face Storage
Bucket, may be added to both lists as well and is counted under the same
hosts. Its bucket info, listings and resolve requests cross the proxy as
metadata, its signed CDN reads as payload, and its `paths-info`, batch and
Xet traffic go direct, so the rule that no Hub line may be anything but a
`GET` or a `HEAD` covers it too. When it is named, one Hub line must be a
metadata `BYPASS` for the bucket named by `OVSTORAGE_HUGGINGFACE_BUCKET`,
under `/api/buckets/<id>/` or `/buckets/<id>/resolve/`. A dataset and a
bucket of one id do not satisfy each other's rule.

S3 needs neither variable, and neither does Azure on a Shared Key or SAS
credential: their payload reads are presigned (an S3 presign, an Azure SAS)
and send a pinned read's etag as `If-Match`, so the suite's repeated pinned
read is their `HIT`. An Azure run on an Entra OAuth credential authorizes its
payload reads with a bearer header instead, so they go direct to the origin
and never reach the proxy: name `azure` in
`OVSTORAGE_CONTENT_CACHE_HEADER_AUTHORIZED_BACKENDS` for that run. Hugging Face
settles a pin against the Hub's resolve and never sends `If-Match` to its CDN,
so `huggingface` always belongs in
`OVSTORAGE_CONTENT_CACHE_UNCACHED_PAYLOAD_BACKENDS`. Where `gcs` goes has to
match the GCS credential the run used, and a run passes `check-logs` with only
the matching setting:

- **Keyless GCS credential**: application-default credentials from
  `gcloud auth application-default login`, workload identity federation (the
  cloud-live workflow's credential), or service-account impersonation. Name
  `gcs` in `OVSTORAGE_CONTENT_CACHE_HEADER_AUTHORIZED_BACKENDS`. These
  credentials send a bearer header on payload reads, which therefore go direct
  to the origin and never reach the proxy. `check-logs` expects GCS metadata
  requests (`storage/v1` stat and list calls) logged with `BYPASS`, and fails
  if any successful GCS payload GET (`alt=media` or a signed object URL)
  appears in the log.
- **Service-account key**: name `gcs` in
  `OVSTORAGE_CONTENT_CACHE_UNCACHED_PAYLOAD_BACKENDS`. Payload reads use V4
  signed URLs, which carry the grant in the query and go through the cache,
  and carry a pin as a signed `x-goog-if-generation-match` header rather than
  `If-Match`. The precondition header is inert, so pinned reads keep the cache
  route, but the proxy's default policy never stores one. `check-logs` expects
  the metadata `BYPASS` and fails on any GCS payload GET that was not a `BYPASS`.

Left out of both, `gcs` must show a payload `HIT`, which neither kind of run
can produce.

`content-cache-proxy-up` publishes the container's listeners on
`127.0.0.1:8080` and `127.0.0.1:8443` and prints the
`OVSTORAGE_CONTENT_CACHE_URL` / `OVSTORAGE_CONTENT_CACHE_TLS_VERIFY` pair to
export for a manual run. The container is deliberately not started with
`--rm`: a proxy that dies mid-suite must keep its log for the diagnosis, and
`content-cache-proxy-down` removes it together with its anonymous
`/var/cache/nginx` volume (by name, whatever ports it was published on). `docker compose up --build` from this directory produces the same
container under the same name, on those same two ports.

### When 8080 or 8443 is already taken

The listeners inside the container are fixed at 8080 and 8443 by the vendored
`nginx.conf` and do not change. The loopback ports they are published on do:
`OVSTORAGE_CONTENT_CACHE_PROXY_PLAIN_PORT` and
`OVSTORAGE_CONTENT_CACHE_PROXY_TLS_PORT` (defaults 8080 and 8443) move one or
both, and the readiness probe, the printed `export` lines, the default `probe`
URL, and the Makefile's `CONTENT_CACHE_PROXY_URL` all follow, so the
`*-content-cache` targets need nothing beyond the same variable:

```sh
OVSTORAGE_CONTENT_CACHE_PROXY_TLS_PORT=18443 make content-cache-proxy-up
OVSTORAGE_CONTENT_CACHE_PROXY_TLS_PORT=18443 OVSTORAGE_REQUIRE_LIVE_BACKENDS=azure,s3 \
  make test-integration-live-content-cache
```

A `start` that cannot bind a port removes the half-created container and fails
with docker's reason plus the two variable names; a value that is not a port
in 1-65535, or one port for both listeners, fails before docker is invoked.
The compose file does not read the variables and keeps the fixed pair.
