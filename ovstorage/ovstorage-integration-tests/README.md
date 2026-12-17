<!--
SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0
-->

# ovstorage-integration-tests

Application-level integration suite for the **shipped routed `Stack` API** —
exercised exactly as an application developer uses it.

There is one scenario contract. The harness constructs the object an app
constructs: one `Stack` with an explicit
`alias → redirect_follower → retry → router` chain, with one backend Layer per
available plugin kind under the router, then operates **by address**
(`file:///…`, `azure://…`, `s3://…`, `gs://…`, `hf://…`). The router picks the
backend Layer by URL prefix; redirect-following happens inside the chain.

Backend Layers are **`dlopen`'d at runtime** from the staged ABI-v2 plugin
directory, so the per-plugin `#[unsafe(no_mangle)]` FFI exports never collide
and one test binary drives every backend through the same plugin boundary an
application uses. The crate depends on host-side crates only — `ovstorage`,
plus `ovstorage-authz` for the attribution overlay — and never on a plugin
crate. A repository test run therefore has two load-bearing parts:
stage this checkout's plugin cdylibs, then point the harness at exactly that
staging directory and require the wrapper chain plus the backends intended for
that run.

## The composition is load-bearing, not boilerplate

`redirect_follower` is not optional. The azure and s3 backends answer *every*
`read` with `ReadResult::Redirect` (a SAS / presigned URL); only the follower
resolves it, so a chain without it cannot read a single cloud object. The
follower is also what gives cloud targets `materialize`, via its
staged-temp-file fallback — which is why `read_stream_and_materialize` passes
with no byte cache composed.

The Rust harness sets `parallel_read_part_bytes = 1048576` on the follower and
on every `gcs` and `huggingface` connection. Live objects are a few MiB, at or
below the 8 MiB default part, so without it no live read would exercise
parallel ranged GETs.

## Running

No test is `#[ignore]`d and nothing is `cfg`-gated. Every case is entered by
`cargo test`; the ones that cannot run skip *visibly* on stderr. The canonical
repository entry point is the Make target, because it establishes the staged
plugin and hermetic-guard contract around that Cargo invocation:

```sh
# Hermetic, credential-free. A normal local run requires only `file`.
make test-integration

# Live cloud. The target rejects an empty or file-only require list before it
# attempts credential setup.
OVSTORAGE_REQUIRE_LIVE_BACKENDS=azure,s3 make test-integration-live

# Live cloud with the content cache configured, against a local
# usd-content-cache stand-in: the nginx forward proxy storage-core's CI runs its
# suite through, built from tools/docker/content-cache-proxy. Metadata reads and
# URL-signed or anonymous payload reads go through it; header-authorized payload
# reads, writes, and token and control-plane traffic go direct. It stores only a
# read pinned with `If-Match`, as a default usd-content-cache does. `check-logs`
# prints the proxy's sanitized routing summary and asserts what CI asserts (see
# "Other knobs").
make content-cache-proxy-up
OVSTORAGE_REQUIRE_LIVE_BACKENDS=azure,s3 make test-integration-live-content-cache
OVSTORAGE_REQUIRE_LIVE_BACKENDS=azure,s3 make test-integration-python-live-content-cache
OVSTORAGE_REQUIRE_LIVE_BACKENDS=azure,s3 python tools/ovtasks/content_cache_proxy.py check-logs
make content-cache-proxy-down
```

To reproduce the full hermetic CI matrix locally, start the pinned fixtures and
require their emulator origins explicitly:

```sh
python tools/ovtasks/fake_gcs.py start
python tools/ovtasks/azurite.py start
OVSTORAGE_AZURITE_ENDPOINT=http://127.0.0.1:10000 \
OVSTORAGE_FAKE_GCS_ENDPOINT=http://127.0.0.1:4443 \
make INTEGRATION_HERMETIC_REQUIRE=file,azure,gcs test-integration

# Run the same matrix through the Python binding.
OVSTORAGE_AZURITE_ENDPOINT=http://127.0.0.1:10000 \
OVSTORAGE_FAKE_GCS_ENDPOINT=http://127.0.0.1:4443 \
make INTEGRATION_HERMETIC_REQUIRE=file,azure,gcs test-integration-python
```

The endpoint variables accept HTTP(S) loopback IPs only. They select published
emulator identities and never reuse ambient live-cloud credentials. Live
requests are resolved separately, so `OVSTORAGE_FORBID_LIVE_BACKENDS` still
rejects a real fixture and credential before any connection is attempted.
The pinned fake-GCS server covers JSON request composition, pagination,
redirects, ordinary reads/writes, copy/rename, range reads, streaming, and
user metadata carried on a write, read back by a stat requesting user metadata, or set by
a metadata patch. It
does not faithfully reproduce bucket IAM, conditional-write preconditions,
directory-marker stat behavior, or metadata-key removal; those four scenarios
remain explicit emulator skips and continue to run against live GCS.

Both targets build and stage the ABI-v2 backend plugins and C++ driver, set the
per-plugin overrides to this checkout's artifacts, require the staged plugin
set, and pass `--nocapture` so connect and skip lines remain visible. A bare
`cargo test -p ovstorage-integration-tests` does none of that setup: it uses
whatever is already present in the compiled-in or ambient plugin directory,
does not require a complete staged set, and does not apply the hermetic guard.
It is useful for focused harness debugging after setup, but it is not the
repository integration-test gate.

### The Python leg

The same scenario contract runs a second time through the Python bindings —
the same 25 scenarios over the same backends, so a regression that only breaks
the binding surface is caught rather than assumed absent. `make
test-integration-python` builds this checkout's extension with `maturin
develop` into `target/python-test-venv-<version>` and runs pytest against
`tests/python/`:

```sh
make test-integration-python
```

`tests/python.rs` is a libtest shim so a plain `cargo test` reports the Python
leg's status too. It only *runs* pytest when this checkout's `ovstorage` wheel
and pytest are importable; otherwise it skips visibly with the command to run.
A globally installed `ovstorage` wheel is deliberately ignored, so stale
binding coverage is never reported as this checkout's.

### The C++ leg

A third run of the same contract, through the shipped C++20 wrapper
(`ovstorage-c-source/include/ovstorage.hpp`), as a **Rust → C++ live handoff**:
`tests/cpp.rs` composes the same `app()` Stack the Rust leg drives, exports its
root with `ovstorage::export_handle`, and hands the handle to a `dlopen`'d
driver (`tests/cpp/cloud_driver.cpp`) that imports it with
`ovstorage_import_handle` and drives the scenario against the C++ RAII types.

The handoff is not an implementation detail — it is the only way this leg can
reach a cloud backend at all. The shipped pure-C runtime is file-backend-only
by design (no HTTP, no TLS, **no redirect follower**), while Azure and S3 answer
every read with a redirect. Importing the real Rust Stack, which has the
follower, is both what makes cloud reads work and what real C++ hosts do.

`make build-test-plugins` builds the driver from
`tests/cpp/CMakeLists.txt` — the full pure-C source set plus the C++ TU in one
standalone `.so`, never linked against `ovstorage-plugin`'s rlib (both export
`ovstorage_plugin_*`). It needs cmake ≥3.16 and a C++20 toolchain (GCC 13+,
Clang 17+); without either, staging says so loudly and every C++ case skips
visibly. `OVSTORAGE_REQUIRE_CPP20=1` or `OVSTORAGE_REQUIRE_TEST_PLUGINS=1`
turns that into a hard failure for a runner known to clear the floor.

Two scenarios have no C++ equivalent and are skipped with a stated reason
rather than quietly dropped:

| Scenario | Why the C++ leg skips it |
|---|---|
| `key_encoding` | the scenario asserts *address composition*; there is no C/C++ equivalent of `address::join_relative` |
| `message_annotation` | the C ABI cannot express the scenario: `OvStorage_WriteOptions` carries `checkpoint_message` but no user metadata, and `OvStorage_CopyOptions` and `OvStorage_UpdateMetadataOptions` carry no message, so the leg cannot stash the annotation beside caller metadata or on a copy or patch |

`update_metadata` and `attribution_round_trip` run in reduced form:
`OvStorage_UpdateMetadataOptions` has no `allow_rewrite_emulation` (so a
backend that can only emulate the patch — S3 — skips both metadata scenarios);
and the C ABI carries no request extensions, so `attribution_round_trip`
cannot present a principal to an attribution layer and instead pins the
portable half — the reserved key `ovstorage_modified_by` stored and read back
under its exact spelling.

The three `read_only_*` scenarios are implemented in full in the driver —
ranged reads through `ovstorage::ReadOptions`, versions through
`list_versions` / `get_latest_version` — with the same in-driver capability
gates as the other legs.

The suite is a plain workspace member, so `make test` runs its Rust and C++
legs as part of `cargo test --workspace`. That Make target first stages and
requires this checkout's plugin artifacts and pins the hermetic guards; it is
not equivalent to a bare `cargo test --workspace`. The Python libtest shim may
skip when the checkout's wheel and pytest are unavailable, so
`make test-integration-python` remains the Python integration gate.
`make test-integration-live` is the target that talks to real backends.
`make build-test-plugins` is the staging step; this crate's `build.rs` does
**not** shell out to cargo — it only records `target/test-plugins/` as the
compile-time default plugin directory.

## The guards that keep a green run honest

A runtime-skip model has several ways to lie, and each has a gate that
turns it into a hard failure during app construction (not an end-of-suite test,
whose execution order libtest does not guarantee):

| Variable | Meaning | Use |
|---|---|---|
| `OVSTORAGE_REQUIRE_HERMETIC_BACKENDS` | fail if a listed local/emulator target did **not** connect | hermetic CI — requires `file`, Azurite, and fake GCS rather than accepting skips |
| `OVSTORAGE_REQUIRE_LIVE_BACKENDS` | fail if a listed live target did **not** connect | live CI — stops vanished credentials from going vacuously green |
| `OVSTORAGE_FORBID_LIVE_BACKENDS` | fail if a listed live request resolves | hermetic runs — rejects real fixture credentials before any connection attempt |

Both take a comma-separated list of `backend` or `backend:access`:

```sh
# live job
OVSTORAGE_REQUIRE_LIVE_BACKENDS=azure,s3,azure:hns,s3:versioned \
  make test-integration-live

# full hermetic matrix after starting the two emulators
OVSTORAGE_REQUIRE_HERMETIC_BACKENDS=file,azure,gcs \
OVSTORAGE_FORBID_LIVE_BACKENDS=azure,s3,gcs \
OVSTORAGE_AZURITE_ENDPOINT=http://127.0.0.1:10000 \
OVSTORAGE_FAKE_GCS_ENDPOINT=http://127.0.0.1:4443 \
  cargo test -p ovstorage-integration-tests
```

`backend` alone means that backend's `default` target. `require` additionally
fails on any *recorded connect failure* for the named backend, so a target that
was configured but rejected the credentials is a failure rather than a skip.

`make test`, `make test-ci`, `make test-integration` and
`make test-integration-python` set the hermetic guards themselves. They require
`file` by default; set `INTEGRATION_HERMETIC_REQUIRE=file,azure,gcs` after
starting the emulators to reproduce CI. The live targets take their requirement
list from the caller and clear the hermetic guards.

`huggingface`, `huggingface-public-bucket`, `huggingface-write` and
`huggingface-bucket` are live-only: they have no emulator origin (their hermetic coverage lives in the plugin's
own loopback suites), so never name any of them in
`OVSTORAGE_REQUIRE_HERMETIC_BACKENDS` /
`INTEGRATION_HERMETIC_REQUIRE` — the requirement maps every non-`file`
hermetic backend to an emulator origin and fails as "not connected".

Both live Make targets require the list to contain at least one `azure`, `s3`,
`gcs`, `huggingface`, `huggingface-public-bucket`, `huggingface-write`, or
`huggingface-bucket` selector, optionally with `:default`, `:versioned`, or
`:hns`. They perform that intent check before
sourcing a credential helper, so a missing, empty, or file-only value cannot
launch an unnecessary Vault login. `huggingface-write` takes `:default` or
`:versioned`, and `huggingface-bucket` and `huggingface-public-bucket` take
`:default`; any of them with another suffix stops the run at that check, by
the name of the selector. `huggingface` and `huggingface-public-bucket` are
the two anonymous read targets: a run that names only them needs no
credentials at all, and neither reads a token variable. The credential mapper
serves `azure`, `s3`, `gcs`, `huggingface-write` and `huggingface-bucket`:
when no required selector names one of those, the Make prelude skips the
mapper on its own, so the other clouds' fixtures are never exported into the
run and no login is started.
Such a run leaves whatever an earlier sourcing of the mapper exported into
the calling shell as it is. A run that names `azure`, `s3` or `gcs` and
neither Hugging Face write target gets no Hugging Face handling: no Hugging
Face token or token file is read or judged, and a mapper only takes back
what an earlier sourcing of it exported for those targets.
The prelude sources the mapper with `OVSTORAGE_LIVE_ENV_ONLY` set to the
labels of the selectors the mapper serves, comma-separated. A mapper that
honours the variable narrows `azure`, `s3` and `gcs` as one group, so naming
one of them brings the fixtures and credentials of all three, and narrows
`huggingface-write` and `huggingface-bucket` one by one. A run whose list names no
`azure`, `s3` or `gcs` therefore neither needs the other clouds' credentials
nor takes their fixtures live, and a credential store that cannot be reached
ends such a run in the missing-token message, or leaves it to the caller's
`HF_TOKEN`, instead of in the failure itself. A mapper may name its scratch
repository and bucket beside `HF_TOKEN`; under one that does not, or with no
mapper, a run on `HF_TOKEN` needs the repository or the bucket exported as
well. The suite still
runs every target the environment resolves, so cloud credentials already
exported in the calling shell go live in any live run.
`huggingface-write` and `huggingface-bucket` take their token from the mapper,
or from the caller, whose value wins (see
[The Hugging Face write target](#the-hugging-face-write-target) and
[The Hugging Face bucket target](#the-hugging-face-bucket-target)). The harness
remains responsible for validating every selector and for proving each
required target connected.

## Other knobs

- `OVSTORAGE_PLUGIN_DIR` — directory to `dlopen` plugins from. Overrides the
  compile-time default (`<workspace>/target/test-plugins`, written by
  `build.rs`). Honored by the host's `default_plugin_dir()` too.
- `OVSTORAGE_INTEGRATION_PLUGIN_DIR_OVERRIDE` — build-time equivalent, baked
  into the binary. For a tree that stages somewhere else.
- `OVSTORAGE_REQUIRE_TEST_PLUGINS=1` — the repository gate meaning "a
  staged plugin set is mandatory", so a run whose staging step never happened
  fails instead of quietly degrading to file-only coverage. `make test` and
  `make test-integration` set it through their shared staged-test environment.
- `OVSTORAGE_LIVE_FAST=1` — shrink the streaming-write payload from 8 MiB to
  1 MiB for fast iteration.
- `OVSTORAGE_CONTENT_CACHE_URL` — opt storage-origin reads into a
  usd-content-cache forward proxy. Both the Rust and the Python harness read
  it, with `OVSTORAGE_CONTENT_CACHE_TLS_VERIFY`, into the host's
  `[ovstorage.content_cache]` table, exactly as an application configures the
  cache, and set no cache key on any layer or connection themselves. The host
  does the rest: it stamps `content_cache_url` and `content_cache_tls_verify`
  onto every layer that reads them (the graph's `redirect_follower`, and any
  `copy_rename_fallback` or other layer whose kind declares the two fields),
  and derives each connection's cache defaults from the same table, for the
  backends whose descriptors declare those fields only (S3, Azure, GCS,
  Hugging Face, and HTTP; never `file`, which has no origin to route). Hand-set
  keys are refused with `InvalidArgument`: on a layer table whose values
  differ from the table (or on any layer when there is no table), and on any
  connection or runtime `add_connection` request at all, so the table is the
  only way in. The harness prints `◆ CONTENT-CACHE: <url>` when the route is
  active.
  On the `huggingface` target the read scenarios select the smallest LFS file
  within the discovery bounds (4 MiB, 20,000 entries) to exercise the CDN
  payload route; a fixture without one fails. `huggingface-public-bucket`
  takes the smallest file of any kind, because a bucket holds no LFS files.
  The write/stat/read and read-only list/stat/read scenarios
  repeat their full reads and compare bytes in Rust, C++, and Python, and the
  Rust and Python write/stat/read also read the object pinned to its etag twice:
  on S3 and Azure that pin travels as `If-Match`, the one payload read the cache
  stores, so the repeat is the `HIT` the log check below requires.
- `OVSTORAGE_CONTENT_CACHE_TLS_VERIFY` — optional `true` / `false` toggle for
  certificate verification on an HTTPS proxy hop; defaults to `true`.
  Storage-origin read routing, direct writes, and fail-closed proxy behavior
  follow the [content-cache configuration policy](../docs/public/configuration.md).
  The repository's stand-in for such a proxy is `make content-cache-proxy-up`:
  it builds the nginx image storage-core's CI runs its suite through from the
  vendored source in `tools/docker/content-cache-proxy` (its README names the
  upstream release), publishes `127.0.0.1:8080` (plain) and `127.0.0.1:8443`
  (TLS, certificate minted at container start, so it cannot be pinned), and
  waits until a request through it comes back stamped `X-Cache-Status`.
  `OVSTORAGE_CONTENT_CACHE_PROXY_PLAIN_PORT` and
  `OVSTORAGE_CONTENT_CACHE_PROXY_TLS_PORT` move those two loopback ports when
  another daemon owns them; the targets below follow the TLS port.
  `make test-integration-live-content-cache` and
  `make test-integration-python-live-content-cache` then run the two live
  targets with `OVSTORAGE_CONTENT_CACHE_URL=https://127.0.0.1:8443` and
  `OVSTORAGE_CONTENT_CACHE_TLS_VERIFY=false`; override with
  `CONTENT_CACHE_PROXY_URL=http://127.0.0.1:8080
  CONTENT_CACHE_PROXY_TLS_VERIFY=true` for the plain listener. Every backend,
  S3 included, supports the unverified HTTPS hop. Afterwards
  `python tools/ovtasks/content_cache_proxy.py check-logs` prints a sanitized
  summary of the proxy's access log and asserts what the
  `live (content-cache)` leg of `cloud-live.yml` asserts: at least one request
  for every backend named in `OVSTORAGE_REQUIRE_LIVE_BACKENDS`, and for each
  of them a successful payload `GET` served as a `HIT` plus a metadata
  `BYPASS`, and no `CONNECT` (the proxy does not tunnel; a CONNECT means a
  client went around the cache). Several labels can name one origin:
  `huggingface-public-bucket`, `huggingface-write` and `huggingface-bucket`
  are counted under the `huggingface` hosts, so naming all four asks for the
  Hub once. Two
  assertions cover what that sharing leaves open. A Hub line that is neither
  a `GET` nor a `HEAD` fails the check, because a Hub write goes direct and
  never takes the cache route; for a bucket that covers the batch,
  `paths-info` and the Xet store's traffic. And when `huggingface-write` is
  named, the log must hold a metadata `BYPASS` for the repository named by
  `OVSTORAGE_HUGGINGFACE_WRITE_REPO_ID` and
  `OVSTORAGE_HUGGINGFACE_WRITE_REPO_TYPE`, so another Hub repository's lines
  cannot stand in for the write target; `check-logs` fails at once when that
  label is named and the repository variable is unset. `huggingface-bucket`
  is held to the same rule for the bucket named by
  `OVSTORAGE_HUGGINGFACE_BUCKET`: a metadata `BYPASS` under
  `/api/buckets/<id>/` or `/buckets/<id>/resolve/`, which a dataset of the
  same id does not have. The two read targets are held to it as well:
  `huggingface` for the repository named by `OVSTORAGE_HUGGINGFACE_REPO_ID`
  and `OVSTORAGE_HUGGINGFACE_REPO_TYPE`, and `huggingface-public-bucket` for
  the bucket named by `OVSTORAGE_HUGGINGFACE_PUBLIC_BUCKET`. A path is
  matched up to the slash that ends the id, so a bucket whose name begins
  with another bucket's name does not stand in for it. The stand-in, like a
  default usd-content-cache,
  stores only a `GET` carrying `If-Match`, so that `HIT` is a repeated pinned
  read; unpinned reads are `BYPASS`. The suite itself cannot tell a cache-routed
  run from a direct one that happened to pass, which is why the proxy's own
  record is what gets checked. Two knobs relax the `HIT` for backends that
  cannot produce one. A keyless GCS credential (as in CI) needs
  `OVSTORAGE_CONTENT_CACHE_HEADER_AUTHORIZED_BACKENDS=gcs`: its payload reads
  carry a bearer header and go direct, so the check expects GCS metadata
  `BYPASS` and fails on any successful GCS payload `GET` in the log.
  `OVSTORAGE_CONTENT_CACHE_UNCACHED_PAYLOAD_BACKENDS` names backends whose
  payload reads go through the cache without `If-Match`, pinned or not, so the
  check requires every one of their payload `GET`s to be a `BYPASS`:
  `huggingface` always (a pin is settled against the Hub's resolve), and `gcs`
  under a service-account key (its V4-signed media carries the pin as
  the signed `x-goog-if-generation-match` header). The Rust `conditional_write`
  scenario logs the GCS credential/read shape to stderr; pass `-- --nocapture`
  to see this line on a passing Rust test run. Only a `service_account` key
  exercises this signed path. There is no public GCS bucket among the live
  fixtures, so the anonymous GCS path is covered only by hermetic tests.
- `RUST_LOG` — `tracing` filter for plugin/host events (default `warn`).
  Requires `-- --nocapture`.
- `OVSTORAGE_AUTH_DIR` — where `init_auth_substrate` keeps its state; defaults
  to a per-pid temp directory.

## Credentials (env contract)

Config and credentials are resolved from the environment into a
`ConnectionRequest`; **no plugin reads the environment itself**, so this table
is the only translation layer. A backend whose identifying config or required
credentials are absent is simply not requested, and its scenarios skip.

**Live fixture identity is environment-only.** No real account, container,
bucket, or region is compiled into the crate. The only built-in identities are
the public development values for the loopback emulators. A missing live
fixture variable is exactly as inert as a missing live credential: both skip
visibly.

| Backend | Config | Credentials | Versioned target |
|---|---|---|---|
| Azure | `OVSTORAGE_AZURE_ACCOUNT` + `OVSTORAGE_AZURE_CONTAINER` | `OVSTORAGE_AZURE_ACCOUNT_KEY` or `OMNI_STORAGE_SERVICE_AZURE_STORAGE_KEY_VERSIONED`; otherwise `OVSTORAGE_AZURE_{TENANT_ID,CLIENT_ID,CLIENT_SECRET}` or `OMNI_STORAGE_SERVICE_AZURE_{TENANT_ID,CLIENT_ID,CLIENT_SECRET}` | `OVSTORAGE_AZURE_VERSIONED_{ACCOUNT,CONTAINER}`; either half falls back to the default target's, but at least one must be set |
| Azure HNS | `OVSTORAGE_AZURE_HNS_ACCOUNT`; `OVSTORAGE_AZURE_HNS_CONTAINER` falls back to `OVSTORAGE_AZURE_CONTAINER` | `OVSTORAGE_AZURE_HNS_ACCOUNT_KEY`, **or** the Azure service principal above when it has RBAC on the HNS account | — |
| S3 | `OVSTORAGE_S3_BUCKET` + `OVSTORAGE_S3_REGION` / `AWS_REGION` / `AWS_DEFAULT_REGION` | `OVSTORAGE_S3_{ACCESS_KEY_ID,SECRET_ACCESS_KEY}` or `AWS_{ACCESS_KEY_ID,SECRET_ACCESS_KEY}` or `OMNI_STORAGE_SERVICE_AWS_{ACCESS_KEY_ID,SECRET_ACCESS_KEY}` (+ optional `…_SESSION_TOKEN` / `AWS_SESSION_TOKEN`) | `OVSTORAGE_S3_VERSIONED_BUCKET` (same credentials and region) |
| GCS | `OVSTORAGE_GCS_BUCKET` | `OVSTORAGE_GCS_SERVICE_ACCOUNT_KEY`, else `OVSTORAGE_GCS_CREDENTIALS_FILE` / `GOOGLE_APPLICATION_CREDENTIALS` | `OVSTORAGE_GCS_VERSIONED_BUCKET` |
| Hugging Face (`huggingface`) | `OVSTORAGE_HUGGINGFACE_REPO_ID` (+ optional `OVSTORAGE_HUGGINGFACE_REPO_TYPE`, `OVSTORAGE_HUGGINGFACE_REVISION`); the request always carries `read_only = true` | none: the connection is always anonymous, and no token variable is read | — (versions are the repo's commits, not a second fixture) |
| Hugging Face public bucket (`huggingface-public-bucket`) | `OVSTORAGE_HUGGINGFACE_PUBLIC_BUCKET`, `<namespace>/<name>`; the request always carries `repo_type = "bucket"` and `read_only = true` | none: the connection is always anonymous, and no token variable is read | — (a bucket keeps no versions) |
| Hugging Face write (`huggingface-write`) | `OVSTORAGE_HUGGINGFACE_WRITE_REPO_ID` + `OVSTORAGE_HUGGINGFACE_WRITE_BRANCH` (+ optional `OVSTORAGE_HUGGINGFACE_WRITE_REPO_TYPE`, a model when unset); the branch is the connection's `revision` and must be under `ovstorage-it/` | required: `OVSTORAGE_HUGGINGFACE_WRITE_TOKEN`, else `HF_TOKEN` | the same connection (versions are the branch's commits) |
| Hugging Face bucket (`huggingface-bucket`) | `OVSTORAGE_HUGGINGFACE_BUCKET` + `OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX`; the run prefix is where the run's keys live and must be `ovstorage-it/<run name>/` | required: `OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN`, else `OVSTORAGE_HUGGINGFACE_WRITE_TOKEN`, else `HF_TOKEN` | — (a bucket keeps no versions) |

The `huggingface` and `huggingface-public-bucket` rows are the two where the
fixture variable alone makes the target live: both targets are anonymous, so
`OVSTORAGE_HUGGINGFACE_REPO_ID` or `OVSTORAGE_HUGGINGFACE_PUBLIC_BUCKET`, with
no credential, resolves a live request. Three consequences worth knowing:

- **Anonymous connect is unprobed.** An anonymous connection verifies without a
  wire call, so a mistyped repo id still "connects" (auth state `Anonymous`)
  and surfaces later, as `NotFound` from the required read scenarios — a
  scenario failure, not a `✗ CONNECT-FAILED` line. The required scenarios are
  the probe.
- **An ambient token is not used.** Neither target reads
  `OVSTORAGE_HUGGINGFACE_TOKEN`, `HF_TOKEN` or any other token variable, so an
  `HF_TOKEN` exported in the calling shell, valid or stale, does not turn the
  run into an authenticated one and cannot fail its connect. The price is
  that these targets get the Hub's anonymous rate limits and cannot read a
  gated or private fixture. Both connections also carry `read_only = true`,
  so they keep the read capability set the baseline pins. Live Hub writes are
  the `huggingface-write` and `huggingface-bucket` targets', below.
- **A persistently exported fixture variable fails hermetic runs.**
  `make test` / `make test-integration` forbid both live targets, and
  `OVSTORAGE_HUGGINGFACE_REPO_ID` or `OVSTORAGE_HUGGINGFACE_PUBLIC_BUCKET` is
  exactly what resolves one. That failure is the guard working; unset the
  variable for hermetic work. The write target's repository variable and the
  tokened bucket target's bucket variable have no such effect: see below.

### The read fixtures

The two anonymous targets read fixtures the suite never writes to, so the
read scenarios discover what they read from one recursive listing of the
fixture and assert on properties, not on names; the one exception is the
five non-ASCII names the two project fixtures also owe, described below. A
fixture has to hold:

- **a file of at least 3 bytes and at most 4 MiB**, which is what the stat,
  full read and ranged read run on. The scenarios take the smallest such file
  for the list, stat and read checks, preferring one whose key needs no
  encoding, and the largest for the interior range and the streamed read;
- **a nested file**, one with a parent directory below the root, so that a
  one-level list of the root can be told from the recursive one and a
  one-level list of that parent returns the file;
- **a key that needs encoding**, a file of at least 1 byte and at most
  4 MiB whose listed address carries a percent-escape (a space, a `%` or a
  non-ASCII character in the name; a `+` is not escaped and does not count),
  which is stat-ed and read through the address the listing gave;
- **a non-ASCII name below a non-ASCII directory**, a file of at least
  1 byte and at most 4 MiB whose file name and at least one of whose
  directories both hold a non-ASCII character. A character counts when the
  listed address escapes one of its bytes, a `%` followed by two hex digits
  of which the first is `8` to `F`; a literal `%` is listed as `%25` and
  does not count. The requirement is on the property and names no language
  or script;
- for `huggingface` on a cache-enabled run, **an LFS file** inside the same
  size bounds: only an LFS file's payload is served from the Hub's CDN, the
  route that leg exists to cover. A bucket holds no LFS files and is not
  asked for one.

A fixture without one of the first four fails the scenario that needs it,
with a message that names the fixture variable and the missing property; a
cache-enabled run on a repository without the LFS file fails with a message
that asks for one. Discovery reads at most 20,000 listing entries.
`read_only_version_pinning` asks nothing more of a `huggingface` fixture: a
history of one commit serves.

`read_only_list_stat_read` walks the non-ASCII names it discovers, not only
the one the requirement asks for: up to 8 files of at least 1 byte and at
most 4 MiB whose listed address escapes a non-ASCII byte anywhere in the
key. The first listed file that meets the requirement is always one of the
8 and is walked first; the others follow in listing order, so that file
takes the place of the eighth when it is listed after it. On the two project
fixtures, the dataset and the bucket `nvidia/ovstorage-cicd-public`, the
walk must also hold each of the five non-ASCII names listed under
[What the project fixtures hold](#what-the-project-fixtures-hold): one that the recursive
listing leaves out fails the scenario with a message that names its key. Any
other fixture is held to the property alone. For each file the scenario

1. stats it and reads it in full through the listed address, at the listed
   version, and requires the listed size, the stat size and the read length
   to agree;
2. lists its parent one level deep and requires the file in it, as a file
   of the listed size, unless that listing is truncated;
3. for every directory above it up to the root, lists that directory's
   parent one level deep and requires the directory in it as an entry that
   is not a file, unless that listing is truncated.

Each directory is listed once, and the walk makes at most 16 one-level
listings; a file reached after that bound keeps step 1. The Rust and Python
legs log how many directory listings they left out; the C++ leg does not.
Names are compared as the
escaped keys the listings return, byte for byte: the suite applies no
Unicode normalization, so a name stored composed and the same name stored
decomposed are two keys, and each is read through the address it was listed
under.

The project's own fixtures are public and both are named
`nvidia/ovstorage-cicd-public`: a dataset and a Storage Bucket. They are
seeded and then left alone: the suite holds no token for them and
none is to be issued. The environment variables select the fixtures at run
time; the suite recognises these two addresses only to check the five
non-ASCII keys seeded on them. A run names them itself:

```bash
export OVSTORAGE_HUGGINGFACE_REPO_ID=nvidia/ovstorage-cicd-public
export OVSTORAGE_HUGGINGFACE_REPO_TYPE=dataset
export OVSTORAGE_HUGGINGFACE_PUBLIC_BUCKET=nvidia/ovstorage-cicd-public
OVSTORAGE_REQUIRE_LIVE_BACKENDS=huggingface,huggingface-public-bucket make test-integration-live
OVSTORAGE_REQUIRE_LIVE_BACKENDS=huggingface,huggingface-public-bucket make test-integration-python-live
```

The recipe needs no credential and no credential store.
`OVSTORAGE_HUGGINGFACE_REPO_TYPE=dataset` is required for the dataset: an
unset type is a model, and the Hub has no model of that name.
`OVSTORAGE_HUGGINGFACE_REVISION` may name a commit of the dataset to root
the whole run in one snapshot. Any other public repository or public
bucket that meets the list above serves as well.

#### What the project fixtures hold

Both fixtures can be rebuilt byte for byte.
`tools/ovtasks/huggingface_public_fixture_content.py` holds every file of
each, except the `.gitattributes` the Hub writes, with its key, its size and
the rule its bytes follow, and builds them offline:

```bash
# Print the resource, size, SHA-256 and key of every file.
python tools/ovtasks/huggingface_public_fixture_content.py table
# Write them as <directory>/dataset/<key> and <directory>/bucket/<key>.
python tools/ovtasks/huggingface_public_fixture_content.py write <empty-directory>
```

The SHA-256 of each file, per resource, is in the table the first command
prints. `tools/ovtasks/tests/test_huggingface_public_fixture_content.py`
pins every one, and they are the digests of what the Hub served anonymously
in November 2026, the dataset at the commit named below.

The generator makes no request. Uploading is a manual step a maintainer
takes with their own credential, passing each key as the string the
generator holds. No upload tool is kept in the repository, because nothing
in the project is to write to these fixtures.

The tables below say what each file serves. The suite reads neither them
nor the generator: the scenarios discover what they read.

| Dataset file | Size in bytes | What it serves |
|---|---|---|
| `.gitattributes` | 2504 | the Hub's own file |
| `README.md` | 442 | the dataset card |
| `encoded/a b+(1) %literal.txt` | 200 | the key that needs encoding |
| `lfs/blob.bin` | 524288 | an LFS file, and the largest file |
| `nested/dir/inner.txt` | 200 | a nested file, and the smallest file whose key needs no encoding |
| `plain.txt` | 300 | a file in the root whose key needs no encoding |

| Bucket object | Size in bytes | What it serves |
|---|---|---|
| `README.txt` | 326 | a description of the bucket |
| `big/3MiB.bin` | 3145728 | the largest file, and a nested file |
| `encoded/a b+(1) %literal.txt` | 200 | the key that needs encoding |
| `nested/deeper/small-c.txt` | 300 | a nested file two levels down |
| `small-a.txt` | 200 | the smallest file whose key needs no encoding |
| `small-b.bin` | 1024 | a second file in the root |

Both fixtures also hold the same five non-ASCII names. The bytes of a file
differ between the dataset and the bucket, which is why the generator
prints one SHA-256 per resource; its name and size do not. On the
dataset the first four are small text files stored inline and the fifth is
an LFS file, the one non-ASCII name whose payload is served from the Hub's
CDN; on the bucket all five are plain objects.

| Name | Unicode form as uploaded | Size in bytes | Listed address below the root |
|---|---|---|---|
| `français/élève à l'école/cœur.txt` | NFC | 210 | `fran%C3%A7ais/%C3%A9l%C3%A8ve%20%C3%A0%20l'%C3%A9cole/c%C5%93ur.txt` |
| `español/año nuevo/¿qué tal?.txt` | NFC | 220 | `espa%C3%B1ol/a%C3%B1o%20nuevo/%C2%BFqu%C3%A9%20tal%3F.txt` |
| `русский/папка/привет мир.txt` | NFC | 230 | `%D1%80%D1%83%D1%81%D1%81%D0%BA%D0%B8%D0%B9/%D0%BF%D0%B0%D0%BF%D0%BA%D0%B0/%D0%BF%D1%80%D0%B8%D0%B2%D0%B5%D1%82%20%D0%BC%D0%B8%D1%80.txt` |
| `nfd/cafe\u0301/man\u0303ana.txt` | NFD | 240 | `nfd/cafe%CC%81/man%CC%83ana.txt` |
| `русский/данные/большой файл.bin` | NFC | 262144 | `%D1%80%D1%83%D1%81%D1%81%D0%BA%D0%B8%D0%B9/%D0%B4%D0%B0%D0%BD%D0%BD%D1%8B%D0%B5/%D0%B1%D0%BE%D0%BB%D1%8C%D1%88%D0%BE%D0%B9%20%D1%84%D0%B0%D0%B9%D0%BB.bin` |

The fourth name is written here with `\u` escapes because its two accents
are combining characters: `e` followed by U+0301 and `n` followed by U+0303.
Its composed spelling, which would be listed as
`nfd/caf%C3%A9/ma%C3%B1ana.txt`, is a different key and is not uploaded.
The first three names and the fifth each have a non-ASCII file name below
two non-ASCII directories; the fourth has an ASCII top directory above one
non-ASCII directory. Each of the five meets the requirement above on its
own, and the walk reads all five.

The listed address is what the plugin returns for the name. The path the
plugin sends to the Hub escapes more: in these five names the one
difference is the apostrophe of the first, sent as `%27`.

The dataset holds these files at commit
`93963357704eb3908ccabd3a3a4246bd68507179`, the fifth of its five commits
and the one `cloud-live` pins. Read anonymously at that commit, and on the
bucket, in November 2026:

- the Hub lists each of the five names exactly as it was uploaded, the
  first three and the fifth in NFC and the fourth in NFD, on the dataset
  and on the bucket alike; the composed spelling of the fourth name is
  not found on either;
- both list their files in byte order of the UTF-8 key, so the four
  top-level directories `español`, `français`, `nfd` and `русский` sort
  among and after the ASCII ones, and the files the scenarios pick as
  smallest, largest, first key that needs encoding and first nested file
  are the ones they picked before these names were added;
- a read of one of the four inline dataset files is redirected (307) to
  an address on the Hub whose `Location` is ASCII, with the name
  percent-encoded; a read of the dataset's LFS file and of each of the
  five as a bucket object is redirected (302) to a CDN host, also with
  an ASCII `Location`.

The code points of each name, for rebuilding a fixture byte for byte:

- first: `U+0066 U+0072 U+0061 U+006E U+00E7 U+0061 U+0069 U+0073 U+002F
  U+00E9 U+006C U+00E8 U+0076 U+0065 U+0020 U+00E0 U+0020 U+006C U+0027
  U+00E9 U+0063 U+006F U+006C U+0065 U+002F U+0063 U+0153 U+0075 U+0072
  U+002E U+0074 U+0078 U+0074`
- second: `U+0065 U+0073 U+0070 U+0061 U+00F1 U+006F U+006C U+002F U+0061
  U+00F1 U+006F U+0020 U+006E U+0075 U+0065 U+0076 U+006F U+002F U+00BF
  U+0071 U+0075 U+00E9 U+0020 U+0074 U+0061 U+006C U+003F U+002E U+0074
  U+0078 U+0074`
- third: `U+0440 U+0443 U+0441 U+0441 U+043A U+0438 U+0439 U+002F U+043F
  U+0430 U+043F U+043A U+0430 U+002F U+043F U+0440 U+0438 U+0432 U+0435
  U+0442 U+0020 U+043C U+0438 U+0440 U+002E U+0074 U+0078 U+0074`
- fourth: `U+006E U+0066 U+0064 U+002F U+0063 U+0061 U+0066 U+0065 U+0301
  U+002F U+006D U+0061 U+006E U+0303 U+0061 U+006E U+0061 U+002E U+0074
  U+0078 U+0074`
- fifth: `U+0440 U+0443 U+0441 U+0441 U+043A U+0438 U+0439 U+002F U+0434
  U+0430 U+043D U+043D U+044B U+0435 U+002F U+0431 U+043E U+043B U+044C
  U+0448 U+043E U+0439 U+0020 U+0444 U+0430 U+0439 U+043B U+002E U+0062
  U+0069 U+006E`

The `?` of the second name is an ASCII question mark, kept because a
listed address has to carry it as `%3F`. A checkout of the dataset on
Windows cannot create that one file.

### The Hugging Face public bucket target

`huggingface-public-bucket` runs the read family against a public Hugging
Face Storage Bucket, without a token. It is the same plugin as `huggingface`
under its own label, so one run can require the anonymous repository and the
anonymous bucket together, and each keeps its own coverage row.

- **One variable.** `OVSTORAGE_HUGGINGFACE_PUBLIC_BUCKET` holds the bucket as
  `<namespace>/<name>`. The target has no run prefix, no revision and no
  token, and takes the `:default` access only.
- **Read-only.** The connection is added with `repo_type = "bucket"` and
  `read_only = true`, and its root advertises `supports_list` and
  `supports_recursive_list` and nothing else. The target owes
  `error_path_not_found`, `read_only_list_stat_read` and
  `read_only_range_read`. A bucket keeps no history, so
  `read_only_version_pinning` is not owed and skips on
  `supports_version_listing`, and every write scenario skips.
- **The list scenarios are the probe.** The Hub answers an anonymous request
  for a bucket it will not show, private or missing, with 401, which the
  plugin reports as `NotFound`. `error_path_not_found` therefore passes
  against a mistyped bucket too; `read_only_list_stat_read` is what fails.
- **Not the tokened bucket target.** `huggingface-bucket` is a separate
  target with its own variables (`OVSTORAGE_HUGGINGFACE_BUCKET…`), a token
  and a run prefix. Neither target reads the other's variables, and the
  credential mapper is never sourced for this one.

```bash
export OVSTORAGE_HUGGINGFACE_PUBLIC_BUCKET=nvidia/ovstorage-cicd-public
OVSTORAGE_REQUIRE_LIVE_BACKENDS=huggingface-public-bucket make test-integration-live
OVSTORAGE_REQUIRE_LIVE_BACKENDS=huggingface-public-bucket make test-integration-python-live
```

### The Hugging Face write target

`huggingface-write` runs the write family, the two version scenarios and
`hf_commit_message_lands` against a Hugging Face repository the caller may
commit to. It is a second backend label of the same plugin kind, so the read
fixture's rules above are untouched, and the two targets must name different
repositories: a second connection to one repository is refused.

- **It resolves only when a repository, a run branch and a token are all
  present.** The branch variable is set by the live Make targets and by nothing
  else, so a shell that exports `OVSTORAGE_HUGGINGFACE_WRITE_REPO_ID` (and even
  a token) permanently does not trip the hermetic forbid guard, and a bare
  `cargo test` or `pytest` there does not resolve the target. The guard trips
  exactly when the harness could write.
- **Every write goes to a branch made for the run.** The harness refuses, before
  any connection, a branch that is not `ovstorage-it/<name>`: the plugin's
  default revision is `main`, and nothing in the suite may commit there. When
  `huggingface-write` is among the required selectors and
  `OVSTORAGE_HUGGINGFACE_WRITE_BRANCH` is unset, the live Make targets create
  a branch from `main` through `tools/ovtasks/huggingface_live_branch.py`,
  print `Hugging Face run branch: <name>` on stderr, export it, and delete it
  when their shell exits, whether the suite passed, failed or was interrupted
  from the terminal. A failed delete is a warning and never changes the exit
  status. One `make` invocation uses one branch, named
  `ovstorage-it/<utc epoch seconds>-<label>-<8 hex>`; the label is
  `OVSTORAGE_HUGGINGFACE_WRITE_BRANCH_LABEL`, or `local.<pid>` when unset. A
  caller who exports the branch variable owns that branch: the Make targets
  neither create nor delete it, and it must have been cut from `main` too.
  Another run's stale sweep does not know the branch is owned: it deletes any
  branch of the generated scheme once the epoch in its name is six hours old.
  A branch that has to live longer is created under a label that starts with
  `keep.` (`OVSTORAGE_HUGGINGFACE_WRITE_BRANCH_LABEL=keep.<who>`), which only
  `delete <name>` and `sweep --label` with that exact label remove, or is
  given a name outside the scheme, which no sweep selects.
- **A token that cannot list commits declares it.** The plugin answers
  `list_versions` from the Hub's commit listing, and the Hub refuses that
  listing with a 401 to some tokens that may otherwise read and commit, the
  token of a trusted-publisher exchange among them. A 401 parks the
  connection, so the scenarios must not be attempted under such a token. Set
  `OVSTORAGE_HUGGINGFACE_WRITE_COMMIT_HISTORY=unreadable` for that run:
  `list_versions` and `hf_commit_message_lands` then skip on this target, in
  all three legs, with a reason that names the variable, and the coverage
  baseline does not owe them. Every other scenario, `get_latest_version`
  included, still runs and is still owed. Any other value is an error. Leave
  the variable unset with a user token.
- **The token comes from the credential mapper, or from the caller.** The
  harness reads `OVSTORAGE_HUGGINGFACE_WRITE_TOKEN`, else `HF_TOKEN`. Naming
  this target brings the credential mapper in, and a mapper that holds a token
  for the scratch repository exports it as `OVSTORAGE_HUGGINGFACE_WRITE_TOKEN`
  with the repository's id and type, so a checkout that has such a mapper
  needs nothing exported by hand. A value the caller exported wins over the
  mapper's: the token, the repository, and a token file. A mapper's token is
  for its own scratch repository, so beside a repository the caller named it
  should export none: the harness reads the write token before `HF_TOKEN`,
  and a token exported there would be sent to the caller's repository in
  place of the caller's own. The live Make targets
  accept `OVSTORAGE_HUGGINGFACE_WRITE_TOKEN_FILE`, a file holding the token,
  and read it into the variable inside their own shell; the harness itself
  never reads the file. A token is usable when, with the ASCII white space
  around it dropped, it is not empty and holds printable ASCII characters
  alone, with no space among them; the Make targets and the branch script
  keep that one rule and send the token without that white space. A token
  variable that is unset or empty counts as not set, and the next source is
  tried. A token variable that holds anything else, or a token file that is
  named, and holds no usable token stops the run by the name of the
  variable, whether or not `HF_TOKEN` is set. The mapper never sets
  `HF_TOKEN`, which is the caller's own variable. With the selector
  named and no token from the mapper or the caller, the Make target stops
  before it creates a branch, and says where the mapper looked. Without a
  mapper, or with `OVSTORAGE_LIVE_AUTO_ENV=0`, the token is the caller's.
- **The repository's `main` decides how keys are stored.** A branch cut from
  `main` carries its `.gitattributes`. The suite expects that file to store
  `*.bin` paths as LFS and to leave `*.txt` paths as regular files, and pins
  it: on this target `write_stat_read` requires a 64-hex etag (an LFS sha256)
  for its `.bin` key and `hf_commit_message_lands` a 40-hex etag (a git blob
  id) for its `.txt` key. `copy` relies on the same fact, since the plugin
  copies an LFS file natively and the suite's stack has no fallback layer.
  `list_versions` relies on the branch having a commit older than the run's
  first write.
- **Scenarios on this target run one at a time.** Every commit names its parent
  commit, so two writers on one branch conflict. The Rust and C++ runners take
  a process-wide lock for this backend only; pytest is sequential already. Two
  runs pointed at one exported branch are not protected from each other. Runs
  on separate branches share no content: every write carries bytes of its own
  (see [Payloads](#payloads)).
- **Nothing is deleted object by object.** The run's branch is the unit of
  cleanup, so the cleanup guards send nothing on this target. LFS and Xet
  objects outlive a branch. The Hub stores content by its hash, so two writers
  of the same bytes share one stored object. No body the suite writes is the
  same bytes as another (see [Payloads](#payloads)), so a later run finds none
  of its content on the Hub and uploads all of it.
- **Three scenarios are excluded**, in the baseline row: `update_metadata`,
  `attribution_round_trip` and `message_annotation`. A repository stores no
  user metadata, and `hf_commit_message_lands` covers what a message means
  there.

```sh
# With a credential mapper that serves this target, the selector is enough.
OVSTORAGE_REQUIRE_LIVE_BACKENDS=huggingface-write make test-integration-live
OVSTORAGE_REQUIRE_LIVE_BACKENDS=huggingface-write make test-integration-python-live
```

```sh
# Without one, or to use a repository and a token of your own:
# <org>/<scratch-dataset> is a repository whose main you are prepared to cut
# test branches from; the token must be able to write to it.
export OVSTORAGE_HUGGINGFACE_WRITE_REPO_ID=<org>/<scratch-dataset>
export OVSTORAGE_HUGGINGFACE_WRITE_REPO_TYPE=dataset
export OVSTORAGE_HUGGINGFACE_WRITE_TOKEN_FILE=<file holding the token>
OVSTORAGE_REQUIRE_LIVE_BACKENDS=huggingface-write make test-integration-live
OVSTORAGE_REQUIRE_LIVE_BACKENDS=huggingface-write make test-integration-python-live
```

The branch script has three more commands for a run that died before deleting
its branch. `delete <name>` removes one branch by name; the name is the
`Hugging Face run branch:` line the run printed, and a `create` whose answer
was lost prints it in its error. A branch that is already gone counts as
deleted only when the repository itself answers the token: the Hub answers
404 both for a missing branch and for a repository the caller cannot see, so
with the wrong repository id, repository type or token the command fails
instead of reporting a branch gone that is still there. `sweep --label <label>`
and `sweep --older-than <age>` list the repository's branches and delete the
run branches that match; with both filters a branch must match both, and an age
under 45 minutes is refused without a label, because it would delete the
branches of runs still in flight. A sweep without a label leaves `keep.`
labels alone. `create` itself first sweeps run branches older than six hours,
and treats a failed sweep as a warning. Every sweep needs a token that may
list the repository's branches; under one that may not, a leftover branch
stays until it is deleted by name.
`delete-recorded` deletes the names in the file
`OVSTORAGE_HUGGINGFACE_WRITE_BRANCH_RECORD` points at, to which `create`
appends every name while that variable is set; it needs no branch listing.
No command sends a request for a branch outside `ovstorage-it/`.

### The Hugging Face bucket target

`huggingface-bucket` runs the write family against a Hugging Face Storage
Bucket. It is the same plugin as `huggingface` under its own label, and it is
live-only.

- **It resolves only when all three are present:** the bucket
  (`OVSTORAGE_HUGGINGFACE_BUCKET`, `<namespace>/<name>`), a run prefix
  (`OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX`) and a token. A bucket has no
  branch, so the run prefix is what says a run exists. The live Make targets
  set it and nothing else does, so a shell that exports the bucket name (and
  even a token) still passes `make test` and `make test-integration`. Only
  the `default` access resolves: a bucket keeps no versions.
- **Every key of a run sits under one run prefix.** The prefix is
  `ovstorage-it/<utc epoch seconds>-<label>-<8 hex>/`, and the harness puts it
  between the bucket's root and every key the scenarios address, in all three
  legs. A value that is not `ovstorage-it/`, one run name of lowercase
  letters, digits, `.` and `-`, and a closing slash fails the run before any
  connection, so nothing else the bucket holds can be reached.
- **Each `make` invocation gets its own run prefix.** When
  `huggingface-bucket` is among the required selectors and
  `OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX` is unset, the live Make targets
  mint one with `tools/ovtasks/huggingface_live_bucket.py new`, which creates
  nothing in the bucket, print it, and delete whatever is still under it when
  the shell exits, whether the suite passed, failed or was interrupted from
  the terminal. The label is `OVSTORAGE_HUGGINGFACE_BUCKET_RUN_LABEL`, or
  `local.<pid>` when unset. A failed delete is a warning and does not change
  the exit status. If you export the run prefix yourself the Make targets
  neither mint nor delete, and the suite's own cleanup is what removes the
  run's objects. A sweep by age still empties a prefix of the generated
  scheme once it is six hours old, unless its label starts with `keep.`.
- **Objects are deleted one by one, and then the prefix is emptied.** A bucket
  keeps no history, so the cleanup guards delete each object as they do on
  any unversioned store. A bucket has no directory object either, so a
  directory reclaim sends nothing there: a prefix is gone when its objects
  are. A normal run leaves nothing for the Make target's delete to find.
- **The token comes from the credential mapper, or from the caller.**
  `OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN`, else the file named by
  `OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN_FILE`, else
  `OVSTORAGE_HUGGINGFACE_WRITE_TOKEN`, else the file named by
  `OVSTORAGE_HUGGINGFACE_WRITE_TOKEN_FILE`, else `HF_TOKEN`. The harness reads
  the three variables; the live Make targets read a file into
  `OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN` first, the bucket's own before the
  mapper is sourced, in every run that names this target or
  `huggingface-write`, with or without `OVSTORAGE_LIVE_AUTO_ENV=0`, and stop
  when a source that is not empty holds no usable token (the rule is under
  "The Hugging Face write target") or names a file that cannot be read,
  rather than fall through to the next. A run that names neither target
  reads none of the five. Naming this target brings the credential
  mapper in. A run of this target alone that has a bucket token asks the
  mapper for nothing. A mapper that holds a token for the scratch resources
  exports it as `OVSTORAGE_HUGGINGFACE_WRITE_TOKEN`, the third of the five,
  with the bucket's name, unless the caller already exported them, so a
  bucket token or a bucket of the caller's wins. With the selector named and
  none of the five set, the Make target stops before it sends anything, and
  says where the mapper looked.
- **No lock.** A bucket write, delete, copy and rename carry no precondition
  and touch only their own keys, so this target's cases run in parallel.
- **Four scenarios are excluded**, in the baseline row: `update_metadata`,
  `attribution_round_trip` and `message_annotation`, because a bucket stores
  no user metadata and its batch has no slot for a message, and
  `conditional_write`, because the bucket's batch endpoint judges no
  precondition. The directory and version scenarios skip: a bucket has
  neither.
- **No scenario watches a directory.** A tokened bucket advertises
  `supports_watch_directory`, and the baseline row pins the flag, but the
  suite has no watch scenario.

```sh
# With a credential mapper that serves this target, the selector is enough.
OVSTORAGE_REQUIRE_LIVE_BACKENDS=huggingface-bucket make test-integration-live
OVSTORAGE_REQUIRE_LIVE_BACKENDS=huggingface-bucket make test-integration-python-live
```

```sh
# Without one, or to use a bucket and a token of your own:
# <org>/<scratch-bucket> is a bucket you are prepared to write test objects
# to under ovstorage-it/; the token must be able to write to it.
export OVSTORAGE_HUGGINGFACE_BUCKET=<org>/<scratch-bucket>
export OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN_FILE=<file holding the token>
OVSTORAGE_REQUIRE_LIVE_BACKENDS=huggingface-bucket make test-integration-live
OVSTORAGE_REQUIRE_LIVE_BACKENDS=huggingface-bucket make test-integration-python-live
```

| Variable | Read by | Meaning |
|---|---|---|
| `OVSTORAGE_HUGGINGFACE_BUCKET` | harness, run-prefix script, `check-logs` | `<namespace>/<name>` of the bucket. Not a secret; it may stay exported |
| `OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN` | harness, run-prefix script | a token for this target alone; it wins over every other source |
| `OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN_FILE` | live Make targets, run-prefix script | a file the Make targets read into the variable above when that is unset or empty; a file that holds no usable token stops the run |
| `OVSTORAGE_HUGGINGFACE_WRITE_TOKEN`, `HF_TOKEN` | harness, run-prefix script | the fallbacks, in that order |
| `OVSTORAGE_HUGGINGFACE_WRITE_TOKEN_FILE` | live Make targets, run-prefix script | the file form of the first fallback, read when no bucket token, no bucket token file and no `OVSTORAGE_HUGGINGFACE_WRITE_TOKEN` is set; it then outranks `HF_TOKEN`, and a file that holds no usable token stops the run |
| `OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX` | harness, live Make targets | the run prefix, with its trailing slash. The Make targets mint it; a caller that exports it owns it |
| `OVSTORAGE_HUGGINGFACE_BUCKET_RUN_LABEL` | run-prefix script | the label inside a minted prefix; `local.<pid>` when unset |
| `OVSTORAGE_HUGGINGFACE_BUCKET_RUN_RECORD` | run-prefix script | a file `new` appends each minted prefix to and `delete-recorded` reads |
| `OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN_WITHHELD` | live Make targets | set by the hosted job when it held the bucket token back; the Make targets then stop with its value as the reason, before minting a prefix |

The run-prefix script has three more commands for a run that died before
emptying its prefix. `delete <prefix>` deletes every object under one run
prefix; the prefix is the `Hugging Face bucket run prefix:` line the run
printed. It lists the prefix, deletes what the listing shows, and lists again:
a key still listed after one more look two seconds later fails the command,
and a refused listing is a failure, never an empty prefix. `sweep --label
<label>` and `sweep --older-than <age>` list the run prefixes under
`ovstorage-it/` and empty the ones that match; with both filters a prefix
must match both, and an age under 45 minutes is refused without a label,
because it would delete under the prefixes of runs still in flight. A sweep
without a label leaves `keep.` labels alone. `new` itself first sweeps run
prefixes older than six hours, and treats a failed sweep as a warning.

A prefix's age is the epoch in its name, which is the clock of the host that
minted it. A sweep measures that age against the Hub's clock, read from the
`Date` header of its listing, so a sweeping host whose clock runs ahead does
not take a prefix in use for a stale one. `new` compares this host's clock
with the same header and hands out no prefix when the two are more than five
minutes apart: a prefix named by a clock that is hours behind would be stale
from its first second, and another run's sweep would delete its objects while
the suite was writing them. Correct the clock and run again. A run prefix a
caller exports is not checked.

The Make targets pass the suite's exit status to `delete` (`--suite-status`).
A suite that passed deletes every object it wrote, so when the delete of a
passing run still finds objects it prints `warning: the suite passed and left
<n> object(s) under <prefix>` (a `::warning::` annotation in a hosted job):
some scenario stopped deleting what it writes. The objects are deleted and
the exit status is unchanged.

`delete-recorded` empties the prefixes in the file
`OVSTORAGE_HUGGINGFACE_BUCKET_RUN_RECORD` points at, to which `new` appends
every prefix while that variable is set. No command deletes a key outside one
run prefix under `ovstorage-it/`, and a listing that returns a path outside
the prefix it was asked for stops the delete before any key is removed.

The emulator contract is intentionally separate: set
`OVSTORAGE_AZURITE_ENDPOINT` or `OVSTORAGE_FAKE_GCS_ENDPOINT` to a loopback IP
endpoint, and the harness supplies only that emulator's public identity. These
variables never substitute for, inherit, or suppress the live rows above.

The versioned column is never inferred from the primary target: object
versioning is a per-bucket / per-account setting, so an unnamed versioned
fixture means `list_versions` and `get_latest_version` skip rather than run
against a store that keeps no history and fail.

Private staging checkouts may provide all of the above — fixture names included
— through a credential mapper that is deliberately excluded from the public
source tree. Set `LIVE_ENV_SCRIPT=<path>` when invoking a live Make target to
source a trusted mapper in the test shell. If the complete environment is
already exported, set `OVSTORAGE_LIVE_AUTO_ENV=0` instead. Public-source
checkouts receive no fixture identity or credentials by default. The Make
targets source the mapper in bash; a mapper meant to be sourced into a
developer's own shell as well should work from bash and from zsh. A shell
that has sourced a mapper holds live credentials, so the hermetic targets
stop there on `OVSTORAGE_FORBID_LIVE_BACKENDS`; run them from another shell.

Native GCS does **not** use the `OMNI_STORAGE_SERVICE_GCP_KEY_*` HMAC entries —
those are S3-compatible XML credentials, not GCS JSON API credentials. GCS
needs an ADC JSON credential (`service_account`, `authorized_user`,
`external_account`, or `impersonated_service_account`), inline via
`OVSTORAGE_GCS_SERVICE_ACCOUNT_KEY` or as a file:

```sh
gcloud auth application-default login   # writes the ADC file
# optional: exercise the same identity CI uses (the fixture project's CI
# service account; its concrete name lives in .github/workflows/cloud-live.yml,
# which the public source tree excludes)
gcloud auth application-default login \
  --impersonate-service-account=<the fixture project's CI service account>
```

Do not put a local ADC JSON in a CI secret; those are short-lived user-login
credentials. The hosted `cloud-live` job authenticates GCS without any stored
secret: workload identity federation. Its GitHub OIDC token (subject
`repo:<this org>@<org id>/<this repository>@<repo id>:environment:cloud-live`)
is trusted by a workload identity pool in the fixture project, whose provider
lets the job impersonate the fixture project's CI service account (object
read/write on both fixture buckets, nothing else). The repository sets
`use_immutable_subject`, so those numeric IDs are part of the subject: a
name-only `owner/name` form matches nothing, and a credential registered in
that shape fails the exchange outright rather than degrading. The workflow
stages a standard `external_account` ADC file pointing at the job's OIDC
endpoint and passes it as `OVSTORAGE_GCS_CREDENTIALS_FILE`; the plugin
re-fetches the subject token per exchange, so every step in the job stays
fresh. The concrete resource names all live in
`.github/workflows/cloud-live.yml`, excluded from the public tree. One
coverage caveat: keyless credentials cannot V4-sign, so the signed
read-redirect path is only exercised by a real `service_account` key. The Rust
`conditional_write` scenario logs the GCS credential/read shape that ran to
stderr; pass `-- --nocapture` to see it on a passing Rust test run.
Keyless bearer `alt=media` reads are not evidence for the signed or public
paths. There is no public GCS bucket among the live fixtures, so coverage of
the anonymous GCS path is hermetic-only.

The hosted `cloud-live` job authenticates `huggingface-write` without a stored
secret either: Hugging Face trusted publishers. A step exchanges the job's
GitHub OIDC token at the Hub for a token that lives one hour and reaches one
scratch dataset, checks that it reads the dataset and is granted a write
token for it, and leaves it in a file only the job's user can read. The two
suite steps and a final cleanup step receive that file's path as
`OVSTORAGE_HUGGINGFACE_WRITE_TOKEN_FILE`; the token is never placed in the
job's environment, and never in `HF_TOKEN`. The two anonymous read targets
read no token variable in any case. Each suite step's Make target creates and deletes its
own run branch, labelled with the run, the attempt and the matrix leg. The Hub
refuses the branch listing to such a token, so the job sets
`OVSTORAGE_HUGGINGFACE_WRITE_BRANCH_RECORD`, and its cleanup step, which runs
whatever the suite's outcome, deletes the recorded branches by name. No run
of that job can find a branch an earlier run left, so one that was not deleted
stays until it is deleted by name or swept under a user token. The Hub
refuses the commit listing to such a token too, so the job sets
`OVSTORAGE_HUGGINGFACE_WRITE_COMMIT_HISTORY=unreadable`: in CI `list_versions`
and `hf_commit_message_lands` do not run on `huggingface-write`, and are
covered only by runs under a user token. The dataset's name lives in
`.github/workflows/cloud-live.yml`, excluded from the public tree.

`huggingface-bucket` is authenticated the same way, with a second exchanged
token that reaches one scratch bucket; a token for one resource is refused on
the other, so each target gets its own, the bucket's as
`OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN_FILE`. Each suite step's Make target mints
and empties its own run prefix, labelled with the run, the attempt and the
matrix leg; the job sets `OVSTORAGE_HUGGINGFACE_BUCKET_RUN_RECORD`, and a
cleanup step empties the recorded prefixes again and sweeps prefixes older
than six hours. The exchange step also sends the bucket token to the routes
the plugin reads a bucket through and prints each answer. Those answers are
recorded and do not decide the step, with one consequence: a token that is
refused the bucket's listing or `paths-info` (a 401 or a 403, or a 404 on a
listing) is not handed to the suite steps,
because a run under it could write and could not clean up. The job then sets
`OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN_WITHHELD` to the reason, and the Make
target stops on it before it mints a run prefix.

## Targets: `(backend, access)`

A `Target` is one connection plus its advertised address root. `access`
distinguishes the per-backend-meaningful flavors:

- `default` — the primary bucket/container.
- `versioned` — a versioning-enabled bucket/container, for `list_versions` and
  `get_latest_version`.
- `hns` — Azure ADLS Gen2 hierarchical namespace, the only cloud target with
  real directories. No S3/GCS analog.

Two `(backend, access)` requests that resolve to the *same* routed address root
share one connection: an alias `Target` is recorded rather than a second
`add_connection`, because the HNS flag is hidden config and must not create a
duplicate route. HNS is preferred over `default` for a shared root so the
richer real-directory-capable connection wins.

## Scenarios

25 scenarios × 8 backends = 200 generated cases (`app_suite!` in
`src/lib.rs`, expanded by `tests/live.rs`). Each one gates on the target's real
advertised `Capabilities`, so a backend that does not claim a capability skips
rather than failing.

The contract splits into two families. The **write family**
(`CORE_OBJECT_SCENARIOS` plus the per-row extras) mints its own fixtures and
runs on every row with `write_family: true`. The **read family** — the three
`read_only_*` scenarios — runs only where a target lists but cannot write
(`supports_list && !supports_write`): it discovers its objects from the fixture
itself and asserts self-consistency only (stat size == list size == read
length; range == slice of the full read; a streamed read == the buffered
read; a one-level list is the direct children of the recursive one; a
version-pinned re-read returns the serving bytes) — never names, counts, or
hashes of the fixture, except that the project's own two fixtures also owe
their five non-ASCII names. What a fixture must hold for that discovery to
succeed is listed under [The read fixtures](#the-read-fixtures). Write-capable targets
skip the read family with "write-capable target; the write family covers it";
write-family scenarios skip on a read-only target as "missing capability
supports_write". A read-only baseline row (`write_family: false`) names its
whole required floor explicitly — the read family plus
`error_path_not_found`, the one core scenario a backend that cannot write
still owes.

| Scenario | What it pins |
|---|---|
| `write_stat_read` | the load-bearing round trip; the redirect-followed cloud read; on `huggingface-write` the object's etag must be an LFS sha256, and on `huggingface-bucket` a Xet hash |
| `write_creates_missing_ancestors` | nested writes create missing ancestors; sibling writes reuse them and listings preserve directory structure |
| `delete` | delete then `NotFound` |
| `list_prefix_delimiter` | non-recursive list folds `sub/` into a directory entry |
| `list_recursive_and_streaming` | recursion + **complete streamed listing** (the backend follows its own continuation inside `list_stream`; a bounded collection reports `truncated` instead of passing off a prefix as the whole directory) |
| `copy`, `rename` | server-side or fallback transfer, bytes preserved |
| `update_metadata` | native patch or rewrite emulation; set *and* remove |
| `attribution_round_trip` | write, stream and patch through an attributing host: the principal lands under the literal reserved key `ovstorage_modified_by`, is harvested into `modified_by`, the reserved namespace is hidden from callers, and the hyphenated spelling is ordinary metadata |
| `message_annotation` | a caller `message` lands in user metadata under the literal portable key `x_ov_message`, outside the reserved namespace so an attributing host leaves it visible, beside the caller's own keys, on a write and on a patch, on every write-family backend that stores user metadata; a copy carrying a message keeps the source's own keys and content type everywhere and records the annotation where the backend writes it (GCS) |
| `check_access` | the configured principal is allowed to read its own root |
| `error_path_not_found` | `stat`/`read` of a missing key |
| `range_read` | exact sub-range bytes |
| `read_stream_and_materialize` | streaming read + local delegate (follower fallback on cloud) |
| `key_encoding` | keys containing `space % ? #` round-trip |
| `conditional_write` | create-only and etag CAS, including the stale-etag reject; a read pinned to the superseded etag must report `PreconditionFailed` on every backend (Rust, Python and C++ drivers) |
| `write_stream` | multipart/block-staged upload past the threshold, byte-integrity checked against a body generated for that call; 8 MiB, and 12 MiB on `huggingface-write`, where a smaller stream would not leave the plugin's read-ahead and reach the Xet upload; a bucket streams any size through Xet and keeps 8 MiB (1 MiB everywhere under `OVSTORAGE_LIVE_FAST`) |
| `directory_ops` | real directories (file native, Azure HNS) |
| `directory_marker_ops` | flat-store directory markers (S3/GCS/flat Azure) |
| `list_versions` | ≥2 distinct, individually readable version pins; on `huggingface-write` the listing is the branch's commit history, so the two newest pins must read the two writes and the entry before them must read `NotFound` |
| `get_latest_version` | a concrete, version-pinned address; on S3, Azure and GCS the write that created the head reports that same pin in its result (Rust and C++ drivers), and the pin the superseded write reported still reads that write's bytes (Rust, Python and C++ drivers) |
| `hf_commit_message_lands` | on `huggingface-write` only: a write's `message` becomes the commit it creates, and its first line is read back as the title of that commit's version entry and of the file's last commit; the `.txt` key must be stored inline |
| `read_only_list_stat_read` | discovery on a read-only fixture, stat + read at the listed snapshot: list size == stat size == read length; a one-level list of the root holds only direct children, each present in the recursive listing, and, unless it is truncated, holds the top-level directory of a nested file and, when neither listing is truncated, every file the recursive listing found in the root; a one-level list of a nested file's parent holds that file unless it is truncated; a key that needs encoding is stat-ed and read at its listed address with the same three sizes agreeing; up to 8 files with a non-ASCII name are stat-ed and read at their listed address with the same three sizes agreeing, a one-level list of each one's parent holds it unless it is truncated, and a one-level list of the parent of each directory above it holds that directory unless it is truncated; a fixture needs one such file whose name and one of whose directories are both non-ASCII |
| `read_only_range_read` | strict-interior ranged read at the listed snapshot == slice of the full read (and strictly shorter than it); on the largest file within the read bound, an interior range == that slice and a streamed read (`read_stream`) == the buffered read |
| `read_only_version_pinning` | serving-version pin re-reads the same bytes; a pin no repository resolves is `NotFound`; `get_latest_version` pins exactly the version it reports |

Cross-backend error-model notes the assertions encode:

- Create-only on an existing key: `AlreadyExists` (file) vs
  `PreconditionFailed` (cloud `If-None-Match: *` → 412).
- A stale caller etag precondition rejects the write with `PreconditionFailed`
  on every backend.
- GCS maps `MatchEtag` onto a numeric `ifGenerationMatch`, so the stale-etag
  case reuses a *real* prior etag rather than a synthetic string.

### Payloads

Every body a scenario writes is bytes no other write produces, in this run or
any other. The Hugging Face targets store content by its hash, so two writers
of the same bytes share one stored object. On a bucket, when one of them
deletes the last object holding those bytes, the Hub withdraws the content
while the other is still binding it to a path, and that write is refused. A
repository commit has been refused once because the LFS store did not hold
its object; the cause of that is not established, and bytes shared with
another run are the suspected link. The rule holds on every backend, so a
scenario reads the same on all of them.

Each leg has two helpers for this. `unique_payload(literal)` returns the
literal followed by ` #` and 32 hexadecimal digits that are new on every call:
the literal stays readable in the stored object, and the key prefix names the
scenario that wrote it. `seeded_bytes` returns a generated body of a given
length, for the bodies that are compared byte by byte or streamed in chunks;
each call's whole body is one no other call produces. In Python and C++ it draws a
new seed on every call. In Rust it takes the seed, so that a stream can be
produced chunk by chunk and generated again for the compare, and the seed
comes from `payload_seed()`, which is new on every call. A copy or a rename is
the one place two keys hold the same bytes, and both keys belong to the
scenario that made them.

A new scenario builds every body with one of the two and keeps the result in a
variable for its compares. A unit test in `src/scenarios.rs`
(`every_written_body_is_unique_to_its_write`) reads the three legs' sources
and fails on the forms a constant body has taken in them: a bytes literal or
a byte ramp outside `unique_payload`, the repeating `% 251` pattern, a Rust
seed that is not `payload_seed()`, and in C++ a written or streamed body that
is not a variable initialised from a helper. The check is lexical. It does not
see constant bytes built another way, such as text encoded to bytes or a
buffer filled with one value, and it does not see one helper result written
under several keys, so the rule stays the author's to keep.

## Cleanup

Every scenario tracks the addresses it creates in a RAII guard, so a scenario
that panics mid-run still deletes what it wrote:

- `TempKeys` — objects.
- `TempDirs` — directories (`delete_directory`).
- `VersionedTempKeys` — version pins. It deliberately never deletes the
  *unpinned* base key: on S3 that writes a delete marker instead of removing
  history.

Each guard's `Drop` runs its deletes on a fresh thread driving the shared
runtime (`block_on` inside a runtime context panics).

On `huggingface-write` the guards do nothing: each delete there would be a
commit, and the run's branch is deleted as a whole (see
[The Hugging Face write target](#the-hugging-face-write-target)).

On `huggingface-bucket` `TempKeys` deletes each object and `TempDirs` does
nothing: a bucket has no directory object, so a prefix is gone when its
objects are. The same holds in every leg for any flat root that advertises
no `delete_directory`.

The `file` backend's scratch root lives under
`$TMPDIR/ovstorage-integration-tests/run-<pid>-<nanos>/` and is owned by a
`FileRoot` guard that removes it on drop. Because the process-wide `AppState`
lives in a `static` — which Rust never drops — the guard *also* sweeps roots
older than an hour when it creates a new one; that sweep, not the destructor, is
what actually bounds `$TMPDIR`, and it works for a run killed mid-test too.

## Layout

```
src/lib.rs        harness: Stack composition, plugin loading, env → connection
                  resolution, the require/forbid guards, RAII cleanup,
                  the app_suite! macro
src/scenarios.rs  the shared scenario contract (capability-gated)
tests/live.rs     Rust runner — expands app_suite! into the 200-case matrix
tests/python.rs   libtest shim for the Python leg; runs pytest when this
                  checkout's wheel + pytest are importable, else skips visibly
tests/python/     Python runner: conftest.py mirrors the harness (composition,
                  env → connection resolution incl. the content-cache route,
                  the same require/forbid guards, the same RAII cleanup),
                  test_cloud_app.py implements the same 25 scenarios,
                  parametrized over the same backends, and
                  test_harness_content_cache.py pins the content-cache env
                  wiring hermetically (no network, no Stack build)
tests/cpp.rs      C++ runner — the same 200-case matrix; composes the SAME
                  app() Stack, exports its root, and drives the C++ driver
                  once per case, then sweeps the case's key prefix
tests/cpp/        C++ driver: cloud_driver.cpp implements the scenarios over
                  ovstorage.hpp against an imported handle, and CMakeLists.txt
                  builds it with the pure-C source set into one standalone .so
build.rs          records target/test-plugins/ as the default plugin dir
```

The three legs are kept in step by name: `tests/python/test_cloud_app.py`
defines `test_<scenario>`, and `tests/cpp.rs`'s `cpp_suite!` names
`<scenario>`, for exactly the scenario list in `tests/live.rs`. The C++ leg
refuses a name it has no case for at both ends — `case_for` in `tests/cpp.rs`
panics, and the driver returns a failure rather than a skip — so a scenario
added to the contract and listed there cannot silently go unrun.
