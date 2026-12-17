// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Application-level integration harness for the shipped routed
//! [`ovstorage::Stack`] API.
//!
//! One `Stack` is composed once per test process (on a shared runtime) over
//! an explicit `alias → redirect_follower → retry → router` Layer chain.
//! The `redirect_follower` is load-bearing, not decoration: the azure and s3
//! backends answer every `read` with a redirect, so a chain without it cannot
//! read a cloud object at all. The chain itself comes from staged plugins:
//! `ovstorage-plugin-core-abi` supplies alias, retry, and router, while
//! `ovstorage-plugin-http-abi` supplies the redirect follower. Only the file
//! backend is built into the host. The supported `make test-integration` and
//! `make test-integration-live` entry points run `make build-test-plugins`
//! first; a direct `cargo test -p ovstorage-integration-tests` is a harness
//! development command and requires that staging step already to have run.
//!
//! Plugin cdylibs are `dlopen`'d from `OVSTORAGE_PLUGIN_DIR`, one backend Layer
//! is composed per available plugin kind, and one connection is registered per
//! configured backend. Each scenario then operates purely by address
//! (`file:/…`, `azure://…`, `s3://…`, `gs://…`) — the same way an app does — and
//! the router picks the backend Layer by URL prefix.
//!
//! ## No `#[ignore]`; skip when unconfigured
//!
//! There is no master gate. Every supported test invocation runs every scenario
//! it can: the credential-free `file` backend always runs (the hermetic gate);
//! a cloud backend runs against a loopback emulator when its dedicated endpoint
//! variable is set, or live when its `OVSTORAGE_<BACKEND>_*` env names a fixture
//! *and* supplies credentials (the credential half may come from the shared
//! `OMNI_STORAGE_SERVICE_*` live env for Azure/S3). A scenario whose
//! backend/access/capability is unconfigured returns early via [`skip`], which
//! prints an unmistakable line on stderr.
//!
//! No LIVE fixture name is compiled in. The only built-in fixture identities
//! are the published development values for loopback emulators.
//!
//! ## The guards that keep a green run honest
//!
//! A runtime-skip model has three failure shapes, and each is a hard failure at
//! app-construction time or at the moment of the skip — never an end-of-suite
//! test, whose execution order libtest does not guarantee:
//!
//! - `OVSTORAGE_REQUIRE_LIVE_BACKENDS=azure,s3` — a listed LIVE target that did NOT
//!   connect fails the run. This is what stops vanished credentials from
//!   turning the live job vacuously green. "Connected" means the connection
//!   authenticated: an `Ok` carrying `AwaitingAuth` is a rejected credential
//!   parked for a re-auth that will never come, and counts as a failure.
//! - `OVSTORAGE_FORBID_LIVE_BACKENDS=azure,s3,gcs,huggingface,huggingface-public-bucket,huggingface-write,huggingface-bucket`
//!   — a listed target the environment supplied a live fixture (and, where the
//!   backend needs one, credentials) for fails the run, at RESOLVE time,
//!   before any connection is constructed. This is what makes the
//!   credential-free PR job provably off the live services, and checking it
//!   before connecting is what stops the hermetic run from doing the live I/O
//!   it is about to declare forbidden. An anonymous-capable backend trips it
//!   on the fixture variable alone: the two Hugging Face read targets,
//!   `huggingface` and `huggingface-public-bucket`, are the cases, and
//!   neither reads a token. The Hugging Face write target trips it
//!   only when a repository, a run branch and a token are all present, which
//!   is exactly when the harness could write. The Hugging Face bucket target
//!   follows the same rule with a run prefix in the branch's place: it trips
//!   only when a bucket, a run prefix and a token are all present.
//! - `OVSTORAGE_REQUIRE_HERMETIC_BACKENDS=file,azure,gcs` — a listed local or
//!   emulator target that did NOT connect fails the run. This is independent
//!   of the live requirement: an emulator can never satisfy a live gate, and a
//!   live credential can never satisfy the hermetic CI gate.
//! - `COVERAGE_BASELINE` — a required target that ran FEWER scenarios than
//!   the fixture is known to support fails the run, even though every one of
//!   those skips was individually "legitimate". Without it, a backend that
//!   connects and then advertises no capabilities retires most of the suite
//!   while CI stays green.
//!
//! The requirement env gates accept a comma-separated list of `backend` or
//! `backend:access` (`azure`, `azure:hns`, `s3:versioned`, `file`).

use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ovstorage::content_cache::{ContentCache, TLS_VERIFY_KEY, URL_KEY};
use ovstorage::ext::LayerExt as _;
use ovstorage::layers::{
    ALIAS_KIND, FILE_BACKEND_KIND, REDIRECT_FOLLOWER_KIND, RETRY_KIND, ROUTER_KIND,
};
use ovstorage::{
    Capabilities, ConfigValue, Connection, ConnectionRequest, ContentCacheTable,
    DeleteDirectoryOptions, DeleteOptions, ErrorCode, LayerConnectionRequest, LayerTable,
    ListVersionsOptions, ListVersionsRequest, LoadedLayerFactory, ReadOptions, Request,
    SecretBundle, SecretBytes, SecretValue, Stack, StackConfig, StatOptions, Url, WriteOptions,
    WriteResult, address,
};

pub mod scenarios;

/// Fails the run when a named live target did not connect.
const REQUIRE_LIVE_BACKENDS: &str = "OVSTORAGE_REQUIRE_LIVE_BACKENDS";
/// Fails the run when a named local/emulator target did not connect.
const REQUIRE_HERMETIC_BACKENDS: &str = "OVSTORAGE_REQUIRE_HERMETIC_BACKENDS";
/// Fails the run when a named live target DID connect.
const FORBID_LIVE_BACKENDS: &str = "OVSTORAGE_FORBID_LIVE_BACKENDS";
/// Repository gate: `=1` means a staged plugin set is mandatory.
const REQUIRE_TEST_PLUGINS: &str = "OVSTORAGE_REQUIRE_TEST_PLUGINS";
/// Opts storage-origin reads into the content-cache live tier.
const CONTENT_CACHE_URL: &str = "OVSTORAGE_CONTENT_CACHE_URL";
/// The part-size key the redirect follower and the `gcs` and `huggingface`
/// connections declare for parallel ranged reads.
const PARALLEL_READ_PART_BYTES_KEY: &str = "parallel_read_part_bytes";
/// Live objects are a few MiB, at or below the 8 MiB default part. 1 MiB parts
/// make their reads split, so every live backend exercises parallel ranged
/// GETs: through the redirect follower, and on GCS bearer and Hugging Face reads.
const LIVE_PARALLEL_PART_BYTES: i64 = 1024 * 1024;
/// Controls certificate verification on an HTTPS content-cache proxy hop.
const CONTENT_CACHE_TLS_VERIFY: &str = "OVSTORAGE_CONTENT_CACHE_TLS_VERIFY";
/// Declares that the token of this run may not read the commit history of
/// the Hugging Face write target. See [`COMMIT_HISTORY_SCENARIOS`].
pub const HUGGINGFACE_WRITE_COMMIT_HISTORY: &str = "OVSTORAGE_HUGGINGFACE_WRITE_COMMIT_HISTORY";
/// The one value [`HUGGINGFACE_WRITE_COMMIT_HISTORY`] accepts.
pub const COMMIT_HISTORY_UNREADABLE: &str = "unreadable";

/// The scenarios that read the commit history of the Hugging Face write
/// target: the plugin answers `list_versions` there from the Hub's commit
/// listing.
///
/// The Hub refuses that listing, with the `401` it gives a rejected
/// credential, to some tokens that may otherwise read and commit: the token a
/// trusted-publisher exchange hands a CI job is one. The plugin has no way to
/// refresh a token, so one such answer parks the connection, and every later
/// scenario of the binary fails with it. A run under such a token therefore
/// sets `OVSTORAGE_HUGGINGFACE_WRITE_COMMIT_HISTORY=unreadable`, and these
/// scenarios then skip on that target before they send anything, with a
/// reason that names the variable. The coverage baseline does not owe them in
/// such a run. Without the variable nothing changes: both are owed, and a
/// token that cannot list commits fails them.
pub const COMMIT_HISTORY_SCENARIOS: [&str; 2] = ["list_versions", "hf_commit_message_lands"];

/// Backend kinds the staged plugin set must provide under
/// [`REQUIRE_TEST_PLUGINS`]. Every cloud backend this suite can address, so a
/// staging step that built only some of them is a failure rather than a
/// backend's worth of invisible `⊘ NO-PLUGIN` skips. `file` is not listed: it
/// is built into the host, not staged.
const REQUIRED_PLUGIN_BACKEND_KINDS: &[&str] = &["azure", "gcs", "huggingface", "s3"];

/// Published, emulator-only identity. These values authorize no real service.
const AZURITE_ACCOUNT: &str = "devstoreaccount1";
const AZURITE_CONTAINER: &str = "ovstorage";
const AZURITE_ACCOUNT_KEY: &str =
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";
const FAKE_GCS_BUCKET: &str = "ovstorage";

/// Which real backend a scenario runs against.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Backend {
    /// Credential-free local-file backend: the hermetic gate that runs on every
    /// `cargo test`.
    File,
    Azure,
    S3,
    Gcs,
    /// Read-only Hugging Face Hub backend: live-only, anonymous-capable, and
    /// outside the write family — it owns the read-family scenarios instead.
    Huggingface,
    /// A Hugging Face repository the suite writes to: live-only, tokened, and
    /// confined to one run branch under [`HUGGINGFACE_WRITE_BRANCH_PREFIX`].
    /// It is the same plugin kind as [`Backend::Huggingface`] under its own
    /// label, so a selector naming `huggingface` keeps meaning the read
    /// fixture.
    HuggingfaceWrite,
    /// A Hugging Face Storage Bucket the suite writes to: live-only, tokened,
    /// and confined to one run prefix under
    /// [`HUGGINGFACE_BUCKET_RUN_NAMESPACE`]. It is the same plugin kind as the
    /// other two Hub targets under its own label.
    HuggingfaceBucket,
    /// A public Hugging Face Storage Bucket the suite only reads: live-only,
    /// anonymous and connected `read_only`. It owns the read-family scenarios
    /// a bucket can run, which leaves out the version one. It has its own
    /// label because one process holds one target per backend and access, so
    /// only a second label lets a run require the read repository and the
    /// read bucket together.
    HuggingfacePublicBucket,
}

/// The namespace every branch the Hugging Face write target may commit to
/// lives under. A branch outside it is refused before any connection, which
/// keeps `main` and every other long-lived ref out of the suite's reach.
pub const HUGGINGFACE_WRITE_BRANCH_PREFIX: &str = "ovstorage-it/";

/// The key namespace every run prefix of the Hugging Face bucket target lives
/// under. A bucket has no branch, so a run is told from every other run, and
/// from anything else the bucket holds, by one prefix of its own inside this
/// namespace. A run prefix outside it is refused before any connection.
pub const HUGGINGFACE_BUCKET_RUN_NAMESPACE: &str = "ovstorage-it/";

/// Where the Hugging Face bucket target reads its token from, first match
/// wins: a token for this target alone, then the write target's token, then
/// the one a developer's own token arrives through.
pub const HUGGINGFACE_BUCKET_TOKEN_VARS: [&str; 3] = [
    "OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN",
    "OVSTORAGE_HUGGINGFACE_WRITE_TOKEN",
    "HF_TOKEN",
];

/// Backend labels whose plugin kind is not the label itself, as
/// `(label, kind)`. Every label absent from this table names its own kind.
pub const ALIASED_KINDS: [(&str, &str); 3] = [
    ("huggingface-write", "huggingface"),
    ("huggingface-bucket", "huggingface"),
    ("huggingface-public-bucket", "huggingface"),
];

impl Backend {
    pub fn label(self) -> &'static str {
        match self {
            Backend::File => "file",
            Backend::Azure => "azure",
            Backend::S3 => "s3",
            Backend::Gcs => "gcs",
            Backend::Huggingface => "huggingface",
            Backend::HuggingfaceWrite => "huggingface-write",
            Backend::HuggingfaceBucket => "huggingface-bucket",
            Backend::HuggingfacePublicBucket => "huggingface-public-bucket",
        }
    }

    /// Whether this backend is served by the Hugging Face plugin, whichever
    /// of its targets it names.
    pub fn is_hub(self) -> bool {
        matches!(
            self,
            Backend::Huggingface
                | Backend::HuggingfaceWrite
                | Backend::HuggingfaceBucket
                | Backend::HuggingfacePublicBucket
        )
    }

    /// The `backend_kind` the host knows this backend by — also the name of the
    /// backend Layer instance the Stack composes for it, and therefore the
    /// `LayerConnectionRequest::target` a connection op addresses.
    fn kind(self) -> &'static str {
        match self {
            Backend::File => FILE_BACKEND_KIND,
            Backend::Azure => "azure",
            Backend::S3 => "s3",
            Backend::Gcs => "gcs",
            Backend::Huggingface
            | Backend::HuggingfaceWrite
            | Backend::HuggingfaceBucket
            | Backend::HuggingfacePublicBucket => "huggingface",
        }
    }
}

/// The per-backend-meaningful target flavor a connection represents.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Access {
    /// Primary target with standard credentials.
    Default,
    /// A versioning-enabled bucket/container, named by the
    /// `OVSTORAGE_*_VERSIONED_*` variables. Versioning is a property of the
    /// fixture rather than of the credentials, so this target exists only when
    /// one is named explicitly; otherwise the version scenarios skip.
    Versioned,
    /// Azure ADLS Gen2 hierarchical-namespace account. Never configured for
    /// S3/GCS (no HNS analog) or the file backend.
    Hns,
}

impl Access {
    pub fn label(self) -> &'static str {
        match self {
            Access::Default => "default",
            Access::Versioned => "versioned",
            Access::Hns => "hns",
        }
    }
}

/// Where a resolved target sends traffic.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Origin {
    /// The built-in filesystem backend.
    Local,
    /// A loopback service emulator selected by a dedicated endpoint variable.
    Emulator,
    /// A real cloud fixture selected by fixture identity plus credentials.
    Live,
}

impl Origin {
    fn label(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Emulator => "emulator",
            Self::Live => "live",
        }
    }
}

/// A constructed, ready-to-drive connection plus everything a scenario needs to
/// address it through the routed [`Stack`].
pub struct Target {
    pub backend: Backend,
    pub access: Access,
    pub origin: Origin,
    /// Advertised address root, e.g. `azure://acct/container/`, `s3://bucket/`,
    /// `gs://bucket/`, `file:///tmp/…/`. Keys are appended to this.
    pub root: Url,
    /// Where this run's keys live under [`Self::root`]: empty, or a prefix
    /// ending in `/`. The root stays the connection's advertised root, and
    /// [`Self::addr`] puts this between it and every key. Only the Hugging
    /// Face bucket target sets it, to its run prefix.
    pub key_prefix: String,
    pub caps: Capabilities,
    /// The Layer instance name that owns this root's connection, as reported by
    /// [`ovstorage::RootInfo::owning_target`]. Kept for diagnostics and for any
    /// follow-up connection op, which routes by instance name rather than kind.
    pub owning_target: Option<String>,
    stack: Arc<Stack>,
}

impl Target {
    fn alias(&self, access: Access) -> Self {
        Self {
            backend: self.backend,
            access,
            origin: self.origin,
            root: self.root.clone(),
            key_prefix: self.key_prefix.clone(),
            caps: self.caps.clone(),
            owning_target: self.owning_target.clone(),
            stack: self.stack.clone(),
        }
    }

    /// Build a routed address from a key relative to [`Self::root`], under
    /// [`Self::key_prefix`].
    pub fn addr(&self, key: &str) -> Url {
        join_key(&self.root, &self.key_prefix, key)
    }

    /// The routed Stack, for ops not covered by the convenience helpers.
    pub fn stack(&self) -> &Arc<Stack> {
        &self.stack
    }

    /// Buffered write of `bytes` to `key`.
    pub async fn put(&self, key: &str, bytes: Vec<u8>) -> ovstorage::Result<WriteResult> {
        self.stack
            .write(
                self.addr(key),
                ovstorage::Body::Bytes(bytes),
                WriteOptions::default(),
                None,
            )
            .await
    }

    /// Buffered read of `key` (content only).
    pub async fn get(&self, key: &str) -> ovstorage::Result<Vec<u8>> {
        self.stack
            .read_bytes(self.addr(key), ReadOptions::default(), None)
            .await
            .map(|(bytes, _)| bytes)
    }

    /// Buffered read of `key` pinned to `etag` (content only).
    ///
    /// This is the read-your-writes form: a read right after a mutation
    /// carries the validator it expects. Through a content cache an unpinned
    /// read is always fresh, since the cache's default policy stores only a
    /// read carrying `If-Match`. A pinned one is cached under its validator
    /// where it travels as `If-Match` (S3 and Azure), so a stored answer can
    /// only be the pinned bytes. GCS signed and anonymous redirects carry the
    /// pin as the `x-goog-if-generation-match` header (signed on the V4 path),
    /// which the default policy does not store. GCS bearer reads use the JSON
    /// API's `ifGenerationMatch` query and go direct.
    pub async fn get_pinned(&self, key: &str, etag: &str) -> ovstorage::Result<Vec<u8>> {
        self.stack
            .read_bytes(
                self.addr(key),
                ReadOptions {
                    if_match: Some(etag.to_string()),
                    ..ReadOptions::default()
                },
                None,
            )
            .await
            .map(|(bytes, _)| bytes)
    }

    pub async fn stat(&self, key: &str) -> ovstorage::Result<ovstorage::ObjectInfo> {
        self.stat_with(key, StatOptions::default()).await
    }

    /// `stat` of `key` under caller-chosen options (cost flags such as
    /// `versioned_address`).
    pub async fn stat_with(
        &self,
        key: &str,
        options: StatOptions,
    ) -> ovstorage::Result<ovstorage::ObjectInfo> {
        self.stack.stat(self.addr(key), options, None).await
    }

    pub async fn rm(&self, key: &str) -> ovstorage::Result<()> {
        self.stack
            .delete(self.addr(key), DeleteOptions::default(), None)
            .await
    }
}

/// The address of `key` under `key_prefix` under `root`. With an empty prefix
/// this is the key joined to the root.
fn join_key(root: &Url, key_prefix: &str, key: &str) -> Url {
    let relative = format!("{key_prefix}{key}");
    address::join_relative(root, &relative)
        .unwrap_or_else(|e| panic!("compose address root={root} key={relative:?}: {e:?}"))
}

/// Process-wide application state: one routed `Stack` and one [`Target`] per
/// configured backend/access.
pub struct AppState {
    pub stack: Arc<Stack>,
    targets: Vec<Target>,
    // Owns the file backend's scratch root for the process lifetime.
    _file_root: FileRoot,
}

impl AppState {
    /// The configured target for `(backend, access)`, or `None` (→ skip).
    pub fn target(&self, backend: Backend, access: Access) -> Option<&Target> {
        let origin = preferred_origin(backend, access);
        self.targets.iter().find(|t| {
            t.backend == backend && t.access == access && origin.is_none_or(|want| t.origin == want)
        })
    }

    /// The first configured target for `backend` whose capabilities satisfy
    /// `pred` (used by directory ops: file's Default vs Azure's HNS target).
    pub fn target_where(
        &self,
        backend: Backend,
        pred: impl Fn(&Capabilities) -> bool,
    ) -> Option<&Target> {
        self.targets
            .iter()
            .filter(|t| preferred_origin(backend, t.access).is_none_or(|want| t.origin == want))
            .find(|t| t.backend == backend && pred(&t.caps))
    }

    /// Whether any target for `backend` is connected.
    pub fn has_backend(&self, backend: Backend) -> bool {
        self.targets.iter().any(|t| t.backend == backend)
    }
}

// === shared runtime + lazily-built app ===

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("build shared tokio runtime")
    })
}

/// Drive `fut` to completion on the shared runtime. Used by the generated
/// `#[test]` cases so every scenario shares one `Stack` on one runtime (avoids
/// per-`#[tokio::test]` runtime churn dropping the Stack's background tasks —
/// the Router's root watchers and route-table catch-ups are spawned tasks).
pub fn block_on<F: Future>(fut: F) -> F::Output {
    runtime().block_on(fut)
}

/// The process-wide [`AppState`], built once.
pub async fn app() -> &'static AppState {
    static APP: tokio::sync::OnceCell<AppState> = tokio::sync::OnceCell::const_new();
    APP.get_or_init(build_app).await
}

/// A pure environment-to-connection resolution, before any network I/O.
struct ResolvedRequest {
    backend: Backend,
    access: Access,
    origin: Origin,
    kind: String,
    config: HashMap<String, ConfigValue>,
    credentials: SecretBundle,
}

async fn build_app() -> AppState {
    init_test_tracing();
    // Hard precondition for plugin loading. Process-global and idempotent for
    // `None`, so calling it here is safe however many test binaries share it.
    ovstorage::init_auth_substrate(None).expect("initialize the ovstorage auth substrate");

    let dir = plugin_dir();
    // SAFETY: the staging dir holds only trusted, locally-built plugin cdylibs.
    // `allow_test_plugins: false` makes the loader skip the `test_only` cdylibs
    // (`ovstorage-plugin-test-abi` and friends) staged in the same directory.
    let factories = unsafe { ovstorage::load_layer_plugins_from_dir(&dir, false) }
        .unwrap_or_else(|e| panic!("load layer plugins from {}: {e:?}", dir.display()));
    require_staged_plugins(&dir, &factories);

    let file_root = FileRoot::create();

    // Resolve every (backend, access) request, then connect the distinct ones.
    let mut requests: Vec<ResolvedRequest> = vec![ResolvedRequest {
        backend: Backend::File,
        access: Access::Default,
        origin: Origin::Local,
        kind: FILE_BACKEND_KIND.to_string(),
        config: file_config(file_root.path()),
        credentials: SecretBundle::default(),
    }];
    requests.extend(resolve_emulator_requests());
    for backend in [
        Backend::Azure,
        Backend::S3,
        Backend::Gcs,
        Backend::Huggingface,
        Backend::HuggingfaceWrite,
        Backend::HuggingfaceBucket,
        Backend::HuggingfacePublicBucket,
    ] {
        for access in [Access::Default, Access::Versioned, Access::Hns] {
            if let Some((kind, config, creds)) = resolve_request(backend, access) {
                requests.push(ResolvedRequest {
                    backend,
                    access,
                    origin: Origin::Live,
                    kind,
                    config,
                    credentials: creds,
                });
            }
        }
    }

    // Before ANY connection is constructed. `add_connection` is not a local
    // bookkeeping call: every cloud backend probes its root during bring-up, so
    // checking the forbid list after connecting would mean a hermetic `make
    // test` on a credentialed developer machine had already issued
    // authenticated list requests against the shared fixture by the time it
    // reported that it was not allowed to.
    forbid_resolved(&requests);

    // A backend Layer only exists for a kind some plugin (or the built-in file
    // backend) actually provides. Composing a Layer for an unstaged kind would
    // fail the whole build; dropping the request instead leaves that backend's
    // scenarios to skip visibly, which is the unconfigured-backend contract.
    let available = available_backend_kinds(&factories);
    requests.retain(|request| {
        let staged = available.contains(&request.kind);
        if !staged {
            eprintln!(
                "⊘ NO-PLUGIN [{}:{}:{}]: no Layer factory for kind {:?} in {}",
                request.backend.label(),
                request.access.label(),
                request.origin.label(),
                request.kind,
                dir.display(),
            );
        }
        staged
    });
    let composed: BTreeSet<String> = requests
        .iter()
        .map(|request| request.kind.clone())
        .collect();

    let stack = build_stack(factories, &composed).await;

    requests.sort_by(|a, b| {
        resolved_request_root(a.backend, &a.config)
            .cmp(&resolved_request_root(b.backend, &b.config))
            .then_with(|| a.origin.cmp(&b.origin))
            .then_with(|| request_dedupe_priority(a.access).cmp(&request_dedupe_priority(b.access)))
    });
    let mut targets: Vec<Target> = Vec::new();
    for resolved in requests {
        // Deduplicate by routed address root, not raw config. HNS uses the
        // same public azure://account/container/ root as the flat Azure target;
        // the hidden hierarchical_namespace flag should not create a duplicate
        // route. HNS is sorted ahead of Default for the same root so same-root
        // aliases use the richer real-directory-capable connection.
        if let Some(root) = resolved_request_root(resolved.backend, &resolved.config)
            && let Some(pos) = targets.iter().position(|t| {
                t.backend == resolved.backend
                    && t.origin == resolved.origin
                    && t.root.as_str() == root
            })
        {
            if !targets.iter().any(|t| {
                t.backend == resolved.backend
                    && t.access == resolved.access
                    && t.origin == resolved.origin
                    && t.root.as_str() == root
            }) {
                targets.push(targets[pos].alias(resolved.access));
            }
            continue;
        }
        let mut config = resolved.config;
        if matches!(resolved.kind.as_str(), "gcs" | "huggingface") {
            config
                .entry(PARALLEL_READ_PART_BYTES_KEY.into())
                .or_insert(ConfigValue::Int(LIVE_PARALLEL_PART_BYTES));
        }
        let layer_request = LayerConnectionRequest {
            // The Stack composes one backend Layer per kind, named after the
            // kind, so the connection target is that Layer's instance name.
            target: resolved.kind.clone(),
            connection: ConnectionRequest {
                backend_kind: resolved.kind,
                config,
                credentials: resolved.credentials,
                persist: false,
                display_name: Some(format!(
                    "{}:{}:{}",
                    resolved.backend.label(),
                    resolved.access.label(),
                    resolved.origin.label()
                )),
            },
        };
        match ovstorage::Layer::add_connection(&*stack, Request::new(layer_request), None).await {
            Ok(conn) => match auth_state_rejection(&conn.auth_state) {
                None => match into_target(
                    &stack,
                    resolved.backend,
                    resolved.access,
                    resolved.origin,
                    key_prefix_for(resolved.backend),
                    conn,
                )
                .await
                {
                    Ok(target) => targets.push(target),
                    Err(why) => record_connect_failure(
                        resolved.backend,
                        resolved.access,
                        resolved.origin,
                        why,
                    ),
                },
                Some(why) => {
                    record_connect_failure(resolved.backend, resolved.access, resolved.origin, why)
                }
            },
            Err(e) => record_connect_failure(
                resolved.backend,
                resolved.access,
                resolved.origin,
                e.message().to_string(),
            ),
        }
    }

    require_connected(&targets);
    require_baseline_capabilities(&targets);

    AppState {
        stack,
        targets,
        _file_root: file_root,
    }
}

/// The backend kinds a Layer can actually be composed for: the built-in file
/// backend plus every `Backend`-typed factory the plugin scan produced.
fn available_backend_kinds(factories: &[LoadedLayerFactory]) -> BTreeSet<String> {
    let mut kinds = BTreeSet::from([FILE_BACKEND_KIND.to_string()]);
    for factory in factories {
        if matches!(factory, LoadedLayerFactory::Backend(_)) {
            kinds.insert(factory.descriptor().kind);
        }
    }
    kinds
}

fn integration_stack_config(
    children: Vec<String>,
    content_cache: &HashMap<String, ConfigValue>,
) -> StackConfig {
    let mut layers = HashMap::from([
        (
            "alias".into(),
            LayerTable {
                kind: Some(ALIAS_KIND.into()),
                inner: Some("redirect_follower".into()),
                ..Default::default()
            },
        ),
        (
            "redirect_follower".into(),
            LayerTable {
                kind: Some(REDIRECT_FOLLOWER_KIND.into()),
                inner: Some("retry".into()),
                config: HashMap::from([(
                    PARALLEL_READ_PART_BYTES_KEY.into(),
                    toml::Value::Integer(LIVE_PARALLEL_PART_BYTES),
                )]),
                ..Default::default()
            },
        ),
        (
            "retry".into(),
            LayerTable {
                kind: Some(RETRY_KIND.into()),
                inner: Some("router".into()),
                ..Default::default()
            },
        ),
        (
            "router".into(),
            LayerTable {
                kind: Some(ROUTER_KIND.into()),
                children: children.clone(),
                ..Default::default()
            },
        ),
    ]);
    for kind in children {
        layers.insert(
            kind.clone(),
            LayerTable {
                kind: Some(kind),
                ..Default::default()
            },
        );
    }
    let content_cache = content_cache.get(URL_KEY).map(|url| {
        let ConfigValue::String(url) = url else {
            panic!("validated cache URL")
        };
        ContentCacheTable {
            url: url.clone(),
            tls_verify: content_cache.get(TLS_VERIFY_KEY) != Some(&ConfigValue::Bool(false)),
        }
    });
    StackConfig {
        root: Some("alias".into()),
        layers,
        content_cache,
        ..Default::default()
    }
}

fn content_cache_config_from(
    url: Option<String>,
    tls_verify: Option<String>,
) -> HashMap<String, ConfigValue> {
    let Some(url) = url else {
        return HashMap::new();
    };
    let tls_verify = tls_verify.is_none_or(|raw| {
        raw.parse::<bool>().unwrap_or_else(|_| {
            panic!("{CONTENT_CACHE_TLS_VERIFY} must be `true` or `false`, got {raw:?}")
        })
    });
    let cache = ContentCache::parse(&url, tls_verify)
        .unwrap_or_else(|error| panic!("{CONTENT_CACHE_URL}: {}", error.message()));

    eprintln!("◆ CONTENT-CACHE: {}", cache.proxy);
    HashMap::from([
        (URL_KEY.to_string(), ConfigValue::String(url)),
        (TLS_VERIFY_KEY.to_string(), ConfigValue::Bool(tls_verify)),
    ])
}

/// Compose the Stack: the default factories, the loaded plugin factories, the
/// default wrapper chain, and one backend Layer per kind we have a request for.
///
/// Built with NO connections so each one is registered afterwards through
/// `add_connection` — a connection declared at build time would make one bad
/// credential fail the whole composition, taking the credential-free `file`
/// gate down with it. Registering at runtime keeps each failure local and
/// visible (see [`record_connect_failure`]).
async fn build_stack(factories: Vec<LoadedLayerFactory>, kinds: &BTreeSet<String>) -> Arc<Stack> {
    let content_cache =
        content_cache_config_from(env(CONTENT_CACHE_URL), env(CONTENT_CACHE_TLS_VERIFY));
    let config = integration_stack_config(kinds.iter().cloned().collect(), &content_cache);
    ovstorage::host::build_stack(&config, factories)
        .await
        .expect("compose the integration-test Stack")
}

/// `OVSTORAGE_REQUIRE_TEST_PLUGINS=1` is the repository's "the staged cdylibs are
/// mandatory" gate. Honoring it here stops a run whose staging step never ran
/// from silently degrading to file-only coverage.
///
/// "Some cdylib loaded" is not that guarantee: the loader also produces wrapper
/// and router factories, and `libovstorage_plugin_http.so` alone would satisfy
/// a non-empty check while every cloud backend fell through to `⊘ NO-PLUGIN`
/// and skipped. What the suite actually needs is a backend Layer factory for
/// each cloud kind it addresses, so that is what is asserted — by kind, naming
/// the ones that are missing.
fn require_staged_plugins(dir: &Path, factories: &[LoadedLayerFactory]) {
    if std::env::var(REQUIRE_TEST_PLUGINS).as_deref() != Ok("1") {
        return;
    }
    let available = available_backend_kinds(factories);
    let missing: Vec<&str> = REQUIRED_PLUGIN_BACKEND_KINDS
        .iter()
        .copied()
        .filter(|kind| !available.contains(*kind))
        .collect();
    assert!(
        missing.is_empty(),
        "{REQUIRE_TEST_PLUGINS}=1 but {} staged in {} provides no backend Layer factory for \
         kind(s) {:?} (loaded backend kinds: {:?}); run `make build-test-plugins`",
        if factories.is_empty() {
            "no plugin cdylib"
        } else {
            "the plugin set"
        },
        dir.display(),
        missing,
        available,
    );
}

fn request_dedupe_priority(access: Access) -> u8 {
    match access {
        Access::Hns => 0,
        Access::Default => 1,
        Access::Versioned => 2,
    }
}

fn resolved_request_root(
    backend: Backend,
    config: &HashMap<String, ConfigValue>,
) -> Option<String> {
    fn string_field<'a>(config: &'a HashMap<String, ConfigValue>, key: &str) -> Option<&'a str> {
        match config.get(key) {
            Some(ConfigValue::String(value)) => Some(value),
            _ => None,
        }
    }

    match backend {
        Backend::File => {
            let root = string_field(config, "root")?;
            Some(format!("file://{}/", root.trim_end_matches('/')))
        }
        Backend::Azure => Some(format!(
            "azure://{}/{}/",
            string_field(config, "account")?,
            string_field(config, "container")?,
        )),
        Backend::S3 => Some(format!("s3://{}/", string_field(config, "bucket")?)),
        Backend::Gcs => Some(format!("gs://{}/", string_field(config, "bucket")?)),
        Backend::Huggingface
        | Backend::HuggingfaceWrite
        | Backend::HuggingfaceBucket
        | Backend::HuggingfacePublicBucket => {
            let repo_id = string_field(config, "repo_id")?;
            // The same plural mapping the plugin builds its address root from;
            // a Storage Bucket is flat and unversioned but roots the same way.
            let plural = match string_field(config, "repo_type") {
                None | Some("model") => "models",
                Some("dataset") => "datasets",
                Some("space") => "spaces",
                Some("bucket") => "buckets",
                // Unknown type: no dedupe key rather than a wrong one; the
                // connection itself will refuse the config.
                Some(_) => return None,
            };
            Some(format!("hf://{plural}/{repo_id}/"))
        }
    }
}

async fn into_target(
    stack: &Arc<Stack>,
    backend: Backend,
    access: Access,
    origin: Origin,
    key_prefix: String,
    conn: Connection,
) -> Result<Target, String> {
    let connection_id = conn.id.clone();
    let roots = stack.list_address_roots(None).await.map_err(|error| {
        format!(
            "authenticated connection {connection_id:?} could not inspect the routed address \
             table with list_address_roots: {}",
            error.message()
        )
    });
    let (root, owning_target) = target_route(&conn, roots.as_deref().map_err(String::as_str))?;
    Ok(Target {
        backend,
        access,
        origin,
        root,
        key_prefix,
        caps: conn.capabilities,
        owning_target,
        stack: stack.clone(),
    })
}

/// Resolve the address and owning Layer for one authenticated connection.
///
/// A backend normally echoes its root in `current_addresses`; a composite
/// router may instead publish only a [`ovstorage::RootInfo`] row. Neither
/// source being present is a failed connection setup, not an unconfigured
/// target: returning the diagnostic lets [`build_app`] record it alongside
/// authentication failures and lets [`REQUIRE_LIVE_BACKENDS`] report one
/// actionable cause instead of merely saying the target disappeared.
fn target_route(
    conn: &Connection,
    roots: Result<&[ovstorage::RootInfo], &str>,
) -> Result<(Url, Option<String>), String> {
    let roots = match roots {
        Ok(roots) => roots,
        // A current address is already enough to drive scenarios. Root-table
        // discovery enriches it with owning_target, but losing that diagnostic
        // must not discard an otherwise usable authenticated connection.
        Err(_) if !conn.current_addresses.is_empty() => {
            return Ok((conn.current_addresses[0].clone(), None));
        }
        // With no current address the root table is the only fallback, so its
        // error is the actionable connect failure and must remain intact.
        Err(error) => return Err(error.to_owned()),
    };
    // Prefer the routing table's own row for THIS connection: it carries
    // `owning_target`, the Layer instance name a later connection op must
    // address. Matching by connection id (not by backend label) keeps two
    // connections on the same backend Layer distinguishable.
    let row = roots
        .iter()
        .find(|r| r.connection_id.as_ref() == Some(&conn.id));
    let root = match (conn.current_addresses.first(), row) {
        (Some(root), _) => root.clone(),
        // The connection did not echo a root; fall back to the row the router
        // published for it.
        (None, Some(row)) => row.root.clone(),
        (None, None) => {
            return Err(format!(
                "authenticated connection {:?} ({}) returned no current address and \
                 list_address_roots published no routing row for its connection id; verify \
                 that the backend publishes its root and the router forwards that row",
                conn.id, conn.backend_kind,
            ));
        }
    };
    Ok((root, row.and_then(|r| r.owning_target.clone())))
}

/// Where the harness `dlopen`s plugin cdylibs from.
///
/// `$OVSTORAGE_PLUGIN_DIR` still wins, because `make test-integration-python`
/// uses it to point both legs at one staging dir. But under
/// [`REQUIRE_TEST_PLUGINS`] it must name the SAME directory this binary was
/// built against: an ambient value inherited from another checkout's shell
/// would load that tree's plugins and report their behavior as this checkout's
/// coverage — a green run proving something about code under review nowhere.
/// A tree that genuinely stages elsewhere sets the build-time
/// `OVSTORAGE_INTEGRATION_PLUGIN_DIR_OVERRIDE` (see `build.rs`), which moves
/// the compiled-in default with it, so the two still agree.
fn plugin_dir() -> PathBuf {
    let staged = PathBuf::from(env!("OVSTORAGE_DEFAULT_PLUGIN_DIR"));
    let Some(ambient) = env("OVSTORAGE_PLUGIN_DIR").map(PathBuf::from) else {
        return staged;
    };
    if std::env::var(REQUIRE_TEST_PLUGINS).as_deref() == Ok("1") {
        // Compare resolved paths: `make` passes an absolute path built from
        // `$(CURDIR)`, which is the same directory reached by a symlinked or
        // `..`-relative spelling.
        let resolve = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
        assert_eq!(
            resolve(&ambient),
            resolve(&staged),
            "{REQUIRE_TEST_PLUGINS}=1 but OVSTORAGE_PLUGIN_DIR={} is not this build's staging \
             directory {}. Unset it, point it at the staged dir, or rebuild with \
             OVSTORAGE_INTEGRATION_PLUGIN_DIR_OVERRIDE so both agree.",
            ambient.display(),
            staged.display(),
        );
    }
    ambient
}

// === the file backend's scratch root ===

/// Roots left behind by a run older than this are swept at startup.
const STALE_FILE_ROOT_AGE: Duration = Duration::from_secs(60 * 60);

/// Owns the file backend's scratch directory and removes it on drop.
///
/// `Drop` is the ownership statement, but it is NOT the only reclaim path and
/// must not be mistaken for one: the process-wide [`AppState`] lives in a
/// `static` `OnceCell`, and Rust never drops a `static`. So the guard also
/// sweeps roots left by earlier runs when it creates a new one — that is what
/// actually keeps `$TMPDIR` bounded, and it works for a run killed mid-test
/// (where no destructor of any kind would have run).
struct FileRoot(PathBuf);

impl FileRoot {
    fn create() -> Self {
        let parent = std::env::temp_dir().join("ovstorage-integration-tests");
        std::fs::create_dir_all(&parent).expect("create the file-backend scratch parent");
        sweep_stale_file_roots(&parent);
        let dir = parent.join(format!("run-{}-{}", std::process::id(), nanos()));
        std::fs::create_dir_all(&dir).expect("create the file-backend root");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for FileRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Best-effort removal of scratch roots older than [`STALE_FILE_ROOT_AGE`].
///
/// Age-based rather than "everything that is not mine" so two suites running
/// concurrently on a shared machine cannot delete each other's live root.
fn sweep_stale_file_roots(parent: &Path) {
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let stale = entry
            .metadata()
            .and_then(|m| m.modified())
            .and_then(|t| {
                SystemTime::now()
                    .duration_since(t)
                    .map_err(std::io::Error::other)
            })
            .is_ok_and(|age| age > STALE_FILE_ROOT_AGE);
        if stale {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

fn file_config(root: &Path) -> HashMap<String, ConfigValue> {
    let mut config = HashMap::new();
    config.insert(
        "root".into(),
        ConfigValue::String(root.to_string_lossy().into_owned()),
    );
    config
}

// === env resolution ===

fn env(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|s| !s.is_empty())
}

fn env_any(keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| env(key))
}

fn bundle(pairs: &[(&str, &str)]) -> SecretBundle {
    let mut b = SecretBundle::default();
    for (k, v) in pairs {
        b.fields.insert(
            (*k).into(),
            SecretValue::Bytes(SecretBytes(v.as_bytes().to_vec())),
        );
    }
    b
}

fn loopback_endpoint(var: &str, raw: String) -> String {
    let parsed = Url::parse(raw.trim())
        .unwrap_or_else(|error| panic!("{var} must be an absolute URL: {error}"));
    let loopback = parsed
        .host_str()
        .and_then(|host| host.parse::<std::net::IpAddr>().ok())
        .is_some_and(|address| address.is_loopback());
    assert!(
        matches!(parsed.scheme(), "http" | "https") && loopback,
        "{var} must use an HTTP(S) loopback IP endpoint"
    );
    raw.trim_end_matches('/').to_string()
}

/// Resolve dedicated emulator endpoints without consulting ambient cloud
/// fixture identity or credentials.
fn emulator_requests(
    azurite_endpoint: Option<String>,
    fake_gcs_endpoint: Option<String>,
) -> Vec<ResolvedRequest> {
    let mut requests = Vec::new();
    if let Some(endpoint) = azurite_endpoint {
        let endpoint = loopback_endpoint("OVSTORAGE_AZURITE_ENDPOINT", endpoint);
        let mut config = HashMap::new();
        config.insert(
            "account".into(),
            ConfigValue::String(AZURITE_ACCOUNT.to_string()),
        );
        config.insert(
            "container".into(),
            ConfigValue::String(AZURITE_CONTAINER.to_string()),
        );
        config.insert(
            "blob_endpoint".into(),
            ConfigValue::String(format!("{endpoint}/{AZURITE_ACCOUNT}")),
        );
        requests.push(ResolvedRequest {
            backend: Backend::Azure,
            access: Access::Default,
            origin: Origin::Emulator,
            kind: Backend::Azure.kind().to_string(),
            config,
            credentials: bundle(&[("account_key", AZURITE_ACCOUNT_KEY)]),
        });
    }
    if let Some(endpoint) = fake_gcs_endpoint {
        let endpoint = loopback_endpoint("OVSTORAGE_FAKE_GCS_ENDPOINT", endpoint);
        let mut config = HashMap::new();
        config.insert(
            "bucket".into(),
            ConfigValue::String(FAKE_GCS_BUCKET.to_string()),
        );
        config.insert("endpoint".into(), ConfigValue::String(endpoint));
        requests.push(ResolvedRequest {
            backend: Backend::Gcs,
            access: Access::Default,
            origin: Origin::Emulator,
            kind: Backend::Gcs.kind().to_string(),
            config,
            credentials: SecretBundle::default(),
        });
    }
    requests
}

fn resolve_emulator_requests() -> Vec<ResolvedRequest> {
    emulator_requests(
        env("OVSTORAGE_AZURITE_ENDPOINT"),
        env("OVSTORAGE_FAKE_GCS_ENDPOINT"),
    )
}

/// Centralized LIVE env → `(backend_kind, config, credentials)` resolution. Returns
/// `None` when the identifying config or required credentials are absent —
/// which is what makes an unconfigured backend skip rather than fail.
///
/// **Fixture identity is read from the environment and nothing else.** There is
/// no compiled-in account, container, bucket, or region: this crate ships in
/// the public source tree, so a "convenient" default naming a real fixture
/// would publish that fixture's name. It would also be a footgun — a default
/// turns "credentials happen to be in this shell" into live traffic against a
/// shared bucket nobody asked for. Absent fixture env is therefore
/// indistinguishable from absent credentials: both skip, visibly.
///
/// Dedicated emulator endpoints are resolved independently by
/// `resolve_emulator_requests`; setting one never suppresses this ambient
/// live resolution. The per-backend variables are documented in `README.md`. Internal fixture
/// values come from the credential mapper selected by `LIVE_ENV_SCRIPT`; a
/// caller may instead export the same contract directly.
///
/// Hugging Face resolves from the fixture variable alone: the backend is
/// anonymous-capable, so `OVSTORAGE_HUGGINGFACE_REPO_ID`, not a credential, is
/// what makes the target live (and what the forbid list guards against).
///
/// The Hugging Face write target is the opposite case: it resolves only when
/// `OVSTORAGE_HUGGINGFACE_WRITE_REPO_ID`, `OVSTORAGE_HUGGINGFACE_WRITE_BRANCH`
/// and a token are all present. The repository variable alone must not make
/// it live, because a shell may export it permanently, and the branch
/// variable is what says a run branch exists to write to.
///
/// The Hugging Face bucket target follows the write target: it resolves only
/// when `OVSTORAGE_HUGGINGFACE_BUCKET`, `OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX`
/// and a token are all present. A bucket has no branch, so the run prefix is
/// what says a run exists: the live entry points mint one, and a shell that
/// exports only the bucket name and a token resolves nothing.
///
/// The Hugging Face public bucket target resolves as the read target does,
/// from its fixture variable alone: `OVSTORAGE_HUGGINGFACE_PUBLIC_BUCKET` is
/// what makes it live and what the forbid list guards against. It reads no
/// token variable, so no token in the shell reaches it.
pub fn resolve_request(
    backend: Backend,
    access: Access,
) -> Option<(String, HashMap<String, ConfigValue>, SecretBundle)> {
    match backend {
        Backend::File => None,
        Backend::Azure => azure_request(access),
        Backend::S3 => s3_request(access),
        Backend::Gcs => gcs_request(access),
        Backend::Huggingface => huggingface_request(access),
        Backend::HuggingfaceWrite => huggingface_write_request(access),
        Backend::HuggingfaceBucket => huggingface_bucket_request(access),
        Backend::HuggingfacePublicBucket => huggingface_public_bucket_request(access),
    }
}

fn azure_request(access: Access) -> Option<(String, HashMap<String, ConfigValue>, SecretBundle)> {
    let (account, container) = match access {
        Access::Default => (
            env("OVSTORAGE_AZURE_ACCOUNT")?,
            env("OVSTORAGE_AZURE_CONTAINER")?,
        ),
        // Either half of the versioned fixture may be inherited from the
        // default one (the usual shape is one account, one versioning-enabled
        // container), but naming NEITHER means "this deployment has no
        // versioned Azure fixture": the version scenarios then skip instead of
        // running against a container that does not keep history and failing.
        Access::Versioned => {
            let account = env("OVSTORAGE_AZURE_VERSIONED_ACCOUNT");
            let container = env("OVSTORAGE_AZURE_VERSIONED_CONTAINER");
            if account.is_none() && container.is_none() {
                return None;
            }
            (
                account.or_else(|| env("OVSTORAGE_AZURE_ACCOUNT"))?,
                container.or_else(|| env("OVSTORAGE_AZURE_CONTAINER"))?,
            )
        }
        // HNS is a distinct account (hierarchical namespace is an account-level
        // property), so it never inherits the account — only the container name.
        Access::Hns => (
            env("OVSTORAGE_AZURE_HNS_ACCOUNT")?,
            env("OVSTORAGE_AZURE_HNS_CONTAINER").or_else(|| env("OVSTORAGE_AZURE_CONTAINER"))?,
        ),
    };

    let mut config = HashMap::new();
    config.insert("account".into(), ConfigValue::String(account));
    config.insert("container".into(), ConfigValue::String(container));
    if matches!(access, Access::Hns) {
        config.insert("hierarchical_namespace".into(), ConfigValue::Bool(true));
    }

    let credentials = {
        let account_key = match access {
            Access::Hns => env("OVSTORAGE_AZURE_HNS_ACCOUNT_KEY"),
            _ => env("OVSTORAGE_AZURE_ACCOUNT_KEY")
                .or_else(|| env("OMNI_STORAGE_SERVICE_AZURE_STORAGE_KEY_VERSIONED")),
        };
        if let Some(key) = account_key {
            bundle(&[("account_key", &key)])
        } else {
            let tenant = env_any(&[
                "OVSTORAGE_AZURE_TENANT_ID",
                "OMNI_STORAGE_SERVICE_AZURE_TENANT_ID",
            ])?;
            let client = env_any(&[
                "OVSTORAGE_AZURE_CLIENT_ID",
                "OMNI_STORAGE_SERVICE_AZURE_CLIENT_ID",
            ])?;
            let secret = env_any(&[
                "OVSTORAGE_AZURE_CLIENT_SECRET",
                "OMNI_STORAGE_SERVICE_AZURE_CLIENT_SECRET",
            ])?;
            bundle(&[
                ("tenant_id", &tenant),
                ("client_id", &client),
                ("client_secret", &secret),
            ])
        }
    };
    Some((Backend::Azure.kind().to_string(), config, credentials))
}

fn s3_request(access: Access) -> Option<(String, HashMap<String, ConfigValue>, SecretBundle)> {
    if matches!(access, Access::Hns) {
        return None;
    }
    let bucket = match access {
        // A separate, versioning-enabled bucket; unset means the version
        // scenarios skip rather than run against the unversioned primary.
        Access::Versioned => env("OVSTORAGE_S3_VERSIONED_BUCKET")?,
        _ => env("OVSTORAGE_S3_BUCKET")?,
    };
    let region = env_any(&["OVSTORAGE_S3_REGION", "AWS_REGION", "AWS_DEFAULT_REGION"])?;

    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String(bucket));
    config.insert("region".into(), ConfigValue::String(region));

    let access_key = env_any(&[
        "OVSTORAGE_S3_ACCESS_KEY_ID",
        "AWS_ACCESS_KEY_ID",
        "OMNI_STORAGE_SERVICE_AWS_ACCESS_KEY_ID",
    ])?;
    let secret_key = env_any(&[
        "OVSTORAGE_S3_SECRET_ACCESS_KEY",
        "AWS_SECRET_ACCESS_KEY",
        "OMNI_STORAGE_SERVICE_AWS_SECRET_ACCESS_KEY",
    ])?;
    let mut credentials = bundle(&[
        ("aws_access_key_id", &access_key),
        ("aws_secret_access_key", &secret_key),
    ]);
    if let Some(token) = env_any(&["OVSTORAGE_S3_SESSION_TOKEN", "AWS_SESSION_TOKEN"]) {
        credentials.fields.insert(
            "aws_session_token".into(),
            SecretValue::Bytes(SecretBytes(token.into_bytes())),
        );
    }
    Some((Backend::S3.kind().to_string(), config, credentials))
}

fn gcs_request(access: Access) -> Option<(String, HashMap<String, ConfigValue>, SecretBundle)> {
    if matches!(access, Access::Hns) {
        return None;
    }
    let bucket = match access {
        // As with S3: object versioning is a per-bucket setting, so the
        // versioned target has to be named to exist.
        Access::Versioned => env("OVSTORAGE_GCS_VERSIONED_BUCKET")?,
        _ => env("OVSTORAGE_GCS_BUCKET")?,
    };

    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String(bucket));

    let credentials = if let Some(key) = env("OVSTORAGE_GCS_SERVICE_ACCOUNT_KEY") {
        bundle(&[("service_account_key", &key)])
    } else {
        let file = env_any(&[
            "OVSTORAGE_GCS_CREDENTIALS_FILE",
            "GOOGLE_APPLICATION_CREDENTIALS",
        ])?;
        bundle(&[("file_path", &file)])
    };
    Some((Backend::Gcs.kind().to_string(), config, credentials))
}

/// Describe the live GCS credential's read path without exposing its contents.
pub fn gcs_read_shape() -> String {
    let credentials = env("OVSTORAGE_GCS_SERVICE_ACCOUNT_KEY").or_else(|| {
        let file = env_any(&[
            "OVSTORAGE_GCS_CREDENTIALS_FILE",
            "GOOGLE_APPLICATION_CREDENTIALS",
        ])?;
        std::fs::read_to_string(file).ok()
    });
    credentials
        .as_deref()
        .map(gcs_read_shape_from_credentials)
        .unwrap_or_else(|| "unknown".into())
}

fn gcs_read_shape_from_credentials(credentials: &str) -> String {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(credentials) else {
        return "unknown".into();
    };
    match value.get("type").and_then(serde_json::Value::as_str) {
        Some("service_account") => {
            "service-account key: V4-signed redirect with signed x-goog-if-generation-match".into()
        }
        Some(kind) => format!(
            "keyless {kind}: bearer alt=media JSON read (not evidence for the signed/public paths)"
        ),
        None => "unknown".into(),
    }
}

fn huggingface_request(
    access: Access,
) -> Option<(String, HashMap<String, ConfigValue>, SecretBundle)> {
    // One target: the live fixture is pinned read-only (see
    // `huggingface_request_from`), and versions are commits of the same
    // repo, not a second fixture.
    if !matches!(access, Access::Default) {
        return None;
    }
    Some(huggingface_request_from(
        env("OVSTORAGE_HUGGINGFACE_REPO_ID")?,
        env("OVSTORAGE_HUGGINGFACE_REPO_TYPE"),
        env("OVSTORAGE_HUGGINGFACE_REVISION"),
        // No token variable is read. A programmatic bundle holds resolved
        // values and the host applies no descriptor default to it, so the
        // empty bundle built below is what the connection gets: an ambient
        // `HF_TOKEN` cannot turn this target into an authenticated run.
    ))
}

/// The Default Hugging Face request from its already-resolved inputs, with no
/// environment read, so its shape can be pinned by a unit test.
fn huggingface_request_from(
    repo_id: String,
    repo_type: Option<String>,
    revision: Option<String>,
) -> (String, HashMap<String, ConfigValue>, SecretBundle) {
    let mut config = HashMap::new();
    config.insert("repo_id".into(), ConfigValue::String(repo_id));
    if let Some(repo_type) = repo_type {
        config.insert("repo_type".into(), ConfigValue::String(repo_type));
    }
    if let Some(revision) = revision {
        config.insert("revision".into(), ConfigValue::String(revision));
    }
    // This target is a read fixture: its baseline row owns the read-only
    // scenarios, which self-skip on a write-capable target, and a baselined
    // skip fails the run. The pin is explicit, so the target stays a read
    // fixture by its config and not only by the absence of a token.
    config.insert("read_only".into(), ConfigValue::Bool(true));
    // The credentials are always empty: the fixture is public, and the
    // target is the anonymous read coverage of a repository.
    (
        Backend::Huggingface.kind().to_string(),
        config,
        SecretBundle::default(),
    )
}

/// What a resolved target connects with: the backend kind, the connection
/// config and the credentials.
type ConnectionParts = (String, HashMap<String, ConfigValue>, SecretBundle);

/// The Hugging Face write target, from the environment.
///
/// `Access::Default` and `Access::Versioned` resolve the same request: a
/// repository's versions are the commits of the branch the suite writes to,
/// not a second fixture, so the versioned access becomes an alias of the
/// default connection.
fn huggingface_write_request(access: Access) -> Option<ConnectionParts> {
    huggingface_write_request_from(
        access,
        env("OVSTORAGE_HUGGINGFACE_WRITE_REPO_ID"),
        env("OVSTORAGE_HUGGINGFACE_WRITE_REPO_TYPE"),
        env("OVSTORAGE_HUGGINGFACE_WRITE_BRANCH"),
        // A token for this target alone wins; `HF_TOKEN` is the fallback a
        // developer's own token arrives through.
        env_any(&["OVSTORAGE_HUGGINGFACE_WRITE_TOKEN", "HF_TOKEN"]),
    )
    .unwrap_or_else(|refusal| panic!("{refusal}"))
}

/// The Hugging Face write request from its already-resolved inputs, with no
/// environment read, so its shape can be pinned by a unit test.
///
/// `Ok(None)` means the target is not configured: the access has no meaning
/// here, or the repository, the branch or the token is missing. `Err` is a
/// branch outside [`HUGGINGFACE_WRITE_BRANCH_PREFIX`]. That is an error and
/// not a skip for two reasons. The plugin defaults an absent revision to
/// `main` and cannot tell a tag from a branch, so this is the last place that
/// can keep the suite off a ref it does not own. And a branch value that was
/// silently ignored would hide a typo behind a run that tested nothing.
fn huggingface_write_request_from(
    access: Access,
    repo_id: Option<String>,
    repo_type: Option<String>,
    branch: Option<String>,
    token: Option<String>,
) -> Result<Option<ConnectionParts>, String> {
    if matches!(access, Access::Hns) {
        return Ok(None);
    }
    let (Some(repo_id), Some(branch), Some(token)) = (repo_id, branch, token) else {
        return Ok(None);
    };
    if !is_huggingface_write_branch(&branch) {
        return Err(format!(
            "OVSTORAGE_HUGGINGFACE_WRITE_BRANCH={branch:?} is not a branch this suite may write \
             to: the name must start with {HUGGINGFACE_WRITE_BRANCH_PREFIX:?} and continue with \
             a non-empty run name. No connection was attempted.",
        ));
    }
    let mut config = HashMap::new();
    config.insert("repo_id".into(), ConfigValue::String(repo_id));
    if let Some(repo_type) = repo_type {
        config.insert("repo_type".into(), ConfigValue::String(repo_type));
    }
    // The branch is the connection's revision. No `read_only` key: this target
    // exists to advertise and exercise writes.
    config.insert("revision".into(), ConfigValue::String(branch));
    Ok(Some((
        Backend::HuggingfaceWrite.kind().to_string(),
        config,
        bundle(&[("token", &token)]),
    )))
}

/// Whether `branch` is a name the Hugging Face write target may commit to.
fn is_huggingface_write_branch(branch: &str) -> bool {
    branch
        .strip_prefix(HUGGINGFACE_WRITE_BRANCH_PREFIX)
        .is_some_and(|run| !run.is_empty())
}

/// Names the run prefix of the Hugging Face bucket target, with its trailing
/// slash.
const HUGGINGFACE_BUCKET_RUN_PREFIX: &str = "OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX";

/// The longest run name a run prefix may carry. The Python leg and the
/// run-prefix script read this declaration, so all three refuse the same
/// names.
pub const HUGGINGFACE_BUCKET_RUN_NAME_MAX: usize = 120;

/// The Hugging Face bucket target, from the environment.
///
/// Only `Access::Default` resolves: a bucket keeps no versions, and there is
/// no second fixture for a hierarchical namespace.
fn huggingface_bucket_request(access: Access) -> Option<ConnectionParts> {
    huggingface_bucket_request_with(access, env).unwrap_or_else(|refusal| panic!("{refusal}"))
}

/// The Hugging Face bucket request as `lookup` answers for each variable it
/// reads, so which variables decide the request can be pinned without
/// touching the process environment.
///
/// The token is the first of [`HUGGINGFACE_BUCKET_TOKEN_VARS`] that `lookup`
/// has a value for. A missing run prefix is never replaced by a default: the
/// target is then not configured, whatever else is set.
fn huggingface_bucket_request_with(
    access: Access,
    lookup: impl Fn(&str) -> Option<String>,
) -> Result<Option<ConnectionParts>, String> {
    huggingface_bucket_request_from(
        access,
        lookup("OVSTORAGE_HUGGINGFACE_BUCKET"),
        lookup(HUGGINGFACE_BUCKET_RUN_PREFIX),
        HUGGINGFACE_BUCKET_TOKEN_VARS
            .iter()
            .find_map(|name| lookup(name)),
    )
}

/// The Hugging Face bucket request from its already-resolved inputs, with no
/// environment read, so its shape can be pinned by a unit test.
///
/// `Ok(None)` means the target is not configured: the access has no meaning
/// here, or the bucket, the run prefix or the token is missing. `Err` is a
/// run prefix that is not one run directory inside
/// [`HUGGINGFACE_BUCKET_RUN_NAMESPACE`]. That is an error and not a skip for
/// two reasons. The run prefix is what the cleanup deletes under, so a value
/// such as the namespace itself or another directory of the bucket must never
/// reach a connection. And a run prefix that was silently ignored would hide a
/// typo behind a run that tested nothing.
fn huggingface_bucket_request_from(
    access: Access,
    bucket: Option<String>,
    run_prefix: Option<String>,
    token: Option<String>,
) -> Result<Option<ConnectionParts>, String> {
    if access != Access::Default {
        return Ok(None);
    }
    let (Some(bucket), Some(run_prefix), Some(token)) = (bucket, run_prefix, token) else {
        return Ok(None);
    };
    if !is_huggingface_bucket_run_prefix(&run_prefix) {
        return Err(format!(
            "{HUGGINGFACE_BUCKET_RUN_PREFIX}={run_prefix:?} is not a run prefix this suite may \
             write under: it must be {HUGGINGFACE_BUCKET_RUN_NAMESPACE:?}, one run name of 1 to \
             {HUGGINGFACE_BUCKET_RUN_NAME_MAX} characters from a-z, 0-9, '.' and '-', and a closing '/'. No \
             connection was attempted.",
        ));
    }
    let mut config = HashMap::new();
    config.insert("repo_id".into(), ConfigValue::String(bucket));
    config.insert("repo_type".into(), ConfigValue::String("bucket".into()));
    // No `revision`: a bucket has none. No `read_only` key: this target
    // exists to advertise and exercise writes. The run prefix is not a config
    // key either; it reaches the keys through `Target::key_prefix`.
    Ok(Some((
        Backend::HuggingfaceBucket.kind().to_string(),
        config,
        bundle(&[("token", &token)]),
    )))
}

/// Whether `prefix` is one run directory inside
/// [`HUGGINGFACE_BUCKET_RUN_NAMESPACE`]: the namespace, exactly one segment,
/// and a trailing slash.
fn is_huggingface_bucket_run_prefix(prefix: &str) -> bool {
    let Some(run) = prefix
        .strip_prefix(HUGGINGFACE_BUCKET_RUN_NAMESPACE)
        .and_then(|rest| rest.strip_suffix('/'))
    else {
        return false;
    };
    (1..=HUGGINGFACE_BUCKET_RUN_NAME_MAX).contains(&run.len())
        && run != "."
        && run != ".."
        && run
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
}

/// Names the public bucket the Hugging Face public bucket target reads, as
/// `<namespace>/<name>`.
const HUGGINGFACE_PUBLIC_BUCKET: &str = "OVSTORAGE_HUGGINGFACE_PUBLIC_BUCKET";

/// The Hugging Face public bucket target, from the environment.
///
/// Only `Access::Default` resolves: a bucket keeps no versions, and there is
/// no second fixture for a hierarchical namespace.
fn huggingface_public_bucket_request(access: Access) -> Option<ConnectionParts> {
    huggingface_public_bucket_request_with(access, env)
}

/// The Hugging Face public bucket request as `lookup` answers for each
/// variable it reads, so which variables decide the request can be pinned
/// without touching the process environment.
///
/// The bucket name is the only variable read, and it alone makes the target
/// live. No token name is looked up and the credentials are always empty, so
/// the connection is anonymous whatever the shell holds. There is no run
/// prefix and no revision: the suite writes nothing here, and a bucket has no
/// commits to pin.
fn huggingface_public_bucket_request_with(
    access: Access,
    lookup: impl Fn(&str) -> Option<String>,
) -> Option<ConnectionParts> {
    if access != Access::Default {
        return None;
    }
    let bucket = lookup(HUGGINGFACE_PUBLIC_BUCKET)?;
    let mut config = HashMap::new();
    config.insert("repo_id".into(), ConfigValue::String(bucket));
    config.insert("repo_type".into(), ConfigValue::String("bucket".into()));
    // The row of this target owns read-only scenarios, which self-skip on a
    // write-capable root, so the pin is in the config and does not rest on
    // the connection being anonymous.
    config.insert("read_only".into(), ConfigValue::Bool(true));
    Some((
        Backend::HuggingfacePublicBucket.kind().to_string(),
        config,
        SecretBundle::default(),
    ))
}

/// The key prefix a target of `backend` puts its keys under: the run prefix
/// for the Hugging Face bucket target, nothing for every other backend.
///
/// The bucket target resolves only with a valid run prefix, so by the time a
/// connection of that backend exists the variable holds one.
fn key_prefix_for(backend: Backend) -> String {
    if backend != Backend::HuggingfaceBucket {
        return String::new();
    }
    env(HUGGINGFACE_BUCKET_RUN_PREFIX)
        .filter(|prefix| is_huggingface_bucket_run_prefix(prefix))
        .expect("a connected bucket target resolved with a valid run prefix")
}

// === skip + connect-failure registries ===

#[derive(Clone, Debug)]
struct ConnectFailure {
    backend: Backend,
    access: Access,
    origin: Origin,
    message: String,
}

impl ConnectFailure {
    fn line(&self) -> String {
        format!(
            "✗ CONNECT-FAILED [{}:{}:{}]: {}",
            self.backend.label(),
            self.access.label(),
            self.origin.label(),
            self.message
        )
    }
}

fn connect_failures() -> &'static Mutex<Vec<ConnectFailure>> {
    static FAILS: OnceLock<Mutex<Vec<ConnectFailure>>> = OnceLock::new();
    FAILS.get_or_init(|| Mutex::new(Vec::new()))
}

/// Record a visible skip. libtest has no "skipped" state, so a skipped scenario
/// still reports `ok`; this prints an unmistakable line so a green run can't
/// hide "tested nothing".
///
/// On a target under an enforced `COVERAGE_BASELINE` row this PANICS instead
/// of printing. Every skip in the suite funnels through here — capability
/// gates, missing targets, mid-scenario `Unsupported` — which makes this the
/// one place that can turn "a required backend quietly ran less" into a
/// failure, whatever the reason. It fails the individual case rather than the
/// run so the log names the scenario that vanished; libtest's ordering
/// guarantees do not matter, because the check rides on the skip itself.
///
/// A binding leg whose ABI genuinely cannot express a scenario must NOT route
/// that through here — see `⊘ ABI-LIMITED` in `tests/cpp.rs`, which states the
/// limitation without claiming the backend failed to provide it.
pub fn skip(backend: Backend, access: Access, scenario: &str, why: &str) {
    if let Some(origin) = preferred_origin(backend, access)
        && let Some(row) = baseline_for(backend, access, origin)
        && row.requires(scenario)
        && commit_history_exclusion(backend, scenario).is_none()
    {
        let guard = match origin {
            Origin::Live => REQUIRE_LIVE_BACKENDS,
            Origin::Local | Origin::Emulator => REQUIRE_HERMETIC_BACKENDS,
        };
        panic!(
            "coverage baseline: [{}:{}:{}] {scenario} is required to RUN on this target \
             ({guard} names it), but it skipped: {why}. Either the \
             backend/fixture regressed, or the scenario genuinely no longer applies and \
             COVERAGE_BASELINE in ovstorage-integration-tests/src/lib.rs has to say so.",
            backend.label(),
            access.label(),
            origin.label(),
        );
    }
    eprintln!(
        "⊘ SKIPPED [{}:{}] {scenario}: {why}",
        backend.label(),
        access.label()
    );
}

fn record_connect_failure(backend: Backend, access: Access, origin: Origin, message: String) {
    let failure = ConnectFailure {
        backend,
        access,
        origin,
        message,
    };
    eprintln!("{}", failure.line());
    connect_failures().lock().unwrap().push(failure);
}

/// Why this connection does not count as connected, or `None` if it does.
///
/// `add_connection` returning `Ok` is NOT proof the credentials were accepted.
/// The contract lets a producer accept the request, park the connection as
/// [`ovstorage::ConnectionAuthState::AwaitingAuth`] and answer `Ok` — that is the shape a
/// REJECTED credential takes when the backend expects an interactive or
/// broker-mediated re-auth to follow. Treating that as connected breaks both
/// guards at once: [`REQUIRE_LIVE_BACKENDS`] reports a target that cannot do
/// any I/O as present (so every one of its scenarios fails one-by-one with an
/// auth error instead of the run naming the credential once), and
/// [`FORBID_LIVE_BACKENDS`] reports a live backend that DID receive an ambient
/// credential as absent.
///
/// `Anonymous` is accepted deliberately, not by omission: it is what the
/// credential-free `file` backend reports, and "no principal was needed" is a
/// successfully established connection.
fn auth_state_rejection(state: &ovstorage::ConnectionAuthState) -> Option<String> {
    use ovstorage::ConnectionAuthState as State;
    match state {
        State::Authenticated { .. } | State::Anonymous => None,
        State::AwaitingAuth {
            reason,
            last_attempt,
        } => Some(format!(
            "connection parked as AwaitingAuth (reason: {reason:?}); the credentials were not \
             accepted{}",
            match last_attempt.as_ref().and_then(|a| a.error.as_ref()) {
                Some(e) => format!(": {}", e.message()),
                None => String::new(),
            },
        )),
        State::AuthFailed { error, attempts } => Some(format!(
            "authentication failed after {attempts} attempt(s): {}",
            error.message(),
        )),
    }
}

/// Parse one `backend` / `backend:access` selector from a guard's list.
fn parse_target_selector(var: &str, raw: &str) -> (Backend, Option<Access>) {
    let (backend, access) = raw
        .split_once(':')
        .map_or((raw, None), |(b, a)| (b, Some(a)));
    let backend = match backend {
        "file" => Backend::File,
        "azure" => Backend::Azure,
        "s3" => Backend::S3,
        "gcs" => Backend::Gcs,
        "huggingface" => Backend::Huggingface,
        "huggingface-write" => Backend::HuggingfaceWrite,
        "huggingface-bucket" => Backend::HuggingfaceBucket,
        "huggingface-public-bucket" => Backend::HuggingfacePublicBucket,
        other => panic!("{var}: unknown backend {other:?}"),
    };
    let access = match access {
        None => None,
        Some("default") => Some(Access::Default),
        Some("versioned") => Some(Access::Versioned),
        Some("hns") => Some(Access::Hns),
        Some(other) => panic!("{var}: unknown target access {other:?}"),
    };
    (backend, access)
}

fn selectors(var: &str) -> Vec<(Backend, Option<Access>)> {
    let Ok(raw) = std::env::var(var) else {
        return Vec::new();
    };
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|name| parse_target_selector(var, name))
        .collect()
}

fn selector_matches(
    selectors: &[(Backend, Option<Access>)],
    backend: Backend,
    access: Access,
) -> bool {
    selectors.iter().any(|(required_backend, required_access)| {
        *required_backend == backend && required_access.is_none_or(|want| want == access)
    })
}

fn preferred_origin_from(
    backend: Backend,
    access: Access,
    live: &[(Backend, Option<Access>)],
    hermetic: &[(Backend, Option<Access>)],
) -> Option<Origin> {
    let live = selector_matches(live, backend, access);
    let hermetic = selector_matches(hermetic, backend, access);
    assert!(
        !(live && hermetic),
        "{REQUIRE_LIVE_BACKENDS} and {REQUIRE_HERMETIC_BACKENDS} both require {}:{}; one scenario cannot validate two origins",
        backend.label(),
        access.label(),
    );
    if live {
        Some(Origin::Live)
    } else if hermetic {
        Some(if backend == Backend::File {
            Origin::Local
        } else {
            Origin::Emulator
        })
    } else {
        None
    }
}

fn preferred_origin(backend: Backend, access: Access) -> Option<Origin> {
    preferred_origin_from(
        backend,
        access,
        &selectors(REQUIRE_LIVE_BACKENDS),
        &selectors(REQUIRE_HERMETIC_BACKENDS),
    )
}

/// Fail app construction when [`REQUIRE_LIVE_BACKENDS`] names a live target
/// that did not connect. A backend-only requirement means its default target
/// must connect, and any attempted target for that backend must not have
/// failed. Checked once the connection table is known, rather than in an
/// end-of-suite test whose execution order libtest does not guarantee.
fn connection_gaps(
    available: &[(Backend, Access, Origin)],
    fails: &[ConnectFailure],
    required: &[(Backend, Option<Access>)],
    origin_for: impl Fn(Backend) -> Origin,
) -> (Vec<String>, Vec<String>) {
    let mut missing = Vec::new();
    let mut failed = Vec::new();
    for (backend, access) in required.iter().copied() {
        let origin = origin_for(backend);
        let required_access = access.unwrap_or(Access::Default);
        if !available.contains(&(backend, required_access, origin)) {
            missing.push(format!(
                "{}:{}:{}",
                backend.label(),
                required_access.label(),
                origin.label()
            ));
        }
        failed.extend(
            fails
                .iter()
                .filter(|f| {
                    f.backend == backend
                        && f.origin == origin
                        && access.is_none_or(|a| f.access == a)
                })
                .map(ConnectFailure::line),
        );
    }
    (missing, failed)
}

fn require_origin_connected(
    targets: &[Target],
    fails: &[ConnectFailure],
    var: &str,
    origin_for: impl Fn(Backend) -> Origin,
) {
    let available = targets
        .iter()
        .map(|target| (target.backend, target.access, target.origin))
        .collect::<Vec<_>>();
    let (missing, failed) = connection_gaps(&available, fails, &selectors(var), origin_for);
    assert!(
        missing.is_empty() && failed.is_empty(),
        "{var}: required target(s) not connected: {}; connect failures: {}",
        missing.join(", "),
        failed.join(" | "),
    );
}

fn require_connected(targets: &[Target]) {
    let fails = connect_failures().lock().unwrap().clone();
    require_origin_connected(targets, &fails, REQUIRE_LIVE_BACKENDS, |_| Origin::Live);
    require_origin_connected(targets, &fails, REQUIRE_HERMETIC_BACKENDS, |backend| {
        if backend == Backend::File {
            Origin::Local
        } else {
            Origin::Emulator
        }
    });
}

/// The inverse guard, and the reason a credential-free PR job can be trusted:
/// fail app construction when [`FORBID_LIVE_BACKENDS`] names a target that the
/// environment supplied a fixture AND credentials for.
///
/// "No cloud credentials are set" is not something a CI job can prove by
/// staying green — a leaked secret in the environment simply makes the run do
/// more, quietly. Asserting on what the environment resolved turns that into a
/// failure.
///
/// Checked on the RESOLVED requests rather than on the connections they would
/// have produced. Connecting first and rejecting afterwards would mean the
/// hermetic run had already authenticated to the very backend it is asserting
/// it never touches — [`resolve_request`] is pure env reads, so this is the
/// last point before any socket is opened. It also makes the guard independent
/// of whether the backend happened to be reachable: a resolved fixture plus a
/// resolved credential is the leak, whether or not the network answered.
fn forbid_resolved(requests: &[ResolvedRequest]) {
    let resolved = forbidden_resolved(requests, &selectors(FORBID_LIVE_BACKENDS));
    assert!(
        resolved.is_empty(),
        "{FORBID_LIVE_BACKENDS}: forbidden target(s) configured: {}. This run was supposed to \
         stay off the live services; the environment named a live fixture (and, where the \
         backend needs one, a credential) for them, so no connection was attempted.",
        resolved.join(", "),
    );
}

fn forbidden_resolved(
    requests: &[ResolvedRequest],
    forbidden: &[(Backend, Option<Access>)],
) -> Vec<String> {
    let mut resolved = Vec::new();
    for (backend, access) in forbidden.iter().copied() {
        resolved.extend(
            requests
                .iter()
                .filter(|request| {
                    request.origin == Origin::Live
                        && request.backend == backend
                        && access.is_none_or(|want| request.access == want)
                })
                .map(|request| {
                    format!(
                        "{}:{}:{}",
                        request.backend.label(),
                        request.access.label(),
                        request.origin.label()
                    )
                }),
        );
    }
    resolved
}

// === live-coverage baseline ===

/// One capability the baseline names, paired with the accessor that reads it,
/// so a violation can print the flag's own name rather than a position.
type CapabilityCheck = (&'static str, fn(&Capabilities) -> bool);

/// `capabilities![supports_write, supports_list]` → `&[CapabilityCheck]`.
///
/// A non-capturing closure coerces to a `fn` pointer in const position, so the
/// table stays a `const` — a reviewer reads field names, not accessor code.
macro_rules! capabilities {
    ($($flag:ident),* $(,)?) => {
        &[$((
            stringify!($flag),
            (|caps: &Capabilities| caps.$flag) as fn(&Capabilities) -> bool,
        )),*]
    };
}

/// What one live target is known to be able to do — the floor a run against it
/// has to clear.
///
/// ## Why a runtime-skip suite needs this
///
/// Every capability gate in `scenarios.rs` turns a missing flag into a PASSING
/// skip, and `REQUIRE_LIVE_BACKENDS` only asserts that a target connected. So
/// a backend that connects, authenticates and then advertises
/// `Capabilities::empty()` retires fifteen scenarios per target and the job
/// stays green: exactly the regression the live suite exists to catch, made
/// invisible by the mechanism that makes the suite portable.
///
/// This table is the explicit statement of what each fixture does today, so
/// "the coverage shrank" is a diff against a reviewable list instead of a
/// number nobody can check. It is enforced two ways:
///
/// - `require_baseline_capabilities` at app-construction time, so a wholesale
///   capability regression is reported once, up front, naming every lost flag.
/// - [`skip`], which PANICS instead of printing when a baselined scenario tries
///   to skip on a required target. That is the general net: it catches a skip
///   for any reason, including ones no capability flag predicts (an
///   `Unsupported` range read, an etag the backend stopped exposing).
///
/// ## Reading and editing a row
///
/// A row lists only what that fixture genuinely supports. `directory_ops` is
/// absent from every flat-store row and `check_access` from Azure's because
/// those are inapplicable, not missing — the point of enumerating scenarios
/// rather than counting them. `Access::Hns` has no row at all: that fixture is
/// optional (an ADLS Gen2 account most deployments do not have), so it is
/// governed by nothing but its own configuration.
///
/// When a scenario legitimately stops applying — a fixture is repointed, a
/// backend drops a feature on purpose — delete it from the row in the same
/// commit, and the deletion is the review conversation.
pub struct TargetBaseline {
    pub backend: Backend,
    pub access: Access,
    pub origin: Origin,
    /// Whether this row also owes the write-family floor,
    /// `CORE_OBJECT_SCENARIOS`, on top of its explicit `scenarios`.
    /// Versioned rows and read-only rows opt out: their whole floor is the
    /// explicit list.
    pub write_family: bool,
    /// Capabilities this fixture is known to advertise. Losing one is a
    /// failure even when no scenario has skipped yet.
    pub capabilities: &'static [CapabilityCheck],
    /// Scenarios that MUST execute against this target — no skips.
    pub scenarios: &'static [&'static str],
    /// Scenarios this target does not owe: the production backend advertises
    /// them but the pinned emulator does not implement them faithfully, or the
    /// backend refuses the verb by contract. Live rows keep this empty, with
    /// two exceptions, both on the Hub. A Hugging Face repository stores no
    /// user metadata and has no metadata patch, so its write row excludes the
    /// three scenarios that need either, as the file row does. A Storage
    /// Bucket excludes the same three and `conditional_write`, since its
    /// batch endpoint judges no precondition.
    pub excluded_scenarios: &'static [&'static str],
}

/// The write family: scenarios every `write_family` row runs. Named once
/// because the writable rows share it; the per-row lists then hold only what
/// makes that fixture different. Read-only rows opt out via
/// `write_family: false` and name their whole floor — the read-family
/// scenarios plus `error_path_not_found`, the one core scenario that applies
/// to a backend that cannot write — in `scenarios` directly.
const CORE_OBJECT_SCENARIOS: &[&str] = &[
    "write_stat_read",
    "write_creates_missing_ancestors",
    "delete",
    "list_prefix_delimiter",
    "list_recursive_and_streaming",
    "copy",
    "rename",
    "update_metadata",
    "attribution_round_trip",
    "message_annotation",
    "error_path_not_found",
    "range_read",
    "read_stream_and_materialize",
    "key_encoding",
    "conditional_write",
    "write_stream",
];

/// The floor for every target this suite knows how to configure.
///
/// Transcribed from runs against the named live or emulator fixture, so the
/// rows are what that fixture actually did rather than what a plugin's
/// `capabilities()` was read to promise.
const COVERAGE_BASELINE: &[TargetBaseline] = &[
    TargetBaseline {
        backend: Backend::File,
        access: Access::Default,
        origin: Origin::Local,
        write_family: true,
        capabilities: capabilities![
            supports_write,
            supports_write_stream,
            supports_delete,
            supports_list,
            supports_recursive_list,
            supports_create_directory,
            supports_delete_directory,
            supports_access_check,
            supports_no_overwrite_write,
            supports_if_match_write,
            // The local backend is the suite's only real-directory target when
            // no ADLS Gen2 account is configured, which is the usual case; if
            // this went false, `directory_ops` would run nowhere.
            has_real_directories,
        ],
        scenarios: &["check_access", "directory_ops"],
        // The file backend stores no user metadata: `update_metadata` answers
        // `Unsupported` by contract, and a write that carries a map is refused
        // the same way, so the two scenarios that write user metadata skip
        // here by design too.
        excluded_scenarios: &[
            "update_metadata",
            "attribution_round_trip",
            "message_annotation",
        ],
    },
    TargetBaseline {
        backend: Backend::Azure,
        access: Access::Default,
        origin: Origin::Live,
        write_family: true,
        capabilities: capabilities![
            supports_write,
            supports_write_stream,
            supports_write_redirect,
            supports_delete,
            supports_list,
            supports_recursive_list,
            supports_create_directory,
            supports_delete_directory,
            supports_native_metadata_patch,
            supports_no_overwrite_write,
            supports_if_match_write,
            supports_server_side_copy,
            // Load-bearing beyond the version scenarios: the cleanup guards
            // read this flag to decide whether a tracked address needs its
            // retained versions purged. Losing it turns every live run into a
            // permanent addition to the container.
            supports_version_listing,
        ],
        // `check_access` is absent because the Azure plugin advertises
        // supports_access_check=false; `directory_ops` because a flat container
        // has no real directories.
        scenarios: &["directory_marker_ops"],
        excluded_scenarios: &[],
    },
    TargetBaseline {
        backend: Backend::Azure,
        access: Access::Versioned,
        origin: Origin::Live,
        write_family: false,
        capabilities: capabilities![supports_write, supports_version_listing],
        scenarios: &["list_versions", "get_latest_version"],
        excluded_scenarios: &[],
    },
    TargetBaseline {
        backend: Backend::S3,
        access: Access::Default,
        origin: Origin::Live,
        write_family: true,
        capabilities: capabilities![
            supports_write,
            supports_write_stream,
            supports_write_redirect,
            supports_delete,
            supports_list,
            supports_recursive_list,
            supports_create_directory,
            supports_delete_directory,
            supports_access_check,
            // S3 has no metadata-patch API, so `update_metadata` reaches it
            // only through the rewrite emulation.
            supports_metadata_rewrite_emulation,
            supports_no_overwrite_write,
            supports_if_match_write,
            supports_server_side_copy,
            supports_version_listing,
        ],
        scenarios: &["check_access", "directory_marker_ops"],
        excluded_scenarios: &[],
    },
    TargetBaseline {
        backend: Backend::S3,
        access: Access::Versioned,
        origin: Origin::Live,
        write_family: false,
        capabilities: capabilities![supports_write, supports_version_listing],
        scenarios: &["list_versions", "get_latest_version"],
        excluded_scenarios: &[],
    },
    TargetBaseline {
        backend: Backend::Gcs,
        access: Access::Default,
        origin: Origin::Live,
        write_family: true,
        capabilities: capabilities![
            supports_write,
            supports_write_stream,
            supports_write_redirect,
            supports_delete,
            supports_list,
            supports_recursive_list,
            supports_create_directory,
            supports_delete_directory,
            supports_access_check,
            supports_native_metadata_patch,
            supports_no_overwrite_write,
            supports_if_match_write,
            supports_server_side_copy,
            supports_version_listing,
        ],
        scenarios: &["check_access", "directory_marker_ops"],
        excluded_scenarios: &[],
    },
    TargetBaseline {
        backend: Backend::Gcs,
        access: Access::Versioned,
        origin: Origin::Live,
        write_family: false,
        capabilities: capabilities![supports_write, supports_version_listing],
        scenarios: &["list_versions", "get_latest_version"],
        excluded_scenarios: &[],
    },
    TargetBaseline {
        backend: Backend::Huggingface,
        access: Access::Default,
        origin: Origin::Live,
        write_family: false,
        capabilities: capabilities![
            supports_list,
            supports_recursive_list,
            has_real_directories,
            supports_version_listing,
        ],
        // A read-only row opts out of the write-family floor, so its whole
        // floor is this list — including error_path_not_found, the one core
        // scenario that applies to a backend that cannot write.
        scenarios: &[
            "error_path_not_found",
            "read_only_list_stat_read",
            "read_only_range_read",
            "read_only_version_pinning",
        ],
        excluded_scenarios: &[],
    },
    TargetBaseline {
        backend: Backend::HuggingfaceWrite,
        access: Access::Default,
        origin: Origin::Live,
        write_family: true,
        capabilities: capabilities![
            supports_write,
            supports_write_stream,
            supports_delete,
            supports_list,
            supports_recursive_list,
            has_real_directories,
            // Not what decides cleanup here: every commit of the run branch is
            // a version of every path, so the guards leave reclaim to the
            // branch instead of purging by version.
            supports_version_listing,
            supports_no_overwrite_write,
            supports_if_match_write,
            supports_copy,
            supports_rename,
        ],
        // `check_access` is absent because the plugin advertises
        // supports_access_check=false; the directory scenarios because a
        // repository has real directories and no directory verbs.
        scenarios: &["hf_commit_message_lands"],
        // A repository write that carries user metadata is refused
        // `Unsupported`, and the plugin has neither a native metadata patch
        // nor a rewrite emulation. A message is the commit title here, which
        // `hf_commit_message_lands` covers in place of `message_annotation`.
        excluded_scenarios: &[
            "update_metadata",
            "attribution_round_trip",
            "message_annotation",
        ],
    },
    TargetBaseline {
        backend: Backend::HuggingfaceWrite,
        access: Access::Versioned,
        origin: Origin::Live,
        write_family: false,
        capabilities: capabilities![supports_write, supports_version_listing],
        scenarios: &["list_versions", "get_latest_version"],
        excluded_scenarios: &[],
    },
    TargetBaseline {
        backend: Backend::HuggingfaceBucket,
        access: Access::Default,
        origin: Origin::Live,
        write_family: true,
        capabilities: capabilities![
            supports_write,
            supports_write_stream,
            supports_delete,
            supports_list,
            supports_recursive_list,
            supports_copy,
            supports_server_side_copy,
            supports_rename,
            // No scenario watches. The flag is pinned because a bucket
            // advertises it only on a tokened connection, so losing it means
            // the target stopped being the one this row describes.
            supports_watch_directory,
        ],
        // `check_access` is absent because the plugin advertises
        // supports_access_check=false; the directory scenarios because a
        // bucket has neither real directories nor directory verbs; the
        // version scenarios because a bucket keeps no history.
        scenarios: &[],
        // A bucket write that carries user metadata is refused `Unsupported`,
        // a bucket batch has no slot for a message, and the plugin has
        // neither a native metadata patch nor a rewrite emulation. The batch
        // endpoint judges no precondition, so a conditional write is refused
        // before any request and neither conditional capability is raised.
        excluded_scenarios: &[
            "update_metadata",
            "attribution_round_trip",
            "message_annotation",
            "conditional_write",
        ],
    },
    TargetBaseline {
        backend: Backend::HuggingfacePublicBucket,
        access: Access::Default,
        origin: Origin::Live,
        write_family: false,
        // What an anonymous bucket root advertises besides reads. A bucket
        // has neither real directories nor a version listing.
        capabilities: capabilities![supports_list, supports_recursive_list],
        // The read family without `read_only_version_pinning`, which needs a
        // version listing and skips here.
        scenarios: &[
            "error_path_not_found",
            "read_only_list_stat_read",
            "read_only_range_read",
        ],
        excluded_scenarios: &[],
    },
    TargetBaseline {
        backend: Backend::Azure,
        access: Access::Default,
        origin: Origin::Emulator,
        write_family: true,
        capabilities: capabilities![
            supports_write,
            supports_write_stream,
            supports_write_redirect,
            supports_delete,
            supports_list,
            supports_recursive_list,
            supports_create_directory,
            supports_delete_directory,
            supports_native_metadata_patch,
            supports_no_overwrite_write,
            supports_if_match_write,
            supports_server_side_copy,
        ],
        scenarios: &["directory_marker_ops"],
        excluded_scenarios: &[],
    },
    TargetBaseline {
        backend: Backend::Gcs,
        access: Access::Default,
        origin: Origin::Emulator,
        write_family: true,
        capabilities: capabilities![
            supports_write,
            supports_write_stream,
            supports_write_redirect,
            supports_delete,
            supports_list,
            supports_recursive_list,
            supports_create_directory,
            supports_delete_directory,
            supports_native_metadata_patch,
            supports_no_overwrite_write,
            supports_if_match_write,
            supports_server_side_copy,
        ],
        scenarios: &[],
        // The pinned server exercises real JSON request composition,
        // pagination, redirects, reads/writes, copy/rename, range reads, and
        // streaming. It advertises these four production capabilities too,
        // but does not reproduce their service semantics faithfully.
        excluded_scenarios: &[
            "check_access",
            "conditional_write",
            "directory_marker_ops",
            "update_metadata",
        ],
    },
];

impl TargetBaseline {
    /// Whether `scenario` must run against this target. Rows in the write
    /// family also own [`CORE_OBJECT_SCENARIOS`]; versioned and read-only rows
    /// carry only their explicit scenarios.
    fn requires(&self, scenario: &str) -> bool {
        if self.excluded_scenarios.contains(&scenario) {
            return false;
        }
        if self.scenarios.contains(&scenario) {
            return true;
        }
        self.write_family && CORE_OBJECT_SCENARIOS.contains(&scenario)
    }
}

/// Why this target's pinned emulator cannot validate `scenario`.
///
/// The same baseline row decides both whether this skip is allowed and whether
/// it is taken, so the Rust, C++, and anti-vacuity paths cannot disagree.
pub fn scenario_exclusion(target: &Target, scenario: &str) -> Option<&'static str> {
    if let Some(why) = commit_history_exclusion(target.backend, scenario) {
        return Some(why);
    }
    let row = baseline_for(target.backend, target.access, target.origin)?;
    row.excluded_scenarios.contains(&scenario).then_some(
        "excluded by this target's coverage baseline: the pinned emulator does not implement the \
         production semantic faithfully, or the backend refuses the verb by contract",
    )
}

/// Why `scenario` does not run on `backend` in this run, when the run
/// declared the commit history of the Hugging Face write target unreadable.
///
/// [`scenario_exclusion`] takes the skip from here and [`skip`] takes the
/// permission for it from here, so the two cannot disagree.
fn commit_history_exclusion(backend: Backend, scenario: &str) -> Option<&'static str> {
    commit_history_exclusion_from(
        backend,
        scenario,
        env(HUGGINGFACE_WRITE_COMMIT_HISTORY).as_deref(),
    )
    .unwrap_or_else(|refusal| panic!("{refusal}"))
}

/// [`commit_history_exclusion`] from the declared value, with no environment
/// read. A value other than the one the variable accepts is an error: a
/// misspelt declaration must not read as "the history is readable" in a run
/// whose token cannot read it.
fn commit_history_exclusion_from(
    backend: Backend,
    scenario: &str,
    declared: Option<&str>,
) -> Result<Option<&'static str>, String> {
    let unreadable = match declared {
        None => false,
        Some(COMMIT_HISTORY_UNREADABLE) => true,
        Some(other) => {
            return Err(format!(
                "{HUGGINGFACE_WRITE_COMMIT_HISTORY}={other:?} is not a value this suite reads: \
                 leave it unset, or set it to {COMMIT_HISTORY_UNREADABLE:?} for a run whose \
                 token may not list the commits of the write target.",
            ));
        }
    };
    let excluded = unreadable
        && backend == Backend::HuggingfaceWrite
        && COMMIT_HISTORY_SCENARIOS.contains(&scenario);
    Ok(excluded.then_some(
        "OVSTORAGE_HUGGINGFACE_WRITE_COMMIT_HISTORY=unreadable: the token of this run may not \
         list the commits of the write target, and this scenario reads them",
    ))
}

/// Assert that a runner's actual macro invocation is exactly the scenario
/// floor expressed by [`CORE_OBJECT_SCENARIOS`] and [`COVERAGE_BASELINE`].
///
/// This takes the invocation list as data rather than comparing the baseline
/// to another hand-maintained copy. Both `tests/live.rs` and `tests/cpp.rs`
/// call it from tests emitted by their suite macros, so deleting a case from
/// either runner leaves the baseline naming a case that no test invokes and
/// fails in that runner's own binary.
#[doc(hidden)]
pub fn assert_scenario_contract(actual: &[&str]) {
    let actual_set: BTreeSet<&str> = actual.iter().copied().collect();
    assert_eq!(
        actual_set.len(),
        actual.len(),
        "scenario invocation contains duplicate names: {actual:?}"
    );

    let mut expected: BTreeSet<&str> = CORE_OBJECT_SCENARIOS.iter().copied().collect();
    for row in COVERAGE_BASELINE {
        expected.extend(row.scenarios.iter().copied());
    }
    assert_eq!(
        actual_set,
        expected,
        "runner scenario invocation must exactly match the coverage baseline; only invoked: \
         {:?}; only baselined: {:?}",
        actual_set.difference(&expected).collect::<Vec<_>>(),
        expected.difference(&actual_set).collect::<Vec<_>>(),
    );
}

fn baseline_for(
    backend: Backend,
    access: Access,
    origin: Origin,
) -> Option<&'static TargetBaseline> {
    COVERAGE_BASELINE
        .iter()
        .find(|row| row.backend == backend && row.access == access && row.origin == origin)
}

/// Whether [`REQUIRE_LIVE_BACKENDS`] puts this target under its baseline.
///
/// A bare `azure` selector covers every access of that backend, not just
/// `default`: "azure must be live" and "azure's versioned fixture quietly
/// stopped being named, so the version scenarios evaporated" are the same
/// failure to a reader of a green log. A deployment with no versioned fixture
/// says so by not requiring that backend at all, or by requiring the exact
/// target (`azure:default`).
fn baseline_enforced(backend: Backend, access: Access, origin: Origin) -> bool {
    preferred_origin(backend, access) == Some(origin)
}

/// Fail app construction when a required target stopped advertising a
/// capability its baseline row names.
///
/// Up front and aggregated, for the same reason [`require_connected`] is: one
/// failure listing every lost flag is diagnosable, fifteen scenario failures
/// saying "missing capability supports_write" are noise around a single cause.
fn require_baseline_capabilities(targets: &[Target]) {
    let mut lost = Vec::new();
    for target in targets {
        if !baseline_enforced(target.backend, target.access, target.origin) {
            continue;
        }
        let Some(row) = baseline_for(target.backend, target.access, target.origin) else {
            continue;
        };
        for (name, advertised) in row.capabilities {
            if !advertised(&target.caps) {
                lost.push(format!(
                    "{}:{}:{} no longer advertises {name}",
                    target.backend.label(),
                    target.access.label(),
                    target.origin.label(),
                ));
            }
        }
    }
    assert!(
        lost.is_empty(),
        "coverage baseline: {}. Every scenario gated on those flags would have skipped while the \
         run stayed green. Fix the backend/fixture, or edit COVERAGE_BASELINE in \
         ovstorage-integration-tests/src/lib.rs and say why in the commit.",
        lost.join("; "),
    );
}

// === panic-safe cleanup ===

/// How thoroughly a tracked address has to be reclaimed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Reclaim {
    /// One unpinned delete. Correct for a root that keeps no history.
    Current,
    /// Every version the root retained, not just the current one.
    ///
    /// This is not a refinement, it is the difference between a bounded fixture
    /// and an unbounded one. On a version-enabled Azure container an unpinned
    /// delete removes the CURRENT blob and retains every version of it, while
    /// each write, server-side copy and metadata patch mints another. A suite
    /// that only deletes the current blob therefore leaves permanent residue on
    /// every run, and the container grows for as long as CI runs — which is
    /// what the default Azure target does today, because it is pointed at the
    /// same version-enabled container as the versioned one.
    AllVersions,
    /// Nothing, because the root is a branch that exists for this run alone
    /// and is deleted after it.
    ///
    /// On a Hugging Face repository every delete is a commit, the version
    /// listing of any path is the whole history of the branch, and a pinned
    /// address cannot be deleted at all. A per-object delete would therefore
    /// add commits without reclaiming anything the branch's own deletion does
    /// not, and a purge by version would fail once per commit per key.
    WithBranch,
    /// Nothing, because the root has no directory object. Only a directory
    /// mode: [`Reclaim::for_backend`] never returns it.
    ///
    /// A flat root with no directory verb cannot have created a marker
    /// through this suite, and a prefix there is gone when its objects are.
    NoMarker,
}

impl Reclaim {
    /// The mode for objects on a root of `backend` advertising `caps`.
    ///
    /// Objects on a root that can enumerate versions have to be purged by
    /// version, whether or not the *scenario* was about versioning: the
    /// retention is a property of the container, not of the test. The Hugging
    /// Face write target is decided by the backend and not by its
    /// capabilities, since its version listing is the branch history.
    fn for_backend(backend: Backend, caps: &Capabilities) -> Self {
        if backend == Backend::HuggingfaceWrite {
            Self::WithBranch
        } else if caps.supports_version_listing {
            Self::AllVersions
        } else {
            Self::Current
        }
    }

    fn for_target(target: &Target) -> Self {
        Self::for_backend(target.backend, &target.caps)
    }
}

/// Whether nothing on `target` is reclaimed object by object, because the
/// branch it writes to is deleted as a whole after the run. A caller that
/// would list a prefix only to reclaim its entries can skip the listing.
pub fn reclaim_is_left_to_the_branch(target: &Target) -> bool {
    Reclaim::for_target(target) == Reclaim::WithBranch
}

/// Best-effort reclaim of one address, including versions a version-enabled
/// root retained. Public because the C++ leg sweeps its own driver's residue.
///
/// Never panics and never fails a test — a cleanup that can fail a run is worse
/// than none, because it converts fixture flakiness into red builds. But a
/// silent net that stopped working is exactly how a fixture starts growing
/// without bound, so anything it could not reclaim goes to stderr.
pub async fn reclaim_object(target: &Target, address: Url) {
    reclaim(&target.stack, address, Reclaim::for_target(target)).await
}

/// The directory counterpart of [`reclaim_object`]: `delete_directory`, plus
/// the marker object's version history where the root keeps one.
pub async fn reclaim_directory(target: &Target, dir: Url) {
    reclaim_dir(&target.stack, dir, marker_reclaim(target)).await
}

/// How a root's directory MARKER has to be reclaimed.
///
/// A real-directory root (file, ADLS Gen2 HNS) backs a directory with an inode:
/// `delete_directory` is the whole reclaim and there is no version history. A
/// flat store backs it with an empty marker BLOB that versions like any other
/// object, so on a version-enabled container `delete_directory` alone leaves
/// one retained version behind per run. A root whose objects are left to the
/// run branch leaves its directories there too. A flat root with no
/// `delete_directory` has no marker at all, with or without a version
/// history: nothing the suite did could have created one.
fn marker_reclaim(target: &Target) -> Reclaim {
    marker_reclaim_for(target.backend, &target.caps)
}

fn marker_reclaim_for(backend: Backend, caps: &Capabilities) -> Reclaim {
    match Reclaim::for_backend(backend, caps) {
        Reclaim::WithBranch => Reclaim::WithBranch,
        _ if caps.has_real_directories => Reclaim::Current,
        _ if !caps.supports_delete_directory => Reclaim::NoMarker,
        objects => objects,
    }
}

async fn reclaim_dir(stack: &Arc<Stack>, dir: Url, marker: Reclaim) {
    if matches!(marker, Reclaim::WithBranch | Reclaim::NoMarker) {
        return;
    }
    let marker_address = directory_marker_address(&dir);
    let deleted = stack
        .delete_directory(dir.clone(), DeleteDirectoryOptions, None)
        .await;
    report_cleanup(deleted, &dir, "delete_directory");
    if marker == Reclaim::AllVersions {
        // `delete_directory` removed the marker object itself; this reclaims
        // the versions it left.
        reclaim(stack, marker_address, Reclaim::AllVersions).await;
    }
}

async fn reclaim(stack: &Arc<Stack>, address: Url, mode: Reclaim) {
    if matches!(mode, Reclaim::WithBranch | Reclaim::NoMarker) {
        return;
    }
    if mode == Reclaim::Current {
        report_cleanup(
            stack
                .delete(address.clone(), DeleteOptions::default(), None)
                .await,
            &address,
            "delete",
        );
        return;
    }

    // Pass 1: delete every version the service will name. On S3 and GCS this is
    // the whole job — any version, including the live one, can be deleted by
    // id, and going through the unpinned address instead would only add a
    // delete marker (S3) to the history we are trying to remove.
    let first = sweep_versions(stack, &address).await;
    if first.listed > 0 && first.failures.is_empty() {
        return;
    }

    // Two ways to arrive here, both needing the unpinned delete:
    //
    // - Nothing was listed: the root advertises version listing but this
    //   fixture does not retain versions (all three cloud plugins advertise the
    //   flag unconditionally, so the unversioned S3 bucket lands here), or the
    //   object never existed. A plain delete is the right and only reclaim.
    // - A pinned delete was refused: Azure answers 403
    //   `OperationNotAllowedOnRootBlob` for the CURRENT version, which cannot be
    //   deleted by id at all. Removing the root blob demotes it to an ordinary
    //   version, which pass 2 then deletes. Verified against the live fixture.
    report_cleanup(
        stack
            .delete(address.clone(), DeleteOptions::default(), None)
            .await,
        &address,
        "delete",
    );
    if first.listed > 0 {
        for (address, message) in sweep_versions(stack, &address).await.failures {
            eprintln!("⚠ CLEANUP-FAILED delete {address}: {message}");
        }
    }
}

/// What one version-listing pass found and could not remove.
#[derive(Default)]
struct VersionSweep {
    listed: usize,
    failures: Vec<(Url, String)>,
}

/// Upper bound on the version-listing pages one sweep will walk.
///
/// The walk normally ends on the service's own exhausted continuation token;
/// this only bites if a backend keeps handing one back (or hands back the same
/// one forever). That has to be bounded rather than trusted, because the sweep
/// runs from a `Drop` guard on a cleanup thread: an unbounded loop there does
/// not fail a test, it hangs the process after the suite has otherwise
/// finished. The bound is far above anything this suite can mint — the busiest
/// scenario writes a handful of versions to one key, and a page is typically
/// hundreds — so reaching it means the streaming contract is broken, and it
/// says so instead of exiting quietly.
const MAX_VERSION_ENTRIES: usize = 100_000;

/// Delete every version-pinned address the root lists for `address`.
///
/// Drains the WHOLE stream. The backend follows its own continuation inside
/// `list_versions`, so stopping early silently leaves the tail of a long-lived
/// key's versions in the fixture — the same unbounded growth
/// [`Reclaim::AllVersions`] exists to prevent, just further out.
///
/// Failures are returned rather than printed: the first pass is EXPECTED to
/// fail on Azure's current version, and reporting that would train readers to
/// ignore the line that matters.
async fn sweep_versions(stack: &Arc<Stack>, address: &Url) -> VersionSweep {
    let mut sweep = VersionSweep::default();
    let listing = async {
        let stream = ovstorage::Layer::list_versions(
            stack.as_ref(),
            Request::new(ListVersionsRequest {
                address: address.clone(),
                options: ListVersionsOptions::default(),
            }),
            None,
        )
        .await?;
        ovstorage::collect_list_stream(stream, MAX_VERSION_ENTRIES).await
    }
    .await;
    let listing = match listing {
        Ok(listing) => listing,
        Err(e) => {
            if e.code() != ErrorCode::NotFound {
                eprintln!("⚠ CLEANUP-FAILED list_versions {address}: {}", e.message());
            }
            return sweep;
        }
    };
    for version in listing.items.into_iter().filter(|v| v.version.is_some()) {
        sweep.listed += 1;
        if let Err(e) = stack
            .delete(version.address.clone(), DeleteOptions::default(), None)
            .await
            && e.code() != ErrorCode::NotFound
        {
            sweep
                .failures
                .push((version.address, e.message().to_string()));
        }
    }
    if listing.truncated {
        eprintln!(
            "⚠ CLEANUP-FAILED list_versions {address}: stopped after {MAX_VERSION_ENTRIES} \
             versions with the stream still open; retained versions were left behind"
        );
    }
    sweep
}

/// A cleanup delete that failed for a reason other than "already gone".
fn report_cleanup(result: ovstorage::Result<()>, address: &Url, op: &str) {
    if let Err(e) = result
        && e.code() != ErrorCode::NotFound
    {
        eprintln!("⚠ CLEANUP-FAILED {op} {address}: {}", e.message());
    }
}

/// Run `body` on the shared runtime from a `Drop` impl.
///
/// A fresh thread, because `block_on` inside a runtime context panics and every
/// guard here drops on a test thread that is already inside one.
fn cleanup_blocking<F>(body: F)
where
    F: FnOnce(tokio::runtime::Handle) + Send + 'static,
{
    let handle = runtime().handle().clone();
    let _ = std::thread::spawn(move || body(handle)).join();
}

/// RAII guard that best-effort reclaims tracked addresses on drop, so a
/// scenario that panics mid-run doesn't leak objects — including the versions a
/// version-enabled root kept behind each one.
pub struct TempKeys {
    stack: Arc<Stack>,
    reclaim: Reclaim,
    keys: Vec<Url>,
}

impl TempKeys {
    pub fn new(target: &Target) -> Self {
        Self {
            stack: target.stack.clone(),
            reclaim: Reclaim::for_target(target),
            keys: Vec::new(),
        }
    }

    /// Track an address for best-effort cleanup on drop.
    pub fn track(&mut self, addr: Url) {
        self.keys.push(addr);
    }
}

impl Drop for TempKeys {
    fn drop(&mut self) {
        if self.keys.is_empty() || self.reclaim == Reclaim::WithBranch {
            return;
        }
        let stack = self.stack.clone();
        let mode = self.reclaim;
        let keys = std::mem::take(&mut self.keys);
        cleanup_blocking(move |handle| {
            handle.block_on(async move {
                for key in keys {
                    reclaim(&stack, key, mode).await;
                }
            });
        });
    }
}

/// RAII guard that best-effort reclaims tracked directories on drop.
pub struct TempDirs {
    stack: Arc<Stack>,
    marker_reclaim: Reclaim,
    dirs: Vec<Url>,
}

impl TempDirs {
    pub fn new(target: &Target) -> Self {
        Self {
            stack: target.stack.clone(),
            marker_reclaim: marker_reclaim(target),
            dirs: Vec::new(),
        }
    }

    pub fn track(&mut self, addr: Url) {
        self.dirs.push(addr);
    }
}

impl Drop for TempDirs {
    fn drop(&mut self) {
        if self.dirs.is_empty()
            || matches!(self.marker_reclaim, Reclaim::WithBranch | Reclaim::NoMarker)
        {
            return;
        }
        let stack = self.stack.clone();
        let marker = self.marker_reclaim;
        let dirs = std::mem::take(&mut self.dirs);
        cleanup_blocking(move |handle| {
            handle.block_on(async move {
                for dir in dirs {
                    reclaim_dir(&stack, dir, marker).await;
                }
            });
        });
    }
}

/// The blob a flat store backs `dir` with: the key plus a trailing `/`.
///
/// Addressed explicitly because version listing is per-object and matches the
/// key exactly — asking for versions of `…/adir` finds nothing, because the
/// marker is named `…/adir/`.
fn directory_marker_address(dir: &Url) -> Url {
    if dir.as_str().ends_with('/') {
        return dir.clone();
    }
    Url::parse(&format!("{dir}/")).unwrap_or_else(|_| dir.clone())
}

/// RAII cleanup for the version scenarios: the pins they read, plus every
/// version behind each tracked base key.
pub struct VersionedTempKeys {
    stack: Arc<Stack>,
    reclaim: Reclaim,
    bases: Vec<Url>,
    pinned: Vec<Url>,
}

impl VersionedTempKeys {
    pub fn new(target: &Target) -> Self {
        Self {
            stack: target.stack.clone(),
            // A versioned fixture is purged by version whatever its
            // capabilities say; only a root left to its run branch differs.
            reclaim: match Reclaim::for_target(target) {
                Reclaim::WithBranch => Reclaim::WithBranch,
                _ => Reclaim::AllVersions,
            },
            bases: Vec::new(),
            pinned: Vec::new(),
        }
    }

    pub fn track_base(&mut self, addr: Url) {
        self.bases.push(addr);
    }

    pub fn track_pinned(&mut self, addr: Url) {
        self.pinned.push(addr);
    }
}

impl Drop for VersionedTempKeys {
    fn drop(&mut self) {
        if (self.bases.is_empty() && self.pinned.is_empty()) || self.reclaim == Reclaim::WithBranch
        {
            return;
        }
        let stack = self.stack.clone();
        let mode = self.reclaim;
        let bases = std::mem::take(&mut self.bases);
        let pinned = std::mem::take(&mut self.pinned);
        cleanup_blocking(move |handle| {
            handle.block_on(async move {
                // Pins first: a pinned address may belong to a base this guard
                // never saw. `reclaim` then finishes the base, which on Azure
                // is the only way to remove the current version at all.
                for address in pinned {
                    let _ = stack.delete(address, DeleteOptions::default(), None).await;
                }
                for base in bases {
                    reclaim(&stack, base, mode).await;
                }
            });
        });
    }
}

// === misc helpers ===

fn nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// A value drawn at random once per process. It separates this process's
/// keys and payload bytes from those of every other process writing to the
/// same target, including one that reuses this process id.
fn process_salt() -> u64 {
    static SALT: OnceLock<u64> = OnceLock::new();
    *SALT.get_or_init(|| {
        use std::hash::{BuildHasher, Hasher};
        // `RandomState` is keyed from the operating system's random source.
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u32(std::process::id());
        hasher.write_u128(nanos());
        hasher.finish()
    })
}

/// The next value of the process-wide payload counter.
fn next_payload_counter() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

fn splitmix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Per-run unique key prefix so parallel cases / prior runs never collide.
/// The process salt keeps two processes apart even when their process id and
/// clock reading coincide.
pub fn unique_prefix(scenario: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!(
        "ovstorage-it/{scenario}/{}-{}-{n}-{:016x}/",
        std::process::id(),
        nanos(),
        process_salt(),
    )
}

/// 32 lowercase hex digits no other call returns, in this process or another:
/// the process salt followed by a process-wide counter.
pub fn unique_token() -> String {
    format!("{:016x}{:016x}", process_salt(), next_payload_counter())
}

/// `literal` followed by `" #"` and a [`unique_token`], so the body is 34
/// bytes longer than the literal and no other write carries the same bytes.
///
/// Every body a scenario writes goes through this or [`seeded_bytes`]. A
/// content-addressed backend stores one copy of identical bytes for all
/// writers, so a delete by one writer can withdraw content another writer is
/// in the middle of committing. Bytes unique to each write share nothing.
pub fn unique_payload(literal: &[u8]) -> Vec<u8> {
    let token = unique_token();
    let mut body = Vec::with_capacity(literal.len() + 2 + token.len());
    body.extend_from_slice(literal);
    body.extend_from_slice(b" #");
    body.extend_from_slice(token.as_bytes());
    body
}

/// A seed for [`seeded_bytes`] no other call returns, mixed from the process
/// salt and the process-wide counter.
pub fn payload_seed() -> u64 {
    splitmix64(process_salt() ^ next_payload_counter())
}

/// `len` bytes of the pseudo-random sequence `seed` names, starting at
/// absolute byte `offset`. The sequence is the SplitMix64 output stream
/// written as little-endian words, so a caller can produce it chunk by chunk
/// and a reader can regenerate the whole of it from the seed to compare.
/// Two seeds name two different whole bodies. Stretches of two sequences
/// can coincide at different offsets, so only the whole body is unique.
pub fn seeded_bytes(seed: u64, offset: u64, len: usize) -> Vec<u8> {
    const GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(len);
    let mut word = offset / 8;
    let mut skip = (offset % 8) as usize;
    while out.len() < len {
        let value = splitmix64(seed.wrapping_add(word.wrapping_add(1).wrapping_mul(GAMMA)));
        let bytes = value.to_le_bytes();
        let take = (8 - skip).min(len - out.len());
        out.extend_from_slice(&bytes[skip..skip + take]);
        skip = 0;
        word += 1;
    }
    out
}

/// Install a `tracing` subscriber once so plugin events are visible under
/// `--nocapture` (filtered by `RUST_LOG`, defaulting to `warn`).
pub fn init_test_tracing() {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        use tracing_subscriber::EnvFilter;
        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_test_writer()
            .try_init();
    });
}

/// The lock that keeps one backend's scenarios from overlapping, or `None`
/// for a backend whose scenarios may run in parallel.
///
/// Only the Hugging Face write target needs it. All of its scenarios in one
/// test binary share one connection and so one branch. Every delete, guarded
/// write, copy and rename there names the branch head as its parent commit
/// and gives up with `Conflict` once the head has moved a few times, and the
/// version scenarios compare a file's last-touching commit with the branch
/// head, which holds only while no other commit lands. libtest runs cases on
/// parallel threads, so each case of this backend holds the lock from before
/// its scenario starts until its cleanup guards have dropped.
///
/// A poisoned lock is taken anyway: a scenario that panicked has already
/// failed its own case, and the next one must still run alone.
pub fn serial_guard(backend: Backend) -> Option<MutexGuard<'static, ()>> {
    static RUN_BRANCH: Mutex<()> = Mutex::new(());
    (backend == Backend::HuggingfaceWrite)
        .then(|| RUN_BRANCH.lock().unwrap_or_else(PoisonError::into_inner))
}

/// Expand the shared scenario contract into one `#[test]` per
/// `(backend, scenario)`. Every case runs under `cargo test`; an unconfigured
/// backend's cases skip at runtime (see [`skip`]). Each scenario is
/// `async fn(&AppState, Backend)` and picks/gates its own target.
#[macro_export]
macro_rules! app_suite {
    (backends: [$($backend:ident),* $(,)?], scenarios: $scenarios:tt $(,)?) => {
        $( $crate::app_suite!(@backend $backend, $scenarios); )*
        $crate::app_suite!(@contract_test $scenarios);
    };
    (@backend $backend:ident, [$($scenario:ident),* $(,)?]) => {
        #[allow(non_snake_case)]
        mod $backend {
            $(
                #[test]
                fn $scenario() {
                    let _serial = $crate::serial_guard($crate::Backend::$backend);
                    $crate::block_on(async {
                        let app = $crate::app().await;
                        $crate::scenarios::$scenario(app, $crate::Backend::$backend).await;
                    });
                }
            )*
        }
    };
    (@contract_test [$($scenario:ident),* $(,)?]) => {
        #[test]
        fn scenario_invocation_matches_coverage_baseline() {
            $crate::assert_scenario_contract(&[$(stringify!($scenario)),*]);
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use ovstorage::{
        AddressVisibility, AuthAttempt, AuthReason, ConnectionAuthState, ConnectionId,
        ConnectionSource, Error, RangeReadStrategy, RootInfo, RouteSource,
    };

    #[test]
    fn unique_payloads_are_pairwise_distinct_and_keep_the_literal() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..10_000 {
            let body = unique_payload(b"x");
            assert_eq!(body.len(), 1 + 34, "the suffix is 34 bytes");
            assert!(body.starts_with(b"x #"), "the literal leads the body");
            assert!(
                body[3..]
                    .iter()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)),
                "the token is lowercase hex",
            );
            assert!(seen.insert(body), "a payload repeated");
        }
        assert_eq!(unique_payload(b"").len(), 34);
        assert_ne!(payload_seed(), payload_seed());
    }

    #[test]
    fn seeded_bytes_depend_only_on_the_seed_and_the_absolute_offset() {
        let n = (1usize << 16) + 5;
        let whole = seeded_bytes(42, 0, 2 * n);
        assert_eq!(whole.len(), 2 * n);
        assert_eq!(whole, seeded_bytes(42, 0, 2 * n), "same seed, same bytes");
        let mut joined = seeded_bytes(42, 0, n);
        joined.extend(seeded_bytes(42, n as u64, n));
        assert!(
            whole == joined,
            "a split at an unaligned offset changes nothing"
        );
        // A chunk that starts and ends inside a word.
        assert_eq!(seeded_bytes(42, 3, 2), whole[3..5]);
        assert_eq!(seeded_bytes(42, 13, 20), whole[13..33]);
        assert!(seeded_bytes(42, 9, 0).is_empty());
    }

    #[test]
    fn two_seeds_share_no_window_of_their_bytes() {
        let window = 64 << 10;
        let a = seeded_bytes(1, 0, 1 << 20);
        let b = seeded_bytes(2, 0, 1 << 20);
        for (i, (x, y)) in a.chunks(window).zip(b.chunks(window)).enumerate() {
            assert!(x != y, "window {i} is the same under both seeds");
        }
        // Nor does one body repeat itself window to window.
        let distinct: std::collections::HashSet<&[u8]> = a.chunks(window).collect();
        assert_eq!(distinct.len(), (1 << 20) / window);
    }

    #[test]
    fn unique_prefixes_differ_and_end_in_the_process_salt() {
        let first = unique_prefix("case");
        let second = unique_prefix("case");
        assert_ne!(first, second);
        let salt = format!("{:016x}", process_salt());
        for prefix in [&first, &second] {
            assert!(prefix.starts_with("ovstorage-it/case/"), "{prefix}");
            assert!(prefix.ends_with(&format!("-{salt}/")), "{prefix}");
        }
        assert!(unique_token().starts_with(&salt));
    }

    #[test]
    fn gcs_read_shape_distinguishes_signed_and_keyless_credentials() {
        assert_eq!(
            gcs_read_shape_from_credentials(r#"{"type":"service_account"}"#),
            "service-account key: V4-signed redirect with signed x-goog-if-generation-match",
        );
        for kind in [
            "authorized_user",
            "external_account",
            "impersonated_service_account",
        ] {
            let credentials = serde_json::json!({ "type": kind }).to_string();
            assert_eq!(
                gcs_read_shape_from_credentials(&credentials),
                format!(
                    "keyless {kind}: bearer alt=media JSON read (not evidence for the signed/public paths)"
                ),
            );
        }
    }

    #[test]
    fn gcs_read_shape_is_unknown_without_a_readable_credential_type() {
        for credentials in ["", "not json", "{}", r#"{"type":null}"#, r#"{"type":42}"#] {
            assert_eq!(gcs_read_shape_from_credentials(credentials), "unknown");
        }
    }

    fn authenticated_connection(id: &str, current_addresses: Vec<Url>) -> Connection {
        Connection {
            id: ConnectionId(id.into()),
            backend_kind: "test-cloud".into(),
            display_name: "test connection".into(),
            source: ConnectionSource::Runtime { persisted: false },
            capabilities: Capabilities::empty(),
            current_addresses,
            auth_state: ConnectionAuthState::Authenticated {
                last_authenticated_at: SystemTime::now(),
                expires_at: None,
            },
            last_probed: None,
            user_metadata: Default::default(),
            owning_target: None,
            access_mode: None,
            visible: None,
            realm: None,
        }
    }

    #[test]
    fn content_cache_env_is_inert_without_a_url() {
        assert!(content_cache_config_from(None, Some("false".into())).is_empty());

        let config = integration_stack_config(vec!["file".into()], &HashMap::new());
        assert!(config.content_cache.is_none());
        assert_eq!(
            config.layers["redirect_follower"].config,
            HashMap::from([(
                PARALLEL_READ_PART_BYTES_KEY.into(),
                toml::Value::Integer(LIVE_PARALLEL_PART_BYTES)
            )])
        );
    }

    #[test]
    fn content_cache_env_configures_the_host_table() {
        let defaults = content_cache_config_from(Some("https://cache.example:8443".into()), None);
        let config = integration_stack_config(vec!["s3".into()], &defaults);
        assert_eq!(
            config.content_cache,
            Some(ContentCacheTable {
                url: "https://cache.example:8443".into(),
                tls_verify: true
            })
        );
        assert!(
            config.layers.values().all(|layer| {
                !layer.config.contains_key(URL_KEY) && !layer.config.contains_key(TLS_VERIFY_KEY)
            }),
            "only the host may stamp flat cache keys"
        );
    }

    #[test]
    fn content_cache_env_accepts_disabled_proxy_tls_verification() {
        let config = content_cache_config_from(
            Some("http://cache.example:8080".into()),
            Some("false".into()),
        );
        assert_eq!(config.get(TLS_VERIFY_KEY), Some(&ConfigValue::Bool(false)));
    }

    fn routed_root(id: &str, root: &str, owning_target: &str) -> RootInfo {
        let connection_id = ConnectionId(id.into());
        RootInfo {
            services: Vec::new(),
            services_refreshed_at_unix_nanos: 0,
            reads_in_place: false,
            case_insensitive: false,
            root: Url::parse(root).expect("test root parses"),
            display_name: None,
            layer_kind: ROUTER_KIND.into(),
            connection_id: Some(connection_id.clone()),
            owning_target: Some(owning_target.into()),
            capabilities: Capabilities::empty(),
            range_read_strategy: RangeReadStrategy::default(),
            source: RouteSource::ConnectionContributed { connection_id },
            visible: true,
            visibility: AddressVisibility::Visible,
            alias_state: None,
            icon: None,
            user_metadata: Default::default(),
        }
    }

    #[test]
    fn target_route_uses_the_connections_current_address() {
        let expected = Url::parse("test://current/").unwrap();
        let connection = authenticated_connection("current-id", vec![expected.clone()]);

        let (root, owning_target) = target_route(&connection, Ok(&[])).expect("current address");

        assert_eq!(root, expected);
        assert_eq!(owning_target, None);
    }

    #[test]
    fn target_route_falls_back_to_the_router_row_for_the_connection_id() {
        let connection = authenticated_connection("wanted-id", Vec::new());
        let roots = [
            routed_root("other-id", "test://other/", "other_backend"),
            routed_root("wanted-id", "test://wanted/", "wanted_backend"),
        ];

        let (root, owning_target) =
            target_route(&connection, Ok(&roots)).expect("matching router row");

        assert_eq!(root, Url::parse("test://wanted/").unwrap());
        assert_eq!(owning_target.as_deref(), Some("wanted_backend"));
    }

    #[test]
    fn target_route_explains_a_successful_connection_without_any_route() {
        let connection = authenticated_connection("orphaned-id", Vec::new());

        let error = target_route(&connection, Ok(&[])).expect_err("missing route is a failure");

        assert!(error.contains("orphaned-id"), "{error}");
        assert!(error.contains("no current address"), "{error}");
        assert!(error.contains("no routing row"), "{error}");
        assert!(error.contains("backend publishes its root"), "{error}");
        assert!(error.contains("router forwards that row"), "{error}");
    }

    #[test]
    fn target_route_needs_root_table_success_only_for_the_fallback() {
        let expected = Url::parse("test://current/").unwrap();
        let with_current = authenticated_connection("current-id", vec![expected.clone()]);
        let without_current = authenticated_connection("fallback-id", Vec::new());

        let (root, owning_target) = target_route(
            &with_current,
            Err("list_address_roots failed: router unavailable"),
        )
        .expect("a current address remains usable");
        assert_eq!(root, expected);
        assert_eq!(owning_target, None);

        let error = target_route(
            &without_current,
            Err("list_address_roots failed: router unavailable"),
        )
        .expect_err("fallback needs the root table");
        assert_eq!(error, "list_address_roots failed: router unavailable");
    }

    /// The states this suite is willing to call "connected".
    ///
    /// Pinned here because the live path cannot produce the interesting one on
    /// demand: a rejected credential surfaces as `AwaitingAuth` only when the
    /// backend expects an interactive or broker-mediated re-auth to follow, and
    /// no fixture in CI is configured that way. Without this test the branch
    /// that stops a parked connection from counting as a live target would be
    /// exercised by nothing.
    #[test]
    fn only_authenticated_or_anonymous_counts_as_connected() {
        assert!(
            auth_state_rejection(&ConnectionAuthState::Authenticated {
                last_authenticated_at: SystemTime::now(),
                expires_at: None,
            })
            .is_none()
        );
        // The credential-free file backend.
        assert!(auth_state_rejection(&ConnectionAuthState::Anonymous).is_none());

        let parked = auth_state_rejection(&ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::CredentialsRotated,
            last_attempt: Some(AuthAttempt {
                at: SystemTime::now(),
                error: Some(Error::new(ErrorCode::PermissionDenied, "403 from the STS")),
            }),
        })
        .expect("AwaitingAuth is not a connected target");
        assert!(parked.contains("CredentialsRotated"), "{parked}");
        assert!(parked.contains("403 from the STS"), "{parked}");

        let failed = auth_state_rejection(&ConnectionAuthState::AuthFailed {
            error: Error::new(ErrorCode::PermissionDenied, "bad account key"),
            attempts: 3,
        })
        .expect("AuthFailed is not a connected target");
        assert!(failed.contains("bad account key"), "{failed}");
    }

    /// A version row must not drag in the core object scenarios: the versioned
    /// fixtures are addressed only by the two version scenarios.
    #[test]
    fn version_rows_require_only_version_scenarios() {
        let row =
            baseline_for(Backend::S3, Access::Versioned, Origin::Live).expect("s3:versioned row");
        assert!(row.requires("list_versions"));
        assert!(row.requires("get_latest_version"));
        assert!(!row.requires("write_stat_read"));

        let flat =
            baseline_for(Backend::S3, Access::Default, Origin::Live).expect("s3:default row");
        assert!(flat.requires("write_stat_read"));
        assert!(flat.requires("check_access"));
        // Inapplicable, not missing: a flat bucket has no real directories.
        assert!(!flat.requires("directory_ops"));
        assert!(!flat.requires("list_versions"));

        // The Hugging Face write target's versioned access is an alias of its
        // default connection, and its row is still the two version scenarios.
        let hub = baseline_for(Backend::HuggingfaceWrite, Access::Versioned, Origin::Live)
            .expect("huggingface-write:versioned row");
        assert!(!hub.write_family);
        assert!(hub.requires("list_versions"));
        assert!(hub.requires("get_latest_version"));
        assert!(!hub.requires("write_stat_read"));
        assert!(!hub.requires("hf_commit_message_lands"));
    }

    /// A read-only row owes nothing from the write-family core except what it
    /// names itself — and it names error_path_not_found plus the three read
    /// scenarios.
    #[test]
    fn read_only_rows_require_only_their_read_scenarios() {
        let row = baseline_for(Backend::Huggingface, Access::Default, Origin::Live)
            .expect("huggingface:default row");
        assert!(!row.write_family);
        for name in [
            "error_path_not_found",
            "read_only_list_stat_read",
            "read_only_range_read",
            "read_only_version_pinning",
        ] {
            assert!(row.requires(name), "{name}");
        }
        assert!(!row.requires("write_stat_read"));
        assert!(!row.requires("range_read"));
        assert!(!row.requires("list_versions"));
    }

    /// The public bucket row owes the read family a bucket can run: a bucket
    /// lists no versions, so the version scenario is not owed and skips.
    #[test]
    fn the_public_bucket_row_requires_the_read_scenarios_without_version_pinning() {
        let row = baseline_for(
            Backend::HuggingfacePublicBucket,
            Access::Default,
            Origin::Live,
        )
        .expect("huggingface-public-bucket:default row");
        assert!(!row.write_family);
        assert_eq!(
            row.scenarios,
            [
                "error_path_not_found",
                "read_only_list_stat_read",
                "read_only_range_read",
            ]
        );
        assert!(row.excluded_scenarios.is_empty());
        // Of the write-family core it owes the one scenario it names.
        let owed: Vec<&str> = CORE_OBJECT_SCENARIOS
            .iter()
            .copied()
            .filter(|name| row.requires(name))
            .collect();
        assert_eq!(owed, ["error_path_not_found"]);
        for name in [
            "read_only_version_pinning",
            "list_versions",
            "get_latest_version",
            "range_read",
        ] {
            assert!(!row.requires(name), "{name}");
        }
        let names: Vec<&str> = row.capabilities.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, ["supports_list", "supports_recursive_list"]);
        // Only the default access has a row, as only it resolves.
        for access in [Access::Versioned, Access::Hns] {
            assert!(baseline_for(Backend::HuggingfacePublicBucket, access, Origin::Live).is_none());
        }
    }

    /// The read family belongs only to rows that own it explicitly; a
    /// write-family row must not silently inherit it.
    #[test]
    fn write_family_rows_do_not_require_the_read_only_scenarios() {
        let row = baseline_for(Backend::S3, Access::Default, Origin::Live).expect("s3:default row");
        assert!(row.write_family);
        assert!(!row.requires("read_only_list_stat_read"));
        assert!(!row.requires("read_only_range_read"));
        assert!(!row.requires("read_only_version_pinning"));
        assert!(row.requires("error_path_not_found"));

        let hub = baseline_for(Backend::HuggingfaceWrite, Access::Default, Origin::Live)
            .expect("huggingface-write:default row");
        assert!(hub.write_family);
        assert!(!hub.requires("read_only_list_stat_read"));
        assert!(!hub.requires("read_only_range_read"));
        assert!(!hub.requires("read_only_version_pinning"));
        assert!(hub.requires("error_path_not_found"));
    }

    /// The write row owes the whole write family except the three scenarios
    /// that need user metadata or a metadata patch, plus the commit-message
    /// scenario that stands in for `message_annotation`. `write_stream` is
    /// owed: a streamed repository write is supported.
    #[test]
    fn the_huggingface_write_row_excludes_only_the_metadata_scenarios() {
        let row = baseline_for(Backend::HuggingfaceWrite, Access::Default, Origin::Live)
            .expect("huggingface-write:default row");
        assert_eq!(
            row.excluded_scenarios,
            [
                "update_metadata",
                "attribution_round_trip",
                "message_annotation",
            ]
        );
        assert_eq!(row.scenarios, ["hf_commit_message_lands"]);
        for name in CORE_OBJECT_SCENARIOS {
            assert_eq!(
                row.requires(name),
                !row.excluded_scenarios.contains(name),
                "{name}"
            );
        }
        assert!(row.requires("write_stream"));
        assert!(row.requires("copy"));
        assert!(row.requires("key_encoding"));
        assert!(row.requires("hf_commit_message_lands"));
        // Inapplicable, not missing: no access check, no directory verbs.
        assert!(!row.requires("check_access"));
        assert!(!row.requires("directory_ops"));
        assert!(!row.requires("directory_marker_ops"));

        // No other row owes the commit-message scenario, so its skip on
        // every other backend is legal.
        for other in COVERAGE_BASELINE {
            if other.backend != Backend::HuggingfaceWrite {
                assert!(
                    !other.requires("hf_commit_message_lands"),
                    "{}:{}",
                    other.backend.label(),
                    other.access.label()
                );
            }
        }
    }

    /// The declaration takes exactly the history-reading scenarios off the
    /// write target and nothing else off anything.
    #[test]
    fn an_unreadable_commit_history_excludes_only_the_scenarios_that_read_it() {
        let declared = Some(COMMIT_HISTORY_UNREADABLE);
        for scenario in COMMIT_HISTORY_SCENARIOS {
            let why = commit_history_exclusion_from(Backend::HuggingfaceWrite, scenario, declared)
                .expect("the declared value is accepted")
                .unwrap_or_else(|| panic!("{scenario} is excluded"));
            // The skip line has to say which variable took the scenario away.
            assert!(why.contains(HUGGINGFACE_WRITE_COMMIT_HISTORY), "{why}");
            // Undeclared, the scenario is owed like any other.
            assert_eq!(
                commit_history_exclusion_from(Backend::HuggingfaceWrite, scenario, None),
                Ok(None),
                "{scenario}"
            );
            // The declaration is about this target alone.
            for backend in [
                Backend::File,
                Backend::Azure,
                Backend::S3,
                Backend::Gcs,
                Backend::Huggingface,
            ] {
                assert_eq!(
                    commit_history_exclusion_from(backend, scenario, declared),
                    Ok(None),
                    "{} {scenario}",
                    backend.label()
                );
            }
            // Each name is one a row of the target owes, so the declaration
            // removes coverage that exists and cannot go stale unnoticed.
            assert!(
                COVERAGE_BASELINE
                    .iter()
                    .any(|row| row.backend == Backend::HuggingfaceWrite && row.requires(scenario)),
                "{scenario} is not baselined on the write target"
            );
        }

        // Everything else the two rows owe stays owed under the declaration.
        let mut still_owed = 0;
        for row in COVERAGE_BASELINE {
            if row.backend != Backend::HuggingfaceWrite {
                continue;
            }
            for scenario in CORE_OBJECT_SCENARIOS.iter().chain(row.scenarios) {
                if !row.requires(scenario) || COMMIT_HISTORY_SCENARIOS.contains(scenario) {
                    continue;
                }
                still_owed += 1;
                assert_eq!(
                    commit_history_exclusion_from(row.backend, scenario, declared),
                    Ok(None),
                    "{scenario}"
                );
            }
        }
        assert!(still_owed > 10, "{still_owed}");
        assert_eq!(
            commit_history_exclusion_from(
                Backend::HuggingfaceWrite,
                "get_latest_version",
                declared
            ),
            Ok(None),
            "the head is read from the revision route, not from the commit listing"
        );
    }

    /// A value the variable does not define is refused, whatever the target.
    #[test]
    fn a_misspelt_commit_history_declaration_is_refused() {
        for value in ["readable", "Unreadable", "1", "true", " unreadable"] {
            for backend in [Backend::File, Backend::HuggingfaceWrite] {
                let refusal = commit_history_exclusion_from(backend, "list_versions", Some(value))
                    .expect_err(value);
                assert!(
                    refusal.contains(HUGGINGFACE_WRITE_COMMIT_HISTORY),
                    "{refusal}"
                );
            }
        }
    }

    /// The dedupe key pluralizes the repo type exactly as the plugin's address
    /// root does.
    #[test]
    fn huggingface_request_root_pluralizes_the_repo_type() {
        let mut config = HashMap::new();
        config.insert("repo_id".into(), ConfigValue::String("acme/demo".into()));
        assert_eq!(
            resolved_request_root(Backend::Huggingface, &config).as_deref(),
            Some("hf://models/acme/demo/"),
        );
        config.insert("repo_type".into(), ConfigValue::String("dataset".into()));
        assert_eq!(
            resolved_request_root(Backend::Huggingface, &config).as_deref(),
            Some("hf://datasets/acme/demo/"),
        );
        config.insert("repo_type".into(), ConfigValue::String("space".into()));
        assert_eq!(
            resolved_request_root(Backend::Huggingface, &config).as_deref(),
            Some("hf://spaces/acme/demo/"),
        );
        config.insert("repo_type".into(), ConfigValue::String("bucket".into()));
        assert_eq!(
            resolved_request_root(Backend::Huggingface, &config).as_deref(),
            Some("hf://buckets/acme/demo/"),
        );
        // An unknown type yields no key rather than a wrong one.
        config.insert("repo_type".into(), ConfigValue::String("wheel".into()));
        assert_eq!(
            resolved_request_root(Backend::Huggingface, &config).as_deref(),
            None,
        );

        // The write target roots exactly as the read fixture does: the branch
        // is the connection's revision and is no part of the root.
        let mut config = HashMap::new();
        config.insert("repo_id".into(), ConfigValue::String("acme/demo".into()));
        config.insert(
            "revision".into(),
            ConfigValue::String("ovstorage-it/run".into()),
        );
        assert_eq!(
            resolved_request_root(Backend::HuggingfaceWrite, &config).as_deref(),
            Some("hf://models/acme/demo/"),
        );
        config.insert("repo_type".into(), ConfigValue::String("dataset".into()));
        assert_eq!(
            resolved_request_root(Backend::HuggingfaceWrite, &config).as_deref(),
            Some("hf://datasets/acme/demo/"),
        );
        config.insert("repo_type".into(), ConfigValue::String("wheel".into()));
        assert_eq!(
            resolved_request_root(Backend::HuggingfaceWrite, &config).as_deref(),
            None,
        );

        // The bucket target roots at the bucket: the run prefix is no part of
        // the root.
        let mut config = HashMap::new();
        config.insert("repo_id".into(), ConfigValue::String("acme/demo".into()));
        config.insert("repo_type".into(), ConfigValue::String("bucket".into()));
        assert_eq!(
            resolved_request_root(Backend::HuggingfaceBucket, &config).as_deref(),
            Some("hf://buckets/acme/demo/"),
        );

        // The public bucket target roots the same way, from the config its
        // own request builds.
        let (_, config, _) = huggingface_public_bucket_request_with(
            Access::Default,
            lookup_in(&[("OVSTORAGE_HUGGINGFACE_PUBLIC_BUCKET", "acme/demo")]),
        )
        .expect("a configured public bucket target");
        assert_eq!(
            resolved_request_root(Backend::HuggingfacePublicBucket, &config).as_deref(),
            Some("hf://buckets/acme/demo/"),
        );
    }

    /// Every backend the suite knows, for the pins that must cover each one.
    const ALL_BACKENDS: [Backend; 8] = [
        Backend::File,
        Backend::Azure,
        Backend::S3,
        Backend::Gcs,
        Backend::Huggingface,
        Backend::HuggingfaceWrite,
        Backend::HuggingfaceBucket,
        Backend::HuggingfacePublicBucket,
    ];

    /// `ALIASED_KINDS` is the statement other tools read; `Backend::kind` is
    /// what the harness connects with. They must say the same thing.
    #[test]
    fn backend_kinds_agree_with_the_aliased_kinds_table() {
        for backend in ALL_BACKENDS {
            // Exhaustive on purpose: a new variant must be added to
            // `ALL_BACKENDS` before this compiles.
            match backend {
                Backend::File
                | Backend::Azure
                | Backend::S3
                | Backend::Gcs
                | Backend::Huggingface
                | Backend::HuggingfaceWrite
                | Backend::HuggingfaceBucket
                | Backend::HuggingfacePublicBucket => {}
            }
            let label = backend.label();
            let expected = ALIASED_KINDS
                .iter()
                .find(|(aliased, _)| *aliased == label)
                .map_or(label, |(_, kind)| *kind);
            assert_eq!(backend.kind(), expected, "{label}");
        }
        for (label, kind) in ALIASED_KINDS {
            assert!(
                ALL_BACKENDS.iter().any(|backend| backend.label() == label),
                "{label} names no backend"
            );
            assert_ne!(label, kind, "an alias row must change the name");
        }
        assert!(Backend::Huggingface.is_hub());
        assert!(Backend::HuggingfaceWrite.is_hub());
        assert!(Backend::HuggingfaceBucket.is_hub());
        assert!(Backend::HuggingfacePublicBucket.is_hub());
        assert!(!Backend::S3.is_hub());
    }

    fn write_request(
        access: Access,
        repo_id: Option<&str>,
        branch: Option<&str>,
        token: Option<&str>,
    ) -> Result<Option<ConnectionParts>, String> {
        huggingface_write_request_from(
            access,
            repo_id.map(str::to_owned),
            Some("dataset".into()),
            branch.map(str::to_owned),
            token.map(str::to_owned),
        )
    }

    /// The repository variable alone must not make the target live: a shell
    /// may export it permanently, and a resolved target trips the forbid
    /// guard of every hermetic run.
    #[test]
    fn the_write_request_needs_repo_branch_and_token() {
        let repo = Some("acme/scratch");
        let branch = Some("ovstorage-it/1700000000-local.1-0a1b2c3d");
        let token = Some("hf_synthetic");
        for access in [Access::Default, Access::Versioned] {
            assert!(
                write_request(access, repo, branch, token)
                    .unwrap()
                    .is_some()
            );
            assert!(
                write_request(access, None, branch, token)
                    .unwrap()
                    .is_none()
            );
            assert!(write_request(access, repo, None, token).unwrap().is_none());
            assert!(write_request(access, repo, branch, None).unwrap().is_none());
        }
        assert!(
            write_request(Access::Hns, repo, branch, token)
                .unwrap()
                .is_none()
        );
        // Not configured wins over a bad branch: without a repository or a
        // token there is nothing the branch could be used for.
        assert!(
            write_request(Access::Default, None, Some("main"), token)
                .unwrap()
                .is_none()
        );
        assert!(
            write_request(Access::Default, repo, Some("main"), None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn the_write_request_refuses_a_branch_outside_the_scratch_namespace() {
        for branch in [
            "main",
            "refs/heads/x",
            HUGGINGFACE_WRITE_BRANCH_PREFIX,
            "scratch",
        ] {
            for access in [Access::Default, Access::Versioned] {
                let refusal = write_request(
                    access,
                    Some("acme/scratch"),
                    Some(branch),
                    Some("hf_synthetic"),
                )
                .expect_err(branch);
                assert!(
                    refusal.contains("OVSTORAGE_HUGGINGFACE_WRITE_BRANCH"),
                    "{refusal}"
                );
                assert!(
                    refusal.contains(HUGGINGFACE_WRITE_BRANCH_PREFIX),
                    "{refusal}"
                );
                assert!(!refusal.contains("hf_synthetic"), "{refusal}");
            }
        }
        assert_eq!(HUGGINGFACE_WRITE_BRANCH_PREFIX, "ovstorage-it/");
        assert!(is_huggingface_write_branch("ovstorage-it/run"));
        // The prefix is a path segment, not a string prefix of another name.
        assert!(!is_huggingface_write_branch("ovstorage-it"));
        assert!(!is_huggingface_write_branch("ovstorage-itx/run"));
        assert!(!is_huggingface_write_branch("x/ovstorage-it/run"));
    }

    #[test]
    fn the_write_request_names_the_branch_and_never_pins_read_only() {
        let (kind, config, credentials) = write_request(
            Access::Default,
            Some("acme/scratch"),
            Some("ovstorage-it/run"),
            Some("hf_synthetic"),
        )
        .unwrap()
        .expect("a configured write target");
        assert_eq!(kind, "huggingface");
        assert_eq!(
            config.get("repo_id"),
            Some(&ConfigValue::String("acme/scratch".into()))
        );
        assert_eq!(
            config.get("repo_type"),
            Some(&ConfigValue::String("dataset".into()))
        );
        assert_eq!(
            config.get("revision"),
            Some(&ConfigValue::String("ovstorage-it/run".into()))
        );
        assert!(!config.contains_key("read_only"));
        assert_eq!(config.len(), 3);
        assert_eq!(credentials.fields.len(), 1);
        assert!(credentials.fields.contains_key("token"));

        // The repository type is optional and is not invented.
        let (_, config, _) = huggingface_write_request_from(
            Access::Default,
            Some("acme/scratch".into()),
            None,
            Some("ovstorage-it/run".into()),
            Some("hf_synthetic".into()),
        )
        .unwrap()
        .expect("a configured write target");
        assert!(!config.contains_key("repo_type"));
    }

    /// One root for both accesses is what turns the versioned access into an
    /// alias of the default connection. A second connection to the same
    /// repository would be refused.
    #[test]
    fn the_versioned_write_request_shares_the_default_root() {
        let request = |access| {
            write_request(
                access,
                Some("acme/scratch"),
                Some("ovstorage-it/run"),
                Some("hf_synthetic"),
            )
            .unwrap()
            .expect("a configured write target")
        };
        let (default_kind, default_config, _) = request(Access::Default);
        let (versioned_kind, versioned_config, _) = request(Access::Versioned);
        assert_eq!(default_kind, versioned_kind);
        assert_eq!(default_config, versioned_config);
        assert_eq!(
            resolved_request_root(Backend::HuggingfaceWrite, &default_config),
            resolved_request_root(Backend::HuggingfaceWrite, &versioned_config),
        );
        assert_eq!(
            resolved_request_root(Backend::HuggingfaceWrite, &default_config).as_deref(),
            Some("hf://datasets/acme/scratch/"),
        );
    }

    #[test]
    fn forbidden_resolved_trips_on_a_resolved_write_target() {
        let (kind, config, credentials) = write_request(
            Access::Default,
            Some("acme/scratch"),
            Some("ovstorage-it/run"),
            Some("hf_synthetic"),
        )
        .unwrap()
        .expect("a configured write target");
        let requests = [ResolvedRequest {
            backend: Backend::HuggingfaceWrite,
            access: Access::Default,
            origin: Origin::Live,
            kind,
            config,
            credentials,
        }];
        assert_eq!(
            forbidden_resolved(&requests, &[(Backend::HuggingfaceWrite, None)]),
            ["huggingface-write:default:live"]
        );
        // The two Hub targets are told apart by label: forbidding the read
        // fixture says nothing about the write target, and the reverse.
        assert!(forbidden_resolved(&requests, &[(Backend::Huggingface, None)]).is_empty());
        let read = [ResolvedRequest {
            backend: Backend::Huggingface,
            access: Access::Default,
            origin: Origin::Live,
            kind: "huggingface".into(),
            config: HashMap::new(),
            credentials: SecretBundle::default(),
        }];
        assert!(forbidden_resolved(&read, &[(Backend::HuggingfaceWrite, None)]).is_empty());
    }

    #[test]
    fn parse_target_selector_reads_huggingface_write() {
        assert_eq!(
            parse_target_selector("TEST", "huggingface-write"),
            (Backend::HuggingfaceWrite, None)
        );
        assert_eq!(
            parse_target_selector("TEST", "huggingface-write:versioned"),
            (Backend::HuggingfaceWrite, Some(Access::Versioned))
        );
        assert_eq!(
            parse_target_selector("TEST", "huggingface"),
            (Backend::Huggingface, None)
        );
    }

    /// The capability that selects a purge by version everywhere else is set
    /// on this target too, so the mode has to come from the backend.
    #[test]
    fn huggingface_write_targets_leave_reclaim_to_their_branch() {
        let mut caps = Capabilities::empty();
        caps.supports_version_listing = true;
        caps.has_real_directories = true;
        assert_eq!(
            Reclaim::for_backend(Backend::HuggingfaceWrite, &caps),
            Reclaim::WithBranch
        );
        assert_eq!(
            marker_reclaim_for(Backend::HuggingfaceWrite, &caps),
            Reclaim::WithBranch
        );
        assert_eq!(
            Reclaim::for_backend(Backend::HuggingfaceWrite, &Capabilities::empty()),
            Reclaim::WithBranch
        );

        // Every other backend keeps the capability rule.
        for backend in ALL_BACKENDS {
            if backend == Backend::HuggingfaceWrite {
                continue;
            }
            assert_eq!(
                Reclaim::for_backend(backend, &caps),
                Reclaim::AllVersions,
                "{}",
                backend.label()
            );
            assert_eq!(
                Reclaim::for_backend(backend, &Capabilities::empty()),
                Reclaim::Current,
                "{}",
                backend.label()
            );
            assert_eq!(
                marker_reclaim_for(backend, &caps),
                Reclaim::Current,
                "{}",
                backend.label()
            );
        }
        // What every flat versioned root advertises: a version listing and
        // a directory verb.
        let mut flat = Capabilities::empty();
        flat.supports_version_listing = true;
        flat.supports_delete_directory = true;
        assert_eq!(
            marker_reclaim_for(Backend::Azure, &flat),
            Reclaim::AllVersions
        );
    }

    /// A bucket keeps no history, so one unpinned delete reclaims an object.
    /// The mode follows from the capabilities and needs no backend arm.
    #[test]
    fn huggingface_bucket_objects_are_reclaimed_by_one_delete() {
        let row = baseline_for(Backend::HuggingfaceBucket, Access::Default, Origin::Live)
            .expect("huggingface-bucket:default row");
        let mut caps = Capabilities::empty();
        caps.supports_write = true;
        caps.supports_delete = true;
        caps.supports_list = true;
        assert_eq!(
            Reclaim::for_backend(Backend::HuggingfaceBucket, &caps),
            Reclaim::Current
        );
        assert!(
            !row.capabilities
                .iter()
                .any(|(name, _)| *name == "supports_version_listing"),
            "a bucket row that pinned a version listing would be purged by version"
        );
        assert_eq!(
            marker_reclaim_for(Backend::HuggingfaceBucket, &caps),
            Reclaim::NoMarker
        );
    }

    /// A flat root with no `delete_directory` has no directory object, so
    /// there is nothing to delete and no marker history to purge.
    #[test]
    fn a_flat_root_without_a_directory_verb_has_no_marker_to_reclaim() {
        let empty = Capabilities::empty();
        let mut versioned = Capabilities::empty();
        versioned.supports_version_listing = true;
        let mut with_verb = Capabilities::empty();
        with_verb.supports_delete_directory = true;
        let mut versioned_with_verb = versioned.clone();
        versioned_with_verb.supports_delete_directory = true;
        let mut real = Capabilities::empty();
        real.has_real_directories = true;

        for backend in ALL_BACKENDS {
            if backend == Backend::HuggingfaceWrite {
                continue;
            }
            let label = backend.label();
            assert_eq!(
                marker_reclaim_for(backend, &empty),
                Reclaim::NoMarker,
                "{label}"
            );
            assert_eq!(
                marker_reclaim_for(backend, &versioned),
                Reclaim::NoMarker,
                "{label}"
            );
            assert_eq!(
                marker_reclaim_for(backend, &with_verb),
                Reclaim::Current,
                "{label}"
            );
            assert_eq!(
                marker_reclaim_for(backend, &versioned_with_verb),
                Reclaim::AllVersions,
                "{label}"
            );
            // A real directory is one delete whether or not the root has
            // the verb's flag in this table.
            assert_eq!(
                marker_reclaim_for(backend, &real),
                Reclaim::Current,
                "{label}"
            );
        }
        // Never an object mode.
        for backend in ALL_BACKENDS {
            for caps in [&empty, &versioned, &with_verb, &versioned_with_verb, &real] {
                assert_ne!(
                    Reclaim::for_backend(backend, caps),
                    Reclaim::NoMarker,
                    "{}",
                    backend.label()
                );
            }
        }
        // The bucket row is the only write-family row with neither real
        // directories nor the verb: every other flat write row pins the verb,
        // so the rule changes nothing for it.
        for row in COVERAGE_BASELINE {
            let advertises = |name: &str| row.capabilities.iter().any(|(flag, _)| *flag == name);
            if !row.write_family || row.backend == Backend::HuggingfaceWrite {
                continue;
            }
            let has_a_directory_object =
                advertises("has_real_directories") || advertises("supports_delete_directory");
            assert_eq!(
                has_a_directory_object,
                row.backend != Backend::HuggingfaceBucket,
                "{}:{}:{}",
                row.backend.label(),
                row.access.label(),
                row.origin.label()
            );
        }
    }

    fn bucket_request(
        access: Access,
        bucket: Option<&str>,
        run_prefix: Option<&str>,
        token: Option<&str>,
    ) -> Result<Option<ConnectionParts>, String> {
        huggingface_bucket_request_from(
            access,
            bucket.map(str::to_owned),
            run_prefix.map(str::to_owned),
            token.map(str::to_owned),
        )
    }

    const BUCKET_RUN_PREFIX: &str = "ovstorage-it/1700000000-local.1-0a1b2c3d/";

    #[test]
    fn the_bucket_request_needs_bucket_run_prefix_and_token() {
        let bucket = Some("acme/scratch");
        let prefix = Some(BUCKET_RUN_PREFIX);
        let token = Some("hf_synthetic");
        let request =
            |bucket, prefix, token| bucket_request(Access::Default, bucket, prefix, token).unwrap();
        assert!(request(bucket, prefix, token).is_some());
        assert!(request(None, prefix, token).is_none());
        assert!(request(bucket, None, token).is_none());
        assert!(request(bucket, prefix, None).is_none());
        // Not configured wins over a bad run prefix: without a bucket or a
        // token there is nothing the prefix could be used for.
        assert!(request(None, Some("main/"), token).is_none());
        assert!(request(bucket, Some("main/"), None).is_none());
    }

    /// A shell may export the bucket name permanently and carry a token for
    /// other work. That must not make the target live: a resolved target
    /// trips the forbid guard of every hermetic run. Only a run prefix, which
    /// the live entry points mint, says a run exists to write under.
    #[test]
    fn a_bucket_name_and_an_ambient_token_do_not_resolve_the_bucket_target() {
        for access in [Access::Default, Access::Versioned, Access::Hns] {
            assert!(
                bucket_request(access, Some("acme/scratch"), None, Some("hf_synthetic"))
                    .unwrap()
                    .is_none(),
                "{}",
                access.label()
            );
        }
        // The guard is asked about what that shell resolves to, and about
        // the same shell once a run prefix is added.
        let shell = [
            ("OVSTORAGE_HUGGINGFACE_BUCKET", "acme/scratch"),
            ("OVSTORAGE_HUGGINGFACE_WRITE_REPO_ID", "acme/scratch"),
            ("OVSTORAGE_HUGGINGFACE_WRITE_REPO_TYPE", "dataset"),
            ("HF_TOKEN", "hf_synthetic"),
        ];
        let forbidden = [(Backend::HuggingfaceBucket, None)];
        assert!(forbidden_resolved(&bucket_requests_in(&shell), &forbidden).is_empty());
        let mut live = shell.to_vec();
        live.push(("OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX", BUCKET_RUN_PREFIX));
        assert_eq!(
            forbidden_resolved(&bucket_requests_in(&live), &forbidden),
            ["huggingface-bucket:default:live"]
        );
    }

    /// Every token name a Hugging Face target of this suite reads, and the
    /// one the Hub's own client also honours. None of them is the public
    /// bucket target's.
    const HUB_TOKEN_NAMES: [&str; 5] = [
        "OVSTORAGE_HUGGINGFACE_TOKEN",
        "OVSTORAGE_HUGGINGFACE_WRITE_TOKEN",
        "OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN",
        "HF_TOKEN",
        "HUGGING_FACE_HUB_TOKEN",
    ];

    /// The public bucket target is `{repo_id, repo_type: "bucket",
    /// read_only: true}` with empty credentials, from the bucket variable
    /// alone, on the default access only.
    #[test]
    fn the_public_bucket_request_is_the_bucket_name_pinned_read_only() {
        let vars = [("OVSTORAGE_HUGGINGFACE_PUBLIC_BUCKET", "acme/public")];
        let (kind, config, credentials) =
            huggingface_public_bucket_request_with(Access::Default, lookup_in(&vars))
                .expect("a configured public bucket target");
        assert_eq!(kind, "huggingface");
        let mut expected = HashMap::new();
        expected.insert(
            "repo_id".to_owned(),
            ConfigValue::String("acme/public".into()),
        );
        expected.insert("repo_type".to_owned(), ConfigValue::String("bucket".into()));
        expected.insert("read_only".to_owned(), ConfigValue::Bool(true));
        assert_eq!(config, expected);
        assert!(credentials.fields.is_empty());

        for access in [Access::Versioned, Access::Hns] {
            assert!(
                huggingface_public_bucket_request_with(access, lookup_in(&vars)).is_none(),
                "{}",
                access.label()
            );
        }
        // Unset and empty are the same: not configured.
        assert!(huggingface_public_bucket_request_with(Access::Default, lookup_in(&[])).is_none());
        let empty = [("OVSTORAGE_HUGGINGFACE_PUBLIC_BUCKET", "")];
        assert!(
            huggingface_public_bucket_request_with(Access::Default, lookup_in(&empty)).is_none()
        );
        // The tokened bucket target's variables name another fixture.
        let scratch = [
            ("OVSTORAGE_HUGGINGFACE_BUCKET", "acme/scratch"),
            ("OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX", BUCKET_RUN_PREFIX),
            ("HF_TOKEN", "hf_synthetic"),
        ];
        assert!(
            huggingface_public_bucket_request_with(Access::Default, lookup_in(&scratch)).is_none()
        );
        // And the public bucket variable does not configure the tokened one.
        let mut public = vars.to_vec();
        public.push(("HF_TOKEN", "hf_synthetic"));
        public.push(("OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX", BUCKET_RUN_PREFIX));
        assert!(bucket_requests_in(&public).is_empty());
    }

    /// A shell that holds every Hub token still connects the public bucket
    /// anonymously: the request asks for the bucket variable and for no other
    /// name, so no token can reach the credentials.
    #[test]
    fn ambient_tokens_never_reach_the_public_bucket_request() {
        let mut vars = vec![("OVSTORAGE_HUGGINGFACE_PUBLIC_BUCKET", "acme/public")];
        vars.extend(HUB_TOKEN_NAMES.iter().map(|name| (*name, "hf_synthetic")));
        let asked = std::cell::RefCell::new(Vec::new());
        let lookup = |name: &str| {
            asked.borrow_mut().push(name.to_owned());
            lookup_in(&vars)(name)
        };
        let (_, config, credentials) =
            huggingface_public_bucket_request_with(Access::Default, lookup)
                .expect("a configured public bucket target");
        assert!(credentials.fields.is_empty());
        assert_eq!(config.get("read_only"), Some(&ConfigValue::Bool(true)));
        assert_eq!(*asked.borrow(), ["OVSTORAGE_HUGGINGFACE_PUBLIC_BUCKET"]);
    }

    /// The target is anonymous-capable, so its fixture variable alone makes
    /// it live and trips the forbid guard of a hermetic run.
    #[test]
    fn forbidden_resolved_trips_on_the_public_bucket_variable_alone() {
        let vars = [("OVSTORAGE_HUGGINGFACE_PUBLIC_BUCKET", "acme/public")];
        let requests: Vec<ResolvedRequest> = [Access::Default, Access::Versioned, Access::Hns]
            .into_iter()
            .filter_map(|access| {
                let (kind, config, credentials) =
                    huggingface_public_bucket_request_with(access, lookup_in(&vars))?;
                Some(ResolvedRequest {
                    backend: Backend::HuggingfacePublicBucket,
                    access,
                    origin: Origin::Live,
                    kind,
                    config,
                    credentials,
                })
            })
            .collect();
        assert_eq!(
            forbidden_resolved(&requests, &[(Backend::HuggingfacePublicBucket, None)]),
            ["huggingface-public-bucket:default:live"]
        );
        // The Hub targets are told apart by label.
        for other in [
            Backend::Huggingface,
            Backend::HuggingfaceWrite,
            Backend::HuggingfaceBucket,
        ] {
            assert!(
                forbidden_resolved(&requests, &[(other, None)]).is_empty(),
                "{}",
                other.label()
            );
        }
    }

    #[test]
    fn parse_target_selector_reads_huggingface_public_bucket() {
        assert_eq!(
            parse_target_selector("TEST", "huggingface-public-bucket"),
            (Backend::HuggingfacePublicBucket, None)
        );
        assert_eq!(
            parse_target_selector("TEST", "huggingface-public-bucket:default"),
            (Backend::HuggingfacePublicBucket, Some(Access::Default))
        );
        // The tokened bucket target keeps its own label.
        assert_eq!(
            parse_target_selector("TEST", "huggingface-bucket"),
            (Backend::HuggingfaceBucket, None)
        );
    }

    /// Every bucket request the variables in `vars` resolve, one per access,
    /// through the function the environment is read with.
    fn bucket_requests_in(vars: &[(&str, &str)]) -> Vec<ResolvedRequest> {
        [Access::Default, Access::Versioned, Access::Hns]
            .into_iter()
            .filter_map(|access| {
                let (kind, config, credentials) =
                    huggingface_bucket_request_with(access, lookup_in(vars)).unwrap()?;
                Some(ResolvedRequest {
                    backend: Backend::HuggingfaceBucket,
                    access,
                    origin: Origin::Live,
                    kind,
                    config,
                    credentials,
                })
            })
            .collect()
    }

    /// A stand-in for the environment: the value of a name in `vars`, with an
    /// empty value read as unset, as `env` reads it.
    fn lookup_in<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            vars.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
                .filter(|value| !value.is_empty())
        }
    }

    fn token_of(parts: &ConnectionParts) -> String {
        match parts.2.fields.get("token") {
            Some(SecretValue::Bytes(SecretBytes(bytes))) => {
                String::from_utf8(bytes.clone()).expect("a UTF-8 token")
            }
            _ => panic!("the bucket request carries no token bytes"),
        }
    }

    #[test]
    fn the_bucket_request_refuses_a_run_prefix_outside_the_scratch_namespace() {
        let too_long = format!(
            "ovstorage-it/{}/",
            "a".repeat(HUGGINGFACE_BUCKET_RUN_NAME_MAX + 1)
        );
        for prefix in [
            "main/",
            "data/",
            HUGGINGFACE_BUCKET_RUN_NAMESPACE,
            "ovstorage-it",
            "ovstorage-it//",
            "ovstorage-it/run/extra/",
            "ovstorage-it/run",
            "ovstorage-it/./",
            "ovstorage-it/../",
            "ovstorage-it/Run/",
            "ovstorage-it/a b/",
            " ovstorage-it/run/",
            "ovstorage-it/run/ ",
            "ovstorage-it/run_1/",
            "ovstorage-itx/run/",
            "x/ovstorage-it/run/",
            too_long.as_str(),
        ] {
            let refusal = bucket_request(
                Access::Default,
                Some("acme/scratch"),
                Some(prefix),
                Some("hf_synthetic"),
            )
            .expect_err(prefix);
            assert!(
                refusal.contains("OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX"),
                "{refusal}"
            );
            assert!(
                refusal.contains(HUGGINGFACE_BUCKET_RUN_NAMESPACE),
                "{refusal}"
            );
            assert!(!refusal.contains("hf_synthetic"), "{refusal}");
        }
        assert_eq!(HUGGINGFACE_BUCKET_RUN_NAMESPACE, "ovstorage-it/");
        assert!(is_huggingface_bucket_run_prefix(BUCKET_RUN_PREFIX));
        assert!(is_huggingface_bucket_run_prefix("ovstorage-it/r/"));
        let longest = format!(
            "ovstorage-it/{}/",
            "a".repeat(HUGGINGFACE_BUCKET_RUN_NAME_MAX)
        );
        assert!(is_huggingface_bucket_run_prefix(&longest));
    }

    #[test]
    fn the_bucket_request_is_a_bucket_root_with_no_revision_and_no_read_only() {
        let (kind, config, credentials) = bucket_request(
            Access::Default,
            Some("acme/scratch"),
            Some(BUCKET_RUN_PREFIX),
            Some("hf_synthetic"),
        )
        .unwrap()
        .expect("a configured bucket target");
        assert_eq!(kind, "huggingface");
        assert_eq!(
            config.get("repo_id"),
            Some(&ConfigValue::String("acme/scratch".into()))
        );
        assert_eq!(
            config.get("repo_type"),
            Some(&ConfigValue::String("bucket".into()))
        );
        assert!(!config.contains_key("revision"));
        assert!(!config.contains_key("read_only"));
        assert_eq!(config.len(), 2);
        assert_eq!(credentials.fields.len(), 1);
        assert!(credentials.fields.contains_key("token"));
        assert_eq!(
            resolved_request_root(Backend::HuggingfaceBucket, &config).as_deref(),
            Some("hf://buckets/acme/scratch/"),
        );
    }

    #[test]
    fn the_bucket_request_has_no_versioned_or_hns_access() {
        for access in [Access::Versioned, Access::Hns] {
            assert!(
                bucket_request(
                    access,
                    Some("acme/scratch"),
                    Some(BUCKET_RUN_PREFIX),
                    Some("hf_synthetic"),
                )
                .unwrap()
                .is_none(),
                "{}",
                access.label()
            );
            // An access that resolves nothing is not asked about its prefix.
            assert!(
                bucket_request(
                    access,
                    Some("acme/scratch"),
                    Some("main/"),
                    Some("hf_synthetic")
                )
                .unwrap()
                .is_none()
            );
            assert!(baseline_for(Backend::HuggingfaceBucket, access, Origin::Live).is_none());
        }
    }

    /// The order the prelude and the cleanup tool follow too: a token for
    /// this target alone, the write target's, then `HF_TOKEN`.
    #[test]
    fn the_bucket_token_order_is_bucket_then_write_then_hf_token() {
        assert_eq!(
            HUGGINGFACE_BUCKET_TOKEN_VARS,
            [
                "OVSTORAGE_HUGGINGFACE_BUCKET_TOKEN",
                "OVSTORAGE_HUGGINGFACE_WRITE_TOKEN",
                "HF_TOKEN",
            ]
        );
        // The request follows the constant: with the names before it unset,
        // each name supplies the token, and a name after it never wins.
        let tokens = ["hf_first", "hf_second", "hf_third"];
        for first in 0..HUGGINGFACE_BUCKET_TOKEN_VARS.len() {
            let mut vars = vec![
                ("OVSTORAGE_HUGGINGFACE_BUCKET", "acme/scratch"),
                ("OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX", BUCKET_RUN_PREFIX),
            ];
            // An empty earlier name is unset, not an empty token.
            for name in &HUGGINGFACE_BUCKET_TOKEN_VARS[..first] {
                vars.push((*name, ""));
            }
            for index in first..HUGGINGFACE_BUCKET_TOKEN_VARS.len() {
                vars.push((HUGGINGFACE_BUCKET_TOKEN_VARS[index], tokens[index]));
            }
            let parts = huggingface_bucket_request_with(Access::Default, lookup_in(&vars))
                .unwrap()
                .expect("a configured bucket target");
            assert_eq!(
                token_of(&parts),
                tokens[first],
                "{}",
                HUGGINGFACE_BUCKET_TOKEN_VARS[first]
            );
        }
    }

    /// The request reads the bucket name, the run prefix and the token names
    /// and nothing else, and invents none of them.
    #[test]
    fn the_bucket_request_reads_only_its_own_variables() {
        let every_token: Vec<(&str, &str)> = HUGGINGFACE_BUCKET_TOKEN_VARS
            .iter()
            .map(|name| (*name, "hf_synthetic"))
            .collect();
        let with = |extra: &[(&'static str, &'static str)]| {
            let mut vars = every_token.clone();
            vars.extend_from_slice(extra);
            huggingface_bucket_request_with(Access::Default, lookup_in(&vars)).unwrap()
        };
        let bucket = ("OVSTORAGE_HUGGINGFACE_BUCKET", "acme/scratch");
        let prefix = ("OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX", BUCKET_RUN_PREFIX);
        assert!(with(&[bucket, prefix]).is_some());
        // No run prefix: not configured, with the bucket and every token set.
        assert!(with(&[bucket]).is_none());
        assert!(with(&[bucket, ("OVSTORAGE_HUGGINGFACE_BUCKET_RUN_PREFIX", "")]).is_none());
        // The write target's branch is not a run prefix, and its repository
        // is not a bucket name.
        assert!(
            with(&[
                bucket,
                ("OVSTORAGE_HUGGINGFACE_WRITE_BRANCH", "ovstorage-it/run"),
            ])
            .is_none()
        );
        assert!(
            with(&[
                prefix,
                ("OVSTORAGE_HUGGINGFACE_WRITE_REPO_ID", "acme/scratch"),
            ])
            .is_none()
        );
        // A token under any other name is not read.
        let other_token = [bucket, prefix, ("HUGGING_FACE_HUB_TOKEN", "hf_synthetic")];
        assert!(
            huggingface_bucket_request_with(Access::Default, lookup_in(&other_token))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn forbidden_resolved_trips_on_a_resolved_bucket_target() {
        let (kind, config, credentials) = bucket_request(
            Access::Default,
            Some("acme/scratch"),
            Some(BUCKET_RUN_PREFIX),
            Some("hf_synthetic"),
        )
        .unwrap()
        .expect("a configured bucket target");
        let requests = [ResolvedRequest {
            backend: Backend::HuggingfaceBucket,
            access: Access::Default,
            origin: Origin::Live,
            kind,
            config,
            credentials,
        }];
        assert_eq!(
            forbidden_resolved(&requests, &[(Backend::HuggingfaceBucket, None)]),
            ["huggingface-bucket:default:live"]
        );
        // The Hub targets are told apart by label.
        assert!(forbidden_resolved(&requests, &[(Backend::Huggingface, None)]).is_empty());
        assert!(forbidden_resolved(&requests, &[(Backend::HuggingfaceWrite, None)]).is_empty());
    }

    #[test]
    fn parse_target_selector_reads_huggingface_bucket() {
        assert_eq!(
            parse_target_selector("TEST", "huggingface-bucket"),
            (Backend::HuggingfaceBucket, None)
        );
        assert_eq!(
            parse_target_selector("TEST", "huggingface-bucket:default"),
            (Backend::HuggingfaceBucket, Some(Access::Default))
        );
    }

    /// The bucket row owes the write family except the four scenarios a
    /// bucket cannot run, and nothing outside it.
    #[test]
    fn the_huggingface_bucket_row_excludes_only_what_a_bucket_cannot_do() {
        let row = baseline_for(Backend::HuggingfaceBucket, Access::Default, Origin::Live)
            .expect("huggingface-bucket:default row");
        assert!(row.write_family);
        assert_eq!(
            row.excluded_scenarios,
            [
                "update_metadata",
                "attribution_round_trip",
                "message_annotation",
                "conditional_write",
            ]
        );
        assert!(row.scenarios.is_empty());
        let owed: Vec<&str> = CORE_OBJECT_SCENARIOS
            .iter()
            .copied()
            .filter(|name| row.requires(name))
            .collect();
        assert_eq!(
            owed,
            [
                "write_stat_read",
                "write_creates_missing_ancestors",
                "delete",
                "list_prefix_delimiter",
                "list_recursive_and_streaming",
                "copy",
                "rename",
                "error_path_not_found",
                "range_read",
                "read_stream_and_materialize",
                "key_encoding",
                "write_stream",
            ]
        );
        for name in [
            "check_access",
            "directory_ops",
            "directory_marker_ops",
            "list_versions",
            "get_latest_version",
            "hf_commit_message_lands",
            "read_only_list_stat_read",
            "read_only_range_read",
            "read_only_version_pinning",
        ] {
            assert!(!row.requires(name), "{name}");
        }
        let names: Vec<&str> = row.capabilities.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            [
                "supports_write",
                "supports_write_stream",
                "supports_delete",
                "supports_list",
                "supports_recursive_list",
                "supports_copy",
                "supports_server_side_copy",
                "supports_rename",
                "supports_watch_directory",
            ]
        );
    }

    /// The run prefix sits between the root and the key, and the key is
    /// encoded the same with and without it.
    #[test]
    fn a_run_key_prefix_sits_between_the_root_and_the_key() {
        let root = Url::parse("hf://buckets/acme/scratch/").unwrap();
        let key = "ovstorage-it/key_encoding/1-2-3/dir/a b%literal?query#fragment.txt";
        let plain = join_key(&root, "", key);
        assert_eq!(plain, address::join_relative(&root, key).unwrap());
        let prefixed = join_key(&root, BUCKET_RUN_PREFIX, key);
        let encoded_key = plain
            .as_str()
            .strip_prefix(root.as_str())
            .expect("the address starts with the root");
        assert_eq!(
            prefixed.as_str(),
            format!("{root}{BUCKET_RUN_PREFIX}{encoded_key}")
        );
        assert_eq!(
            join_key(&root, BUCKET_RUN_PREFIX, "obj.bin").as_str(),
            "hf://buckets/acme/scratch/ovstorage-it/1700000000-local.1-0a1b2c3d/obj.bin"
        );
        for backend in ALL_BACKENDS {
            if backend != Backend::HuggingfaceBucket {
                assert_eq!(key_prefix_for(backend), "", "{}", backend.label());
            }
        }
    }

    #[test]
    fn serial_guard_is_taken_only_for_the_branch_backend() {
        for backend in ALL_BACKENDS {
            if backend != Backend::HuggingfaceWrite {
                assert!(serial_guard(backend).is_none(), "{}", backend.label());
            }
        }

        let held = serial_guard(Backend::HuggingfaceWrite).expect("the branch backend locks");
        let (taken, waiter) = std::sync::mpsc::channel();
        let second = std::thread::spawn(move || {
            let guard = serial_guard(Backend::HuggingfaceWrite);
            taken.send(guard.is_some()).unwrap();
        });
        assert!(
            waiter.recv_timeout(Duration::from_millis(200)).is_err(),
            "a second case of the branch backend ran while the first held the lock"
        );
        drop(held);
        assert_eq!(waiter.recv_timeout(Duration::from_secs(30)), Ok(true));
        second.join().unwrap();

        // A case that panicked while holding the lock must not stop the next.
        let poisoned = std::thread::spawn(|| {
            let _held = serial_guard(Backend::HuggingfaceWrite);
            panic!("a failed scenario");
        })
        .join();
        assert!(poisoned.is_err());
        assert!(serial_guard(Backend::HuggingfaceWrite).is_some());
    }

    /// The live Hugging Face read target is anonymous and read-only by
    /// construction: the request takes no token, so its credentials are
    /// empty whatever the shell holds, and it pins `read_only` in the config.
    #[test]
    fn the_default_huggingface_request_carries_no_credential() {
        let (kind, config, credentials) = huggingface_request_from(
            "acme/demo".into(),
            Some("dataset".into()),
            Some("main".into()),
        );
        assert_eq!(kind, "huggingface");
        assert_eq!(config.get("read_only"), Some(&ConfigValue::Bool(true)));
        assert_eq!(
            config.get("repo_id"),
            Some(&ConfigValue::String("acme/demo".into()))
        );
        assert_eq!(
            config.get("repo_type"),
            Some(&ConfigValue::String("dataset".into()))
        );
        assert_eq!(
            config.get("revision"),
            Some(&ConfigValue::String("main".into()))
        );
        assert_eq!(config.len(), 4);
        assert!(credentials.fields.is_empty());

        // With only the fixture variable set: the same pin, and no optional
        // key is invented.
        let (_, config, credentials) = huggingface_request_from("acme/demo".into(), None, None);
        assert_eq!(config.get("read_only"), Some(&ConfigValue::Bool(true)));
        assert!(!config.contains_key("repo_type"));
        assert!(!config.contains_key("revision"));
        assert!(credentials.fields.is_empty());
    }

    #[test]
    fn dedicated_endpoints_resolve_emulator_origins_without_ambient_credentials() {
        let requests = emulator_requests(
            Some("http://127.0.0.1:10000".into()),
            Some("http://127.0.0.1:4443".into()),
        );
        assert_eq!(requests.len(), 2);

        let azure = requests
            .iter()
            .find(|request| request.backend == Backend::Azure)
            .expect("Azurite request");
        assert_eq!(azure.origin, Origin::Emulator);
        assert_eq!(azure.access, Access::Default);
        assert_eq!(azure.credentials.fields.len(), 1);
        assert_eq!(
            azure.config.get("blob_endpoint"),
            Some(&ConfigValue::String(
                "http://127.0.0.1:10000/devstoreaccount1".into()
            ))
        );

        let gcs = requests
            .iter()
            .find(|request| request.backend == Backend::Gcs)
            .expect("fake-GCS request");
        assert_eq!(gcs.origin, Origin::Emulator);
        assert!(gcs.credentials.fields.is_empty());
        assert_eq!(
            gcs.config.get("endpoint"),
            Some(&ConfigValue::String("http://127.0.0.1:4443".into()))
        );
    }

    #[test]
    fn live_and_hermetic_requirements_select_distinct_origins() {
        let azure = [(Backend::Azure, None)];
        assert_eq!(
            preferred_origin_from(Backend::Azure, Access::Default, &azure, &[]),
            Some(Origin::Live)
        );
        assert_eq!(
            preferred_origin_from(Backend::Azure, Access::Default, &[], &azure),
            Some(Origin::Emulator)
        );
        assert_eq!(
            preferred_origin_from(
                Backend::File,
                Access::Default,
                &[],
                &[(Backend::File, None)]
            ),
            Some(Origin::Local)
        );
    }

    #[test]
    fn emulator_cannot_satisfy_live_and_live_cannot_satisfy_hermetic() {
        let required = [(Backend::Azure, None)];
        let emulator = [(Backend::Azure, Access::Default, Origin::Emulator)];
        let live = [(Backend::Azure, Access::Default, Origin::Live)];

        let (missing_live, _) = connection_gaps(&emulator, &[], &required, |_| Origin::Live);
        assert_eq!(missing_live, ["azure:default:live"]);

        let (missing_emulator, _) = connection_gaps(&live, &[], &required, |_| Origin::Emulator);
        assert_eq!(missing_emulator, ["azure:default:emulator"]);
    }

    #[test]
    fn forbidden_live_request_is_rejected_even_beside_an_emulator() {
        let mut requests = emulator_requests(Some("http://127.0.0.1:10000".into()), None);
        requests.push(ResolvedRequest {
            backend: Backend::Azure,
            access: Access::Default,
            origin: Origin::Live,
            kind: "azure".into(),
            config: HashMap::new(),
            credentials: bundle(&[("account_key", "ambient-real-key")]),
        });

        assert_eq!(
            forbidden_resolved(&requests, &[(Backend::Azure, None)]),
            ["azure:default:live"]
        );
    }

    #[test]
    fn required_emulators_have_explicit_baseline_rows() {
        for backend in [Backend::Azure, Backend::Gcs] {
            let row = baseline_for(backend, Access::Default, Origin::Emulator)
                .unwrap_or_else(|| panic!("missing emulator baseline for {}", backend.label()));
            assert!(row.requires("write_stat_read"));
        }

        let gcs = baseline_for(Backend::Gcs, Access::Default, Origin::Emulator).unwrap();
        assert_eq!(
            gcs.excluded_scenarios,
            [
                "check_access",
                "conditional_write",
                "directory_marker_ops",
                "update_metadata",
            ]
        );
    }
}
