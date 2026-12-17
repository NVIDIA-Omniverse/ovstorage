// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Native ABI-v2 `Layer` for the S3 backend (RFC-0066).
//!
//! A single [`S3Layer`] owns its connections and routes addresses to the right
//! [`S3Backend`] instance by longest prefix. Connection *lifecycle* (the
//! `ConnectionAuthState` machine, single-flight bring-up, cooldown, and the
//! data-path recovery loop) is delegated to a generic
//! [`ConnectionSet<S3Driver>`] (RFC-0066); the layer keeps
//! only the routing state. S3 roots are config-derived and fixed at connect
//! time (the SQS watch never changes roots), so `list_address_roots` is
//! snapshot-only — no dynamic-root stream.
//!
//! A layer granted `anonymous_fallback = ["s3"]` also publishes one hidden
//! scheme root, `s3:///`, bound to an [`S3SchemeFallback`]: an `s3://` address
//! no connection serves is attempted anonymously against a per-bucket backend
//! built on first touch, read-only, with no connection registered. See
//! [`crate::fallback`] for what the fallback may and may not do.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use ovstorage_plugin::connection::{ConnectionSet, ProbeOutcome};
use ovstorage_plugin::fallback::{
    decode_anonymous_fallback, is_anonymous_fallback_key, schemes_for_kind,
    split_anonymous_fallback_keys,
};
use ovstorage_plugin::instance_metadata::is_instance_metadata_url;
use ovstorage_plugin::*;
use parking_lot::RwLock;
use sha2::{Digest, Sha256};
use tracing::warn;

use crate::backend::{S3Backend, anonymous_capabilities, s3_capabilities_for_config};
use crate::client::{OperationEvidence, with_operation_evidence, without_promotion_evidence};
use crate::config::{self, S3Config};
use crate::credentials::{self, AwsCredentials};
use crate::driver::S3Driver;
use crate::fallback::S3SchemeFallback;

/// The static backend descriptor; converted to the v2 `LayerKindDescriptor`
/// via [`descriptor_to_layer_kind`] at the factory/layer surface.
pub(crate) fn kind_descriptor() -> StorageBackendKindDescriptor {
    StorageBackendKindDescriptor {
        kind: "s3".into(),
        display_name: "S3-compatible object store".into(),
        description: Some(
            "S3 / S3-compatible backend on the AWS SDK for Rust; credentials come only from the connection's bundle"
                .into(),
        ),
        config_schema: config::config_schema(),
        credential_schema: config::credential_schema(),
        credential_methods: config::credential_methods(),
        icon: None,
        supports_runtime_add: true,
        supports_user_metadata: true,
    }
}

/// `BackendFactory` the `ovstorage_layer_plugin!` macro instantiates. Holds the
/// static kind descriptor; every built layer owns its own `ConnectionSet` and
/// longest-prefix route table.
pub struct S3LayerFactory {
    descriptor: StorageBackendKindDescriptor,
}

impl Default for S3LayerFactory {
    fn default() -> Self {
        Self {
            descriptor: kind_descriptor(),
        }
    }
}

#[async_trait]
impl BackendFactory for S3LayerFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        descriptor_to_layer_kind(&self.descriptor)
    }

    async fn create_backend(
        &self,
        name: &str,
        config: &LayerConfig,
        cancel: Option<CancellationToken>,
    ) -> Result<LayerHandle> {
        let mut config = config.clone();
        let product_identity =
            ovstorage_plugin::product_identity::ProductIdentity::take(&mut config)?;
        // The fallback keys are split off FIRST: the static-connection seed
        // below treats any non-empty table as a connection, and a layer
        // holding only `anonymous_fallback = ["s3"]` describes no connection.
        let (policy, mut connection) = split_anonymous_fallback_keys(&config);
        let content_cache = ovstorage_plugin::content_cache::ContentCache::from_config(&config)?;
        let grant = decode_anonymous_fallback(&policy)?;
        let served = schemes_for_kind(&self.descriptor.kind);
        if let Some(scheme) = grant
            .iter()
            .find(|scheme| !served.contains(&scheme.as_str()))
        {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "`anonymous_fallback` on layer `{name}` (kind {}) names scheme `{scheme}`, \
                     which this kind does not serve; it serves {}",
                    self.descriptor.kind,
                    served.join(", ")
                ),
            ));
        }
        // The tunables are validated whether or not the grant is on, so a
        // typo, an endpoint that is not a bare origin, or an instance-metadata
        // endpoint is reported where the operator wrote it rather than when a
        // grant later turns it live.
        let tunables = config::parse_fallback_policy(&policy, name)?;
        crate::fallback::refuse_instance_metadata_endpoint(&tunables)?;
        let fallback = grant
            .contains(crate::fallback::SCHEME)
            .then(|| {
                S3SchemeFallback::new(
                    tunables,
                    product_identity.token(),
                    &self.descriptor.kind,
                    self.descriptor.icon.clone(),
                    content_cache,
                )
            })
            .transpose()?
            .map(Arc::new);
        let layer = Arc::new(S3Layer {
            product_identity,
            name: name.to_string(),
            descriptor: self.descriptor.clone(),
            connection_set: Arc::new(ConnectionSet::with_defaults()),
            state: RwLock::new(S3LayerState {
                instances: Vec::new(),
                pending_roots: Vec::new(),
                routes: build_routes(&[], fallback.as_ref()),
                fallback,
            }),
            next_instance_counter: AtomicU64::new(0),
            #[cfg(test)]
            replace_commit_seam: Mutex::new(None),
        });
        // A non-empty connection config seeds one static connection (the
        // config-as-Stack path); runtime connections arrive via
        // `add_connection`.
        if connection.keys().all(|key| {
            matches!(
                key.as_str(),
                ovstorage_plugin::content_cache::URL_KEY
                    | ovstorage_plugin::content_cache::TLS_VERIFY_KEY
            )
        }) {
            connection.clear();
        }
        if !connection.is_empty() {
            let request = ConnectionRequest {
                backend_kind: self.descriptor.kind.clone(),
                config: connection,
                credentials: SecretBundle::default(),
                persist: false,
                display_name: None,
            };
            let instance = layer
                .instantiate_connection(
                    request,
                    ConnectionSource::Static {
                        layer: ConfigLayer::Programmatic,
                    },
                    cancel,
                )
                .await?;
            let id = instance.connection_id.clone();
            layer.install(instance);
            // Route installed → announce.
            layer.connection_set.announce_connection(&id);
        }
        Ok(layer)
    }
}

/// Native ABI-v2 `Layer` for the S3 backend.
pub(crate) struct S3Layer {
    product_identity: ovstorage_plugin::product_identity::ProductIdentity,
    name: String,
    descriptor: StorageBackendKindDescriptor,
    /// Owns connection identity + auth lifecycle (RFC-0066). The layer
    /// keeps [`Self::state`] only for longest-prefix routing + `with_recovery`.
    connection_set: Arc<ConnectionSet<S3Driver>>,
    /// Connections and the longest-prefix route table derived from them, under
    /// a single lock so a mutation and its route-table rebuild are published
    /// atomically (a separate pair would let concurrent add/remove publish a
    /// stale table).
    state: RwLock<S3LayerState>,
    /// Keeps byte-identical config and empty credentials from colliding on the
    /// same trace/routing-only `BackendId`; connection identity is the
    /// `ConnectionId`.
    next_instance_counter: AtomicU64,
    #[cfg(test)]
    replace_commit_seam: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

struct S3LayerState {
    instances: Vec<Arc<S3Instance>>,
    pending_roots: Vec<Url>,
    /// The anonymous `s3://` fallback, when the layer is granted one. Fixed for
    /// the life of the layer: the grant is layer config, not a connection.
    fallback: Option<Arc<S3SchemeFallback>>,
    routes: RouteTable<S3Route>,
}

/// Holds a runtime root across credential verification and route installation.
/// Dropping an add future releases its reservation too.
struct RootReservation<'a> {
    state: &'a RwLock<S3LayerState>,
    root: Url,
}

impl Drop for RootReservation<'_> {
    fn drop(&mut self) {
        let mut state = self.state.write();
        if let Some(index) = state
            .pending_roots
            .iter()
            .position(|root| address::same_node(root, &self.root))
        {
            state.pending_roots.swap_remove(index);
        }
    }
}

/// What an address routes to: a configured connection's instance, or the
/// scheme fallback when no connection root is an ancestor of the address.
#[derive(Clone)]
enum S3Route {
    Connection(Arc<S3Instance>),
    Fallback(Arc<S3SchemeFallback>),
}

/// One backend instance serving one connection. Routing/dispatch state only —
/// connection identity + auth live in the layer's [`ConnectionSet`], keyed by
/// [`Self::connection_id`].
struct S3Instance {
    connection_id: ConnectionId,
    backend_id: BackendId,
    backend: Arc<S3Backend>,
    roots: Vec<RootInfo>,
}

/// What one operation is allowed to be judged on, built BEFORE that operation
/// runs and installed around it by [`AcceptanceWitness::scope`].
///
/// The two halves are scoped differently, and the asymmetry is the point.
///
/// **Acceptance is the operation's own.** A connection is one set of SDK
/// clients shared by every operation running against it, and under the broker
/// those are unrelated remote callers. Judging on a connection-wide tally lets
/// a caller whose own operation never reached the store — a `read`, which only
/// presigns a URL — be vindicated by a neighbour's request.
///
/// **Refusal is the connection's.** The credential is one object: a refusal
/// answered to anyone signing with this connection's keys condemns it for all
/// of them, and an operation that merely avoided hearing the bad news must not
/// be promoted on the strength of that. (`verify` and `probe` build ephemeral
/// clients with a refusal epoch of their own, so their refusals are theirs
/// alone — parking is their control, not this one.)
///
/// Both are needed. Either alone promotes something it should not.
struct AcceptanceWitness {
    instance: Arc<S3Instance>,
    evidence: Arc<OperationEvidence>,
    refusal_epoch_before: u64,
}

impl AcceptanceWitness {
    fn take(instance: &Arc<S3Instance>) -> Self {
        Self {
            refusal_epoch_before: instance.backend.refusal_epoch(),
            instance: instance.clone(),
            evidence: Arc::new(OperationEvidence::default()),
        }
    }

    /// Run `future` with this witness's acceptance sink installed.
    ///
    /// **Every call site must wrap its operation in this.** A witness that is
    /// built and read but never scoped records no acceptance, so [`Self::proved`]
    /// answers `false` for ever and the connection stays parked however well its
    /// operations go — a working credential reporting `AwaitingAuth`, which is
    /// the condition this whole mechanism exists to end. Only the ordering of
    /// the snapshot is structural; this part is not, so [`Self::proved`] asserts
    /// on it.
    async fn scope<T>(&self, future: impl std::future::Future<Output = T>) -> T {
        with_operation_evidence(self.evidence.clone(), future).await
    }

    /// Whether the store answered a request THIS operation signed, no refusal
    /// reached the connection while it ran, and the instance that ran it is
    /// still installed.
    ///
    /// The epoch clause is what makes this safe to read on a failed operation.
    /// A multi-request op — `rename`'s copy then delete, a paged `list`, a
    /// multipart upload — can have one request accepted and the next refused
    /// when a key is revoked mid-flight, and "something was accepted" would
    /// promote a connection whose credential had just died. Being
    /// connection-wide, it also catches the refusal a concurrent operation
    /// heard, which never reaches this operation's own sink.
    ///
    /// What it cannot reach, by construction, is a refusal that landed BEFORE
    /// the snapshot. The azure and gcs siblings close part of that gap with a
    /// latch on their IdP grant, and static S3 keys have no grant to latch. A
    /// sticky latch on STORAGE refusals would close the rest, and is not used
    /// here: nothing would ever clear it — `S3Driver::refresh` is `Unsupported`
    /// and no data-path operation un-refuses a credential — so one refusal
    /// would park a connection for the life of the process, which is the
    /// inverse defect. The guarantee is therefore bounded, and stated rather
    /// than implied: a refusal DURING the operation withholds the promotion,
    /// and one before it is answered by the next operation that hears its own.
    ///
    /// The installed-instance clause covers removal and replacement: an
    /// operation resolved against a retired instance must not vindicate
    /// whatever is registered now.
    fn proved(&self, layer: &S3Layer) -> bool {
        if !self.evidence.require_installed("s3") {
            return false;
        }
        self.evidence.saw_acceptance()
            && self.instance.backend.refusal_epoch() == self.refusal_epoch_before
            && layer.instance_is_installed(&self.instance)
    }
}

/// Route table over the current instance set plus, when granted, the scheme
/// fallback root. The fallback is appended last; the table ranks it last
/// anyway (depth zero) and consults it only after every prefix misses.
fn build_routes(
    instances: &[Arc<S3Instance>],
    fallback: Option<&Arc<S3SchemeFallback>>,
) -> RouteTable<S3Route> {
    let mut items: Vec<(RootInfo, S3Route)> = instances
        .iter()
        .flat_map(|instance| {
            instance
                .roots
                .iter()
                .cloned()
                .map(|root| (root, S3Route::Connection(instance.clone())))
                .collect::<Vec<_>>()
        })
        .collect();
    if let Some(fallback) = fallback {
        items.push((fallback.root().clone(), S3Route::Fallback(fallback.clone())));
    }
    RouteTable::build(items)
}

impl S3LayerState {
    /// Republish the route table after the instance set changed.
    fn rebuild_routes(&mut self) {
        self.routes = build_routes(&self.instances, self.fallback.as_ref());
    }
}

impl S3Layer {
    fn reserve_root(&self, root: &Url) -> Result<RootReservation<'_>> {
        self.reserve_root_except(root, None)
    }

    fn reserve_root_except(
        &self,
        root: &Url,
        except: Option<&ConnectionId>,
    ) -> Result<RootReservation<'_>> {
        let mut state = self.state.write();
        let occupied = state.instances.iter().any(|instance| {
            Some(&instance.connection_id) != except
                && instance
                    .roots
                    .iter()
                    .any(|info| address::same_node(&info.root, root))
        }) || state
            .pending_roots
            .iter()
            .any(|pending| address::same_node(pending, root));
        if occupied {
            return Err(Error::new(
                ErrorCode::RouteConflict,
                format!(
                    "another connection already serves an address root on '{}'",
                    origin_only(root)
                ),
            ));
        }
        state.pending_roots.push(root.clone());
        Ok(RootReservation {
            state: &self.state,
            root: root.clone(),
        })
    }

    /// Apply the host's product identity to a connection request, validate it
    /// against this layer and return its parsed config. `add_connection` and
    /// `replace_connection` call this to learn the root before reserving it and
    /// hand the config on to [`Self::instantiate_validated`], so a runtime add
    /// parses once; the seed path takes both steps through
    /// [`Self::instantiate_connection`]. The backend-kind, fallback-key and
    /// config-parse guards live here so their `InvalidArgument` lands ahead of
    /// any `RouteConflict` or credential work.
    fn validate_connection_config(&self, request: &mut ConnectionRequest) -> Result<S3Config> {
        self.product_identity.apply(&mut request.config);
        if request.backend_kind != self.descriptor.kind {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "connection backend_kind '{}' does not match layer kind '{}'",
                    request.backend_kind, self.descriptor.kind
                ),
            ));
        }
        self.refuse_fallback_keys(&request.config)?;
        config::parse_config(&request.config)
    }

    /// Validate `request`, then build its connection through
    /// [`Self::instantiate_validated`].
    async fn instantiate_connection(
        &self,
        mut request: ConnectionRequest,
        source: ConnectionSource,
        cancel: Option<CancellationToken>,
    ) -> Result<Arc<S3Instance>> {
        let config = self.validate_connection_config(&mut request)?;
        self.instantiate_validated(request, config, source, cancel)
            .await
    }

    /// Build a connection from a request [`Self::validate_connection_config`]
    /// already parsed into `config`: construct the per-connection backend
    /// sharing a live credential cell with an [`S3Driver`], hand the driver to
    /// the `ConnectionSet` (which validates + owns the lifecycle), then publish
    /// the config-derived root via `set_addresses`.
    ///
    /// Roots are published **unconditionally** (even for a parked
    /// `AwaitingAuth` connection): they derive from config, not from an
    /// auth-gated discovery, so callers can still locate and authenticate a
    /// parked connection
    /// after a Stack rebuild regardless of the verify outcome.
    async fn instantiate_validated(
        &self,
        request: ConnectionRequest,
        config: S3Config,
        source: ConnectionSource,
        cancel: Option<CancellationToken>,
    ) -> Result<Arc<S3Instance>> {
        warn_if_instance_metadata_endpoint(&config);
        let counter = self.next_instance_counter.fetch_add(1, Ordering::Relaxed);
        let backend_id = BackendId(format!(
            "s3:{}:{counter}",
            config_fingerprint(&config, &request.credentials)
        ));

        // Pre-resolve only to pick the backend shape (anonymous = read-only,
        // no signed clients) and the advertised capabilities; the credential
        // contents are installed by the
        // driver's verify→activate, not here.
        let is_anonymous = credentials::resolve_bundle(&request.credentials)?.is_none();
        let live_cell: Arc<Mutex<Option<AwsCredentials>>> = Arc::new(Mutex::new(None));
        let backend = if is_anonymous {
            Arc::new(S3Backend::anonymous(config.clone())?)
        } else {
            Arc::new(S3Backend::with_credentials_cell(
                config.clone(),
                live_cell.clone(),
            )?)
        };
        let capabilities = if is_anonymous {
            anonymous_capabilities()
        } else {
            s3_capabilities_for_config(Some(&config))
        };
        let driver = Arc::new(S3Driver::new(config.clone(), live_cell));

        let connection_id = ConnectionId(fresh_id("s3"));
        let display_name = request
            .display_name
            .clone()
            .unwrap_or_else(|| format!("S3 {}", config.bucket));
        let user_metadata = Self::spellings_metadata(&config);
        let connection = Connection {
            id: connection_id.clone(),
            backend_kind: self.descriptor.kind.clone(),
            display_name,
            source: source.clone(),
            capabilities: capabilities.clone(),
            current_addresses: Vec::new(),
            auth_state: ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::NeverAuthenticated,
                last_attempt: None,
            },
            last_probed: None,
            access_mode: None,
            visible: None,
            user_metadata,
            // This layer owns the connection, and its instance name is the
            // `ConnectionKey::target` that reaches it -- the same name
            // `owned_targets` reports and `remove_connection` gates on. Stamped
            // at construction so the row carries it wherever it goes, including
            // out of `ConnectionSet`'s change stream.
            owning_target: Some(self.name.clone()),
            realm: None,
        };
        // `ConnectionSet` validates (via the driver) and records auth state; a
        // soft obtain/verify failure parks the connection (`AwaitingAuth`)
        // instead of erroring. `Added` is DEFERRED until the caller installs the
        // route and calls `announce_connection`, so a subscriber reacting to
        // `Added` by removing the connection cannot race route install.
        self.connection_set
            .add_connection_deferred(connection, driver, request.credentials, cancel)
            .await?;

        let root = self.root_info(
            config.address_root.clone(),
            &connection_id,
            &source,
            capabilities.clone(),
        );
        self.connection_set
            .set_addresses(&connection_id, vec![root.root.clone()], capabilities);

        Ok(Arc::new(S3Instance {
            connection_id,
            backend_id,
            backend,
            roots: vec![root],
        }))
    }

    fn root_info(
        &self,
        address: Url,
        connection_id: &ConnectionId,
        source: &ConnectionSource,
        capabilities: Capabilities,
    ) -> RootInfo {
        // Provenance follows the connection source: static config stays
        // `Static` even though it carries a connection id.
        let route_source = match source {
            ConnectionSource::Static { layer } => RouteSource::Static { layer: *layer },
            _ => RouteSource::ConnectionContributed {
                connection_id: connection_id.clone(),
            },
        };
        RootInfo {
            services: Vec::new(),
            services_refreshed_at_unix_nanos: 0,
            reads_in_place: false,
            case_insensitive: false,
            root: address,
            display_name: None,
            layer_kind: self.descriptor.kind.clone(),
            connection_id: Some(connection_id.clone()),
            owning_target: None,
            capabilities,
            range_read_strategy: RangeReadStrategy::Native,
            source: route_source,
            visible: true,
            visibility: AddressVisibility::Visible,
            alias_state: None,
            icon: self.descriptor.icon.clone(),
            user_metadata: UserMetadata::new(),
        }
    }

    /// The `user_metadata` every connection row derived from `config` carries:
    /// the bucket's ordinary cloud-URL spellings under
    /// [`ACCEPTED_URL_SPELLINGS_METADATA_KEY`], so an alias wrapper above can
    /// auto-generate hidden alias rules for them. Shared by
    /// `instantiate_connection` and `probe` — like `owning_target`, the contract
    /// is stamped on BOTH row-construction sites, so the preview row a probe
    /// returns matches the row the subsequent add produces.
    fn spellings_metadata(config: &S3Config) -> UserMetadata {
        let mut user_metadata = UserMetadata::new();
        let url_spellings = config::alternate_url_prefixes(config);
        if !url_spellings.is_empty() {
            user_metadata.insert(
                ACCEPTED_URL_SPELLINGS_METADATA_KEY.to_string(),
                encode_url_spellings(&url_spellings),
            );
        }
        user_metadata
    }

    /// Install `instance` and republish the route table atomically. The
    /// fallback's cached backend for each root the connection publishes is
    /// evicted in the same step: once the connection is installed the first tier
    /// answers those nodes, so the anonymous client is only an occupied slot.
    fn install(&self, instance: Arc<S3Instance>) {
        let mut state = self.state.write();
        if let Some(fallback) = &state.fallback {
            for root in &instance.roots {
                fallback.evict_node(&root.root);
            }
        }
        state.instances.push(instance);
        state.rebuild_routes();
    }

    /// Replace the installed instance and its routes under one write guard.
    fn swap_installed(
        &self,
        state: &mut S3LayerState,
        incumbent: &ConnectionId,
        successor: Arc<S3Instance>,
    ) -> bool {
        if !state
            .instances
            .iter()
            .any(|instance| instance.connection_id == *incumbent)
        {
            return false;
        }
        if let Some(fallback) = &state.fallback {
            for root in &successor.roots {
                fallback.evict_node(&root.root);
            }
        }
        state
            .instances
            .retain(|instance| instance.connection_id != *incumbent);
        state.instances.push(successor);
        state.rebuild_routes();
        true
    }

    /// Route `url`: a connection instance when one of its roots is an ancestor
    /// of the address, else the scheme fallback when the layer is granted one
    /// and the address carries no credential in its query.
    ///
    /// The `ResolvedTarget` for a fallback hit is provisional — its backend id
    /// names the bucket alone, because the region is not known until
    /// [`S3SchemeFallback::backend_for`] has run, and that call returns the
    /// target the operation takes.
    fn target(&self, url: &Url) -> Result<(S3Route, ResolvedTarget)> {
        let route = self
            .state
            .read()
            .routes
            .lookup(url)
            .map(|(_, route)| route.clone())
            .ok_or_else(|| Error::new(ErrorCode::NoRoute, "no route matches address"))?;
        let backend_id = match &route {
            S3Route::Connection(instance) => instance.backend_id.clone(),
            S3Route::Fallback(_) => {
                S3SchemeFallback::backend_id(url.host_str().unwrap_or_default(), None)
            }
        };
        let target = ResolvedTarget {
            backend_id,
            resolved_address: url.clone(),
        };
        Ok((route, target))
    }

    /// Route `url` for a slot the fallback does not serve: every mutation, and
    /// `watch_directory`. A fallback hit is refused here, before any witness is
    /// taken, any body buffered, any continuation decoded or any request sent;
    /// a connection hit is returned for the slot to run as it always has.
    fn configured_target(&self, url: &Url) -> Result<(Arc<S3Instance>, ResolvedTarget)> {
        match self.target(url)? {
            (S3Route::Connection(instance), target) => Ok((instance, target)),
            (S3Route::Fallback(fallback), _) => Err(fallback.refuse_mutation(url)),
        }
    }

    /// Route `url` and run `op` against the backend serving it.
    ///
    /// On a connection this is the data-path recovery loop, promoting a parked
    /// connection if the store demonstrably accepted one of this operation's
    /// own requests. With `S3Driver::refresh` unsupported (static keys) the
    /// recovery half degrades to classify-and-surface, which is correct — and
    /// positions s3 for a future STS driver without touching call sites. `op`
    /// must be replayable (no consumed streaming body).
    ///
    /// The evidence is per-operation, so an operation that reaches no request
    /// earns nothing for anyone: a `read` mints a presigned URL and sends
    /// nothing, and `watch_directory` returns before its SQS producer polls,
    /// that producer running on a task of its own outside every operation's
    /// sink. A watch-only or redirect-only connection therefore stays parked
    /// until some other operation runs, and the SQS client carries no evidence
    /// interceptor either (see `build_sqs_client`), so a watch contributes
    /// nothing in either direction. Refusals heard by a CONCURRENT operation are
    /// seen, because those belong to the connection rather than to an
    /// operation.
    ///
    /// On the fallback there is no connection to park or promote and no
    /// credential for the store to refuse, so `op` runs directly against the
    /// per-bucket anonymous backend, built here on first touch.
    async fn recover<T, F, Fut>(
        &self,
        url: &Url,
        cancel: Option<CancellationToken>,
        op: F,
    ) -> Result<T>
    where
        F: Fn(Arc<S3Backend>, ResolvedTarget, Option<CancellationToken>) -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        match self.target(url)? {
            (S3Route::Connection(instance), target) => {
                self.recover_on(instance, target, cancel, op).await
            }
            (S3Route::Fallback(fallback), _) => {
                let (backend, target) = fallback.backend_for(url, cancel.clone()).await?;
                op(backend, target, cancel).await
            }
        }
    }

    /// [`Self::recover`] for a slot the fallback does not serve: the fallback
    /// is refused by [`Self::configured_target`] and a connection runs under
    /// the same recovery loop.
    async fn recover_configured<T, F, Fut>(
        &self,
        url: &Url,
        cancel: Option<CancellationToken>,
        op: F,
    ) -> Result<T>
    where
        F: Fn(Arc<S3Backend>, ResolvedTarget, Option<CancellationToken>) -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        let (instance, target) = self.configured_target(url)?;
        self.recover_on(instance, target, cancel, op).await
    }

    /// The connection half of [`Self::recover`]: the acceptance witness and the
    /// promoting recovery loop around `op` on `instance`.
    async fn recover_on<T, F, Fut>(
        &self,
        instance: Arc<S3Instance>,
        target: ResolvedTarget,
        cancel: Option<CancellationToken>,
        op: F,
    ) -> Result<T>
    where
        F: Fn(Arc<S3Backend>, ResolvedTarget, Option<CancellationToken>) -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        let id = instance.connection_id.clone();
        let witness = AcceptanceWitness::take(&instance);
        self.connection_set
            .with_recovery_promoting_if(
                &id,
                || witness.proved(self),
                || witness.scope(op(instance.backend.clone(), target.clone(), cancel.clone())),
            )
            .await
    }

    /// Whether `instance` is still the installed instance for its connection —
    /// pointer identity, not a routing lookup, so a re-added connection's fresh
    /// instance does not answer for a retired one.
    fn instance_is_installed(&self, instance: &Arc<S3Instance>) -> bool {
        self.state
            .read()
            .instances
            .iter()
            .any(|installed| Arc::ptr_eq(installed, instance))
    }

    /// Route both ends of a `copy` or `rename`. Either end reached through the
    /// fallback refuses the whole operation, naming that end's bucket root,
    /// before any request is sent for the other.
    #[allow(clippy::type_complexity)]
    fn configured_pair(
        &self,
        source: &Url,
        destination: &Url,
    ) -> Result<(
        Arc<S3Instance>,
        ResolvedTarget,
        Arc<S3Instance>,
        ResolvedTarget,
    )> {
        let (source_route, source_target) = self.target(source)?;
        let (dest_route, dest_target) = self.target(destination)?;
        match (source_route, dest_route) {
            (S3Route::Connection(source_instance), S3Route::Connection(dest_instance)) => {
                Ok((source_instance, source_target, dest_instance, dest_target))
            }
            (S3Route::Fallback(fallback), _) => Err(fallback.refuse_mutation(source)),
            (_, S3Route::Fallback(fallback)) => Err(fallback.refuse_mutation(destination)),
        }
    }

    /// Refuse a connection request that carries a fallback layer key. Such a
    /// key on a connection would be ignored silently otherwise, and the
    /// operator would believe it took effect.
    fn refuse_fallback_keys(&self, config: &LayerConfig) -> Result<()> {
        if let Some(key) = config.keys().find(|key| is_anonymous_fallback_key(key)) {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "`{key}` is a layer key, not connection config; set it on \
                     [ovstorage.layers.{}]",
                    self.name
                ),
            ));
        }
        Ok(())
    }

    /// Resolve a `ConnectionKey` to its id, enforcing the target-plus-id
    /// routing contract (a request addressed to another target must not act on
    /// this layer's connection even if the id collides).
    fn checked_key_id(&self, key: &ConnectionKey) -> Result<ConnectionId> {
        if key.target != self.name {
            return Err(Error::new(ErrorCode::NotFound, "target layer not found"));
        }
        Ok(key.id.clone())
    }

    fn current_roots(&self) -> Vec<RootInfo> {
        let mut roots: Vec<RootInfo> = self.state.read().routes.roots().cloned().collect();
        roots.sort_by(|left, right| left.root.as_str().cmp(right.root.as_str()));
        roots
    }
}

#[cfg(test)]
mod root_reservation_tests {
    use super::*;

    fn test_layer() -> S3Layer {
        S3Layer {
            product_identity: Default::default(),
            name: "s3".into(),
            descriptor: kind_descriptor(),
            connection_set: Arc::new(ConnectionSet::with_defaults()),
            state: RwLock::new(S3LayerState {
                instances: Vec::new(),
                pending_roots: Vec::new(),
                routes: RouteTable::empty(),
                fallback: None,
            }),
            next_instance_counter: AtomicU64::new(0),
            replace_commit_seam: Mutex::new(None),
        }
    }

    #[tokio::test]
    async fn root_info_for_cached_matches_configured_and_anonymous_roots() {
        let mut config = identical_request().config;
        config.insert(
            "anonymous_fallback".into(),
            ConfigValue::Toml(r#"anonymous_fallback = ["s3"]"#.into()),
        );
        let layer = S3LayerFactory::default()
            .create_backend("assets", &config, None)
            .await
            .unwrap();
        let cx = Extensions::new();
        for (address, owner) in [
            ("s3://shared/scene.usd", Some("assets")),
            ("s3://other/scene.usd", None),
        ] {
            let url = address::parse(address).unwrap();
            let root = layer.root_info_for_cached(&url, &cx).unwrap().unwrap();
            assert_eq!(root, layer.root_info_for(&url, &cx, None).await.unwrap());
            assert_eq!(root.connection_id.is_some(), owner.is_some());
            assert_eq!(root.owning_target.as_deref(), owner);
        }
        let miss = address::parse("file:///scene.usd").unwrap();
        let err = layer.root_info_for_cached(&miss, &cx).unwrap().unwrap_err();
        assert_eq!(err.code(), ErrorCode::NoRoute);
    }

    #[test]
    fn in_flight_root_is_reserved_by_route_node_and_released_on_drop() {
        let layer = test_layer();
        let first = layer
            .reserve_root(&address::parse("s3://bucket").unwrap())
            .unwrap();
        let err = layer
            .reserve_root(&address::parse("s3://bucket/").unwrap())
            .err()
            .unwrap();
        assert_eq!(err.code(), ErrorCode::RouteConflict);
        drop(first);
        layer
            .reserve_root(&address::parse("s3://bucket/").unwrap())
            .unwrap();
    }

    fn identical_request() -> ConnectionRequest {
        let mut config = std::collections::HashMap::new();
        config.insert("bucket".into(), ConfigValue::String("shared".into()));
        config.insert("region".into(), ConfigValue::String("us-east-1".into()));
        // Unroutable endpoint: a unit test must never reach a real service, and
        // the driver's lenient verify parks on connection-refused rather than
        // erroring.
        config.insert(
            "endpoint".into(),
            ConfigValue::String("http://127.0.0.1:1".into()),
        );
        ConnectionRequest {
            backend_kind: "s3".into(),
            config,
            credentials: SecretBundle::default(),
            persist: false,
            display_name: None,
        }
    }

    /// The per-layer instance counter keeps byte-identical empty-credential
    /// configs on distinct trace/routing-only `BackendId`s. Runtime `add`
    /// refuses a duplicate root now, but the build-time seed path still admits
    /// identical configs (a Stack seeds one connection per layer, and two `s3`
    /// layers can name the same bucket), so the counter still matters.
    /// `instantiate_connection` is the shared path the seed and the runtime add
    /// both take; exercising it twice pins the counter without relying on the
    /// refused runtime duplicate.
    #[tokio::test]
    async fn instance_counter_distinguishes_byte_identical_configs() {
        let layer = test_layer();
        let first = layer
            .instantiate_connection(
                identical_request(),
                ConnectionSource::Runtime { persisted: false },
                None,
            )
            .await
            .unwrap();
        let second = layer
            .instantiate_connection(
                identical_request(),
                ConnectionSource::Runtime { persisted: false },
                None,
            )
            .await
            .unwrap();
        // Distinct connection identity (from `fresh_id`) and distinct backend
        // id (from the counter), even though the two configs are byte-identical.
        assert_ne!(first.connection_id, second.connection_id);
        assert_ne!(first.backend_id, second.backend_id);
        // The backend ids differ only in the trailing counter: their shared
        // fingerprint prefix confirms the configs really are byte-identical, so
        // it is the counter — not some incidental config difference — that
        // keeps them apart.
        let (first_prefix, first_counter) = first.backend_id.0.rsplit_once(':').unwrap();
        let (second_prefix, second_counter) = second.backend_id.0.rsplit_once(':').unwrap();
        assert_eq!(first_prefix, second_prefix);
        assert_eq!(first_counter, "0");
        assert_eq!(second_counter, "1");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn replacement_orders_events_before_a_concurrent_incumbent_removal() {
        use futures::{FutureExt, TryStreamExt};
        use std::sync::mpsc;

        let layer = Arc::new(test_layer());
        let incumbent = layer
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "s3".into(),
                    connection: identical_request(),
                }),
                None,
            )
            .await
            .unwrap();
        let mut updates = layer.connection_set.subscribe();
        let (entered, waiting) = mpsc::channel();
        let (resume, parked) = mpsc::channel();
        let parked = Mutex::new(parked);
        let weak = Arc::downgrade(&layer);
        *layer.replace_commit_seam.lock().unwrap() = Some(Arc::new(move || {
            assert!(weak.upgrade().unwrap().state.try_write().is_none());
            entered.send(()).unwrap();
            parked
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
        }));
        let replacing = tokio::spawn({
            let layer = layer.clone();
            let id = incumbent.id.clone();
            async move {
                layer
                    .replace_connection(
                        Request::new(ReplaceConnectionRequest {
                            key: ConnectionKey {
                                target: "s3".into(),
                                id,
                            },
                            connection: identical_request(),
                        }),
                        None,
                    )
                    .await
            }
        });
        waiting.recv_timeout(Duration::from_secs(5)).unwrap();

        let (started, removing) = mpsc::channel();
        let (finished, completion) = mpsc::channel();
        let removal = std::thread::spawn({
            let layer = layer.clone();
            let id = incumbent.id.clone();
            let runtime = tokio::runtime::Handle::current();
            move || {
                started.send(()).unwrap();
                let result = runtime.block_on(layer.remove_connection(
                    Request::new(ConnectionKey {
                        target: "s3".into(),
                        id,
                    }),
                    None,
                ));
                finished.send(()).unwrap();
                result
            }
        });
        removing.recv_timeout(Duration::from_secs(5)).unwrap();
        let early_completion = completion.recv_timeout(Duration::from_millis(100));
        let early_event = updates.try_next().now_or_never();
        resume.send(()).unwrap();

        let successor = tokio::time::timeout(Duration::from_secs(5), replacing)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        completion.recv_timeout(Duration::from_secs(5)).unwrap();
        let removal_error = removal.join().unwrap().unwrap_err();
        assert_eq!(removal_error.code(), ErrorCode::NotFound);
        assert!(matches!(
            early_completion,
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        assert!(
            early_event.is_none(),
            "removal must wait for the replacement commit"
        );
        assert_eq!(
            updates.try_next().await.unwrap().unwrap(),
            ConnectionChange::Added(successor.clone())
        );
        assert_eq!(
            updates.try_next().await.unwrap().unwrap(),
            ConnectionChange::Removed { id: incumbent.id }
        );
        assert_eq!(
            layer.current_roots()[0].connection_id.as_ref(),
            Some(&successor.id)
        );
    }

    #[tokio::test]
    async fn replacement_reports_ambiguous_when_incumbent_retirement_fails_after_commit() {
        let layer = Arc::new(test_layer());
        let incumbent = layer
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "s3".into(),
                    connection: identical_request(),
                }),
                None,
            )
            .await
            .unwrap();
        let (retired, cleanup) = std::sync::mpsc::channel::<
            std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
        >();
        let weak = Arc::downgrade(&layer);
        let id = incumbent.id.clone();
        *layer.replace_commit_seam.lock().unwrap() = Some(Arc::new(move || {
            // Model a missing registry entry at the post-swap retirement seam.
            let layer = weak.upgrade().unwrap();
            let cleanup = layer
                .connection_set
                .remove_connection_deferred(&id)
                .unwrap();
            retired.send(Box::pin(cleanup)).unwrap();
        }));

        let error = layer
            .replace_connection(
                Request::new(ReplaceConnectionRequest {
                    key: ConnectionKey {
                        target: "s3".into(),
                        id: incumbent.id.clone(),
                    },
                    connection: identical_request(),
                }),
                None,
            )
            .await
            .unwrap_err();
        cleanup.try_recv().unwrap().await;
        assert_eq!(error.code(), ErrorCode::CommitAmbiguous);
        let successor = layer.connection_set.list_connections().connections[0].clone();
        assert_ne!(successor.id, incumbent.id);
        assert_eq!(
            layer.current_roots()[0].connection_id.as_ref(),
            Some(&successor.id)
        );
    }
}

/// Advisory only: an operator who points a connection at a cloud
/// instance-metadata host chose to, and the request carries that operator's
/// own credential, so it is warned about rather than refused. The fallback,
/// whose hosts come from callers, refuses the same host outright.
fn warn_if_instance_metadata_endpoint(config: &S3Config) {
    if let Some(endpoint) = &config.endpoint
        && let Ok(url) = Url::parse(endpoint)
        && is_instance_metadata_url(&url)
    {
        warn!(
            endpoint = %origin_only(&url),
            bucket = %config.bucket,
            "the configured S3 endpoint is a cloud instance-metadata host"
        );
    }
}

/// Identity fingerprint over the connection's config and credential identity.
/// `BackendId` is trace-only; connection identity is the `ConnectionId`, and
/// credential identity is the driver's generation.
fn config_fingerprint(config: &S3Config, credentials: &SecretBundle) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"v2\0");
    hasher.update(config.bucket.as_bytes());
    hasher.update(b"\0");
    hasher.update(config.region.as_bytes());
    hasher.update(b"\0");
    hasher.update(config.endpoint.as_deref().unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(config.profile_name.as_deref().unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(config.compatibility.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update([config.force_path_style as u8]);
    hasher.update([config.force_request_payer as u8]);
    hasher.update(b"\0watch\0");
    hasher.update(config.sqs_queue_url.as_deref().unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(config.sqs_max_messages.to_le_bytes());
    hasher.update(config.sqs_wait_seconds.to_le_bytes());
    hasher.update(config.sqs_visibility_timeout.to_le_bytes());
    hasher.update(b"\0cred\0");
    for key in ["aws_access_key_id", "aws_session_token"] {
        hasher.update(key.as_bytes());
        hasher.update(b"=");
        if let Some(bytes) = credential_identity_bytes(credentials, key) {
            hasher.update(bytes);
        }
        hasher.update(b"\0");
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(16);
    for byte in digest.iter().take(8) {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn credential_identity_bytes<'a>(bundle: &'a SecretBundle, key: &str) -> Option<&'a [u8]> {
    match bundle.fields.get(key)? {
        SecretValue::Bytes(b) | SecretValue::File(b) => Some(&b.0),
        _ => None,
    }
}

#[async_trait]
impl Layer for S3Layer {
    fn name(&self) -> &str {
        &self.name
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        descriptor_to_layer_kind(&self.descriptor)
    }

    fn owned_targets(&self) -> Vec<String> {
        vec![self.name.clone()]
    }

    fn root_info_for_cached(&self, url: &Url, _cx: &Extensions) -> Option<Result<RootInfo>> {
        let state = self.state.try_read()?;
        Some(
            state
                .routes
                .lookup_quiet(url)
                .map(|(root, _)| attributed_root(root, &self.owned_targets(), self.name()))
                .ok_or_else(|| Error::new(ErrorCode::NoRoute, "no route matches address")),
        )
    }

    async fn root_info_for(
        &self,
        url: &Url,
        _cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<RootInfo> {
        bail_if_cancelled(&cancel)?;
        self.state
            .read()
            .routes
            .lookup(url)
            .map(|(root, _)| attributed_root(root, &self.owned_targets(), self.name()))
            .ok_or_else(|| Error::new(ErrorCode::NoRoute, "no route matches address"))
    }

    fn list_kinds(&self, _cx: &Extensions) -> Result<Vec<LayerKindDescriptor>> {
        Ok(vec![self.descriptor()])
    }

    async fn list_address_roots(
        &self,
        _cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
        bail_if_cancelled(&cancel)?;
        // Roots are fixed at connect time (config-derived; SQS watch never
        // changes them), so this is snapshot-only.
        Ok((
            RootInfoSnapshot {
                roots: self.current_roots(),
                updates: false,
            },
            None,
        ))
    }

    async fn stat(
        &self,
        request: Request<StatRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let options = request.input.options;
        self.recover(
            &request.input.address,
            cancel,
            move |backend, target, cancel| {
                let options = options.clone();
                async move { backend.stat(target, options, cancel).await }
            },
        )
        .await
    }

    async fn read(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        let options = request.input.options;
        self.recover(
            &request.input.address,
            cancel,
            move |backend, target, cancel| {
                let options = options.clone();
                async move { backend.read(target, options, cancel).await }
            },
        )
        .await
    }

    async fn write(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        // Writes consume their body / span multiple rounds, so they are not
        // run under the retry-once recovery loop; a credential error surfaces
        // to the caller. The acceptance an inline write earns still counts,
        // though — a connection whose `PutObject` the store answered has proved
        // its credentials as surely as any other operation.
        //
        // The fallback is refused first, before the witness is taken and
        // before the body is touched.
        let (instance, target) = self.configured_target(&request.input.address)?;
        let id = instance.connection_id.clone();
        let witness = AcceptanceWitness::take(&instance);
        let options = request.input.options;
        let body = request.input.body;
        self.connection_set
            .with_promotion_if(
                &id,
                || witness.proved(self),
                witness.scope(async move {
                    match body {
                        Body::Bytes(bytes) => {
                            instance.backend.write(target, bytes, options, cancel).await
                        }
                        Body::LocalFile(path) => {
                            let stream = body_stream_from_file(&path)?;
                            instance
                                .backend
                                .write_stream(target, stream, options, cancel)
                                .await
                        }
                        Body::Stream(stream) => {
                            instance
                                .backend
                                .write_stream(target, stream, options, cancel)
                                .await
                        }
                    }
                }),
            )
            .await
    }

    async fn write_stream(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        self.write(request, cancel).await
    }

    async fn write_redirect(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteRedirectBatch> {
        // Unlike the azure sibling this slot is witnessed, because on s3 it
        // reaches the store: a multipart redirect batch opens the upload with a
        // signed `CreateMultipartUpload` of our own before it presigns the part
        // URLs. A single-part batch presigns only, sends nothing, and earns
        // nothing — the per-operation evidence tells the two apart without this
        // slot having to classify itself.
        let (instance, target) = self.configured_target(&request.input.address)?;
        let id = instance.connection_id.clone();
        let witness = AcceptanceWitness::take(&instance);
        let options = request.input.options;
        self.connection_set
            .with_promotion_if(
                &id,
                || witness.proved(self),
                witness.scope(async move {
                    instance
                        .backend
                        .write_redirect(target, options, cancel)
                        .await
                }),
            )
            .await
    }

    async fn continue_write(
        &self,
        request: Request<ContinueWriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        // The staged path commits with a signed `CompleteMultipartUpload` of
        // our own, so the store's answer to that counts like any other.
        //
        // A single-redirect write leaves no evidence here, and the 2xx the
        // caller reports back is NOT a substitute. `results` is caller-supplied
        // and the caller is not always in-process — the broker takes it
        // straight off the wire — so a remote client could report a 200 it
        // never performed and flip an operator's shared connection to
        // `Authenticated` with no request leaving the process. A redirect-only
        // writer stays parked until some other operation reaches the store.
        //
        // The fallback is refused before the continuation is decoded.
        let (instance, target) = self.configured_target(&request.input.address)?;
        let id = instance.connection_id.clone();
        let witness = AcceptanceWitness::take(&instance);
        let (redirects, results) = (request.input.redirects, request.input.results);
        self.connection_set
            .with_promotion_if(
                &id,
                || witness.proved(self),
                witness.scope(async move {
                    instance
                        .backend
                        .continue_write(target, redirects, results, cancel)
                        .await
                }),
            )
            .await
    }

    async fn delete(
        &self,
        request: Request<DeleteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let options = request.input.options;
        self.recover_configured(
            &request.input.address,
            cancel,
            move |backend, target, cancel| {
                let options = options.clone();
                async move { backend.delete(target, options, cancel).await }
            },
        )
        .await
    }

    async fn list_stream(
        &self,
        request: Request<ListRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        let prefix = request.input.prefix;
        let backend_options = request.input.options;
        self.recover(&prefix, cancel, move |backend, target, cancel| {
            let options = backend_options.clone();
            async move {
                backend
                    .open_list_stream(target, options, cancel, true)
                    .await
            }
        })
        .await
    }

    async fn list_versions(
        &self,
        request: Request<ListVersionsRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        let options = request.input.options;
        self.recover(
            &request.input.address,
            cancel,
            move |backend, target, cancel| {
                let options = options.clone();
                async move { backend.list_versions(target, options, cancel).await }
            },
        )
        .await
    }

    async fn get_latest_version(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        self.recover(
            &request.input.address,
            cancel,
            move |backend, target, cancel| async move {
                backend.get_latest_version(target, cancel).await
            },
        )
        .await
    }

    async fn watch_directory(
        &self,
        request: Request<WatchDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ChangeStream> {
        // Establish the SQS subscription under `recover` (establishment is
        // replayable); mid-stream errors surface via the mapped stream. The
        // fallback has no identity to hold a subscription with and is refused.
        let options = request.input.options;
        let stream = self
            .recover_configured(
                &request.input.prefix,
                cancel,
                move |backend, target, cancel| {
                    let options = options.clone();
                    async move {
                        // S3 ignores `opts.poll_interval`: the SQS long-poll
                        // duration is config-only, so the coalescer negotiates
                        // over this connection-normalized cadence.
                        let effective_cadence =
                            Duration::from_secs(backend.config().sqs_wait_seconds.into());
                        backend
                            .watch_directory(target, options, effective_cadence, cancel)
                            .await
                    }
                },
            )
            .await?;
        Ok(ChangeStream::from_iter(
            stream.map(|event| event.and_then(backend_change_to_change)),
        ))
    }

    async fn create_directory(
        &self,
        request: Request<CreateDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        let options = request.input.options;
        self.recover_configured(
            &request.input.address,
            cancel,
            move |backend, target, cancel| {
                let options = options.clone();
                async move { backend.create_directory(target, options, cancel).await }
            },
        )
        .await
    }

    async fn delete_directory(
        &self,
        request: Request<DeleteDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let options = request.input.options;
        self.recover_configured(
            &request.input.address,
            cancel,
            move |backend, target, cancel| {
                let options = options.clone();
                async move { backend.delete_directory(target, options, cancel).await }
            },
        )
        .await
    }

    async fn copy(
        &self,
        request: Request<CopyRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        // Both ends are resolved before anything else: an address the fallback
        // serves is refused whichever end it sits on, and before any read of
        // the source.
        let (source_instance, source, dest_instance, destination) =
            self.configured_pair(&request.input.source, &request.input.destination)?;
        if !Arc::ptr_eq(&source_instance, &dest_instance) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "s3 does not support cross-connection copy",
            ));
        }
        let id = source_instance.connection_id.clone();
        let options = request.input.options;
        // Same evidence gate as `recover`; this slot resolves two instances of
        // its own, so it cannot route through that helper.
        let witness = AcceptanceWitness::take(&source_instance);
        self.connection_set
            .with_recovery_promoting_if(
                &id,
                || witness.proved(self),
                || {
                    let (instance, source, destination, options, cancel) = (
                        source_instance.clone(),
                        source.clone(),
                        destination.clone(),
                        options.clone(),
                        cancel.clone(),
                    );
                    witness.scope(async move {
                        instance
                            .backend
                            .copy(source, destination, options, cancel)
                            .await
                    })
                },
            )
            .await
    }

    async fn rename(
        &self,
        request: Request<RenameRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let (source_instance, source, dest_instance, destination) =
            self.configured_pair(&request.input.source, &request.input.destination)?;
        if !Arc::ptr_eq(&source_instance, &dest_instance) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "s3 does not support cross-connection rename",
            ));
        }
        let id = source_instance.connection_id.clone();
        let options = request.input.options;
        // Same evidence gate as `recover`; this slot resolves two instances of
        // its own, so it cannot route through that helper.
        let witness = AcceptanceWitness::take(&source_instance);
        self.connection_set
            .with_recovery_promoting_if(
                &id,
                || witness.proved(self),
                || {
                    let (instance, source, destination, options, cancel) = (
                        source_instance.clone(),
                        source.clone(),
                        destination.clone(),
                        options.clone(),
                        cancel.clone(),
                    );
                    witness.scope(async move {
                        instance
                            .backend
                            .rename(source, destination, options, cancel)
                            .await
                    })
                },
            )
            .await
    }

    async fn update_metadata(
        &self,
        request: Request<UpdateMetadataRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        let options = request.input.options;
        self.recover_configured(
            &request.input.address,
            cancel,
            move |backend, target, cancel| {
                let options = options.clone();
                async move { backend.update_metadata(target, options, cancel).await }
            },
        )
        .await
    }

    async fn check_access(
        &self,
        request: Request<CheckAccessRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<AccessDecision> {
        // Runs under recovery, but its SUCCESSES contribute no promotion
        // evidence: this slot asks the store what the caller may do by provoking
        // the answer, so a 200 it receives is the answer to its own question
        // rather than something the connection earned.
        //
        // Its REFUSALS still count, deliberately — see `EVIDENCE_SUPPRESSED`. A
        // 403 here is indistinguishable from a disabled key, and dropping it
        // would let a concurrent operation's earlier acceptance promote a dead
        // credential. The cost of that choice is real and is recorded at
        // `vetoes_promotion`.
        let operations = request.input.operations;
        self.recover(
            &request.input.address,
            cancel,
            move |backend, target, cancel| {
                let operations = operations.clone();
                without_promotion_evidence(async move {
                    backend.check_access(target, operations, cancel).await
                })
            },
        )
        .await
    }

    async fn probe(
        &self,
        request: Request<LayerConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        if request.input.target != self.name {
            return Err(Error::new(ErrorCode::NotFound, "target layer not found"));
        }
        // A probe is transient and side-effect-free: it validates the
        // prospective credentials but never registers the connection or
        // emits connection-change events.
        let mut req = request.input.connection;
        self.product_identity.apply(&mut req.config);
        if req.backend_kind != self.descriptor.kind {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "connection backend_kind '{}' does not match layer kind '{}'",
                    req.backend_kind, self.descriptor.kind
                ),
            ));
        }
        self.refuse_fallback_keys(&req.config)?;
        let config = config::parse_config(&req.config)?;
        warn_if_instance_metadata_endpoint(&config);
        let is_anonymous = credentials::resolve_bundle(&req.credentials)?.is_none();
        let capabilities = if is_anonymous {
            anonymous_capabilities()
        } else {
            s3_capabilities_for_config(Some(&config))
        };
        let driver = Arc::new(S3Driver::new(config.clone(), Arc::new(Mutex::new(None))));
        let now = SystemTime::now();
        let mut view = Connection {
            id: ConnectionId(fresh_id("s3")),
            backend_kind: self.descriptor.kind.clone(),
            display_name: req
                .display_name
                .clone()
                .unwrap_or_else(|| format!("S3 {}", config.bucket)),
            source: ConnectionSource::Runtime { persisted: false },
            capabilities,
            current_addresses: Vec::new(),
            auth_state: ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::NeverAuthenticated,
                last_attempt: None,
            },
            last_probed: None,
            access_mode: None,
            visible: None,
            // The preview row carries the same spellings contract the
            // registered row will, so a host can show "these URLs will also
            // resolve" before the caller commits.
            user_metadata: Self::spellings_metadata(&config),
            // This layer owns the connection, and its instance name is the
            // `ConnectionKey::target` that reaches it -- the same name
            // `owned_targets` reports and `remove_connection` gates on. Stamped
            // at construction so the row carries it wherever it goes, including
            // out of `ConnectionSet`'s change stream.
            owning_target: Some(self.name.clone()),
            realm: None,
        };
        let outcome = self
            .connection_set
            .probe_connection(driver, req.credentials, cancel)
            .await?;
        match outcome {
            ProbeOutcome::Authenticated { expires_at } => {
                view.auth_state = ConnectionAuthState::Authenticated {
                    last_authenticated_at: now,
                    expires_at,
                };
            }
            ProbeOutcome::Anonymous => {
                view.auth_state = ConnectionAuthState::Anonymous;
            }
            ProbeOutcome::NeedsInteractive { reason } => {
                view.auth_state = ConnectionAuthState::AwaitingAuth {
                    reason,
                    last_attempt: None,
                };
            }
            ProbeOutcome::Rejected { error } => {
                view.auth_state = ConnectionAuthState::AwaitingAuth {
                    reason: AuthReason::NeverAuthenticated,
                    last_attempt: Some(AuthAttempt {
                        at: now,
                        error: Some(error),
                    }),
                };
            }
            // Static keys never consume; unreachable, but handled honestly.
            ProbeOutcome::Unverifiable => {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    "probing this credential shape would consume a one-time credential; \
                     add the connection instead",
                ));
            }
        }
        view.last_probed = Some(now);
        // The advertised root derives from config — no RPC needed.
        view.current_addresses = vec![config.address_root];
        Ok(view)
    }

    async fn add_connection(
        &self,
        request: Request<LayerConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        if request.input.target != self.name {
            return Err(Error::new(ErrorCode::NotFound, "target layer not found"));
        }
        let mut connection = request.input.connection;
        let config = self.validate_connection_config(&mut connection)?;
        let _reservation = self.reserve_root(&config.address_root)?;
        let persist = connection.persist;
        let instance = self
            .instantiate_validated(
                connection,
                config,
                ConnectionSource::Runtime { persisted: persist },
                cancel,
            )
            .await?;
        let id = instance.connection_id.clone();
        self.install(instance);
        // Snapshot the (not-yet-announced) view BEFORE announcing so a
        // remove-on-`Added` subscriber cannot null it out between the announce
        // and this read; then announce now that the route is installed.
        let connection = self.connection_set.connection(&id).ok_or_else(|| {
            // Defensive rollback: an empty lookup would otherwise strand the
            // just-installed route as an orphan. Unreachable now that
            // `list_connections` hides deferred connections (so the id cannot
            // leak pre-announce), but "unreachable" invariants decay — mirror
            // nucleus's retained guard.
            let mut state = self.state.write();
            state
                .instances
                .retain(|instance| instance.connection_id != id);
            state.rebuild_routes();
            Error::new(
                ErrorCode::Internal,
                "add_connection did not create a connection",
            )
        })?;
        self.connection_set.announce_connection(&id);
        Ok(connection)
    }

    async fn replace_connection(
        &self,
        request: Request<ReplaceConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        let incumbent = self.checked_key_id(&request.input.key)?;
        if !self
            .state
            .read()
            .instances
            .iter()
            .any(|instance| instance.connection_id == incumbent)
        {
            return Err(Error::new(ErrorCode::NotFound, "connection not found"));
        }
        let mut connection = request.input.connection;
        let config = self.validate_connection_config(&mut connection)?;
        let _reservation = self.reserve_root_except(&config.address_root, Some(&incumbent))?;
        let persisted = connection.persist;
        let successor = self
            .instantiate_validated(
                connection,
                config,
                ConnectionSource::Runtime { persisted },
                cancel,
            )
            .await?;
        let successor_id = successor.connection_id.clone();
        // Capture the deferred row before publishing its route or announcing it.
        let Some(connection) = self.connection_set.connection(&successor_id) else {
            let _ = self
                .connection_set
                .unregister_connection(&successor_id)
                .await;
            return Err(Error::new(
                ErrorCode::Internal,
                "replace_connection did not create a connection",
            ));
        };
        let cleanup = {
            let mut state = self.state.write();
            if self.swap_installed(&mut state, &incumbent, successor) {
                #[cfg(test)]
                {
                    let seam = self.replace_commit_seam.lock().unwrap().clone();
                    if let Some(seam) = seam {
                        seam();
                    }
                }
                // Both events share the route-swap guard with explicit removal.
                // Durable-secret cleanup runs after releasing the guard.
                self.connection_set.announce_connection(&successor_id);
                Some(self.connection_set.remove_connection_deferred(&incumbent))
            } else {
                None
            }
        };
        let Some(cleanup) = cleanup else {
            self.connection_set
                .unregister_connection(&successor_id)
                .await?;
            return Err(Error::new(ErrorCode::NotFound, "connection not found"));
        };
        cleanup
            .map_err(|error| {
                Error::new(
                    ErrorCode::CommitAmbiguous,
                    format!(
                        "connection replaced, but incumbent retirement failed: {}",
                        error.message()
                    ),
                )
            })?
            .await;
        Ok(connection)
    }

    async fn list_connections(
        &self,
        _cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<(ConnectionSnapshot, Option<ConnectionUpdateStream>)> {
        bail_if_cancelled(&cancel)?;
        // Subscribe BEFORE snapshotting so a `ConnectionChange` emitted between
        // the two calls lands on the stream rather than being lost from both.
        let updates = self.connection_set.subscribe();
        Ok((self.connection_set.list_connections(), Some(updates)))
    }

    async fn remove_connection(
        &self,
        key: Request<ConnectionKey>,
        _cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let id = self.checked_key_id(&key.input)?;
        let cleanup = {
            // Serialize retirement with replacement's route and event commit.
            let mut state = self.state.write();
            let cleanup = self.connection_set.remove_connection_deferred(&id)?;
            state
                .instances
                .retain(|instance| instance.connection_id != id);
            state.rebuild_routes();
            cleanup
        };
        cleanup.await;
        Ok(())
    }

    async fn update_connection_credentials(
        &self,
        request: Request<UpdateConnectionCredentialsRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        let id = self.checked_key_id(&request.input.key)?;
        // The backend SHAPE is frozen at instantiate time, so a shape-changing
        // update is rejected with guidance in BOTH directions:
        //
        // - anonymous → credentialed: an anonymous connection built an
        //   `S3Backend::anonymous` (no signed clients, its own empty cell,
        //   read-only capabilities) that never reads the driver's live cell.
        //   Accepting credentials would activate an orphan cell and report
        //   `Authenticated` while every read stays unsigned.
        // - credentialed → anonymous (empty bundle): `obtain` maps an empty
        //   bundle to `Anonymous` and the set records the transition, but
        //   `activate` never clears the live cell — the backend would keep
        //   presigning with the PREVIOUS keys while the connection reports
        //   `Anonymous`.
        //
        // Both are a success-that-isn't; remove-and-re-add is the shape
        // change and constructs the correctly shaped client.
        let anonymous_instance = self
            .state
            .read()
            .instances
            .iter()
            .find(|instance| instance.connection_id == id)
            .map(|instance| instance.backend.is_anonymous());
        let empty_bundle = credentials::resolve_bundle(&request.input.credentials)?.is_none();
        match anonymous_instance {
            Some(true) => {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    "this s3 connection was added without credentials (anonymous, read-only); \
                     remove it and re-add it with credentials to attach them",
                ));
            }
            Some(false) if empty_bundle => {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    "this s3 connection was added with credentials; updating with an empty \
                     bundle cannot detach them — remove it and re-add it without credentials \
                     for anonymous access",
                ));
            }
            _ => {}
        }
        // obtain → verify → activate installs the proven keys into the live
        // cell the backend's SDK clients read; roots are config-derived and
        // unchanged, so no re-discovery.
        self.connection_set
            .update_credentials(&id, request.input.credentials, cancel)
            .await?;
        self.connection_set
            .connection(&id)
            .ok_or_else(|| Error::new(ErrorCode::NotFound, "connection not found"))
    }

    async fn authenticate_connection(
        &self,
        request: Request<AuthenticateRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<AuthEventStream> {
        let id = self.checked_key_id(&request.input.key)?;
        self.connection_set
            .authenticate(&id, request.input.capability, cancel)
            .await
    }

    async fn update_connection_attributes(
        &self,
        request: Request<UpdateConnectionAttributesRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        let id = self.checked_key_id(&request.input.key)?;
        let patch = request.input.patch;
        // Fail closed on patch fields this layer cannot store/enforce (the
        // http layer's rule): silently dropping a requested restriction
        // (`access_mode: read-only`, `visible: false`) while returning Ok
        // would let a caller mistake an ignored restriction for an applied
        // one. Rejected BEFORE any part of the patch applies, so a mixed
        // patch cannot be half-honored.
        if patch.access_mode.is_some() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "the s3 backend does not support updating 'access_mode'",
            ));
        }
        if patch.visible.is_some() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "the s3 backend does not support updating 'visible'",
            ));
        }
        self.connection_set.update_attributes(
            &id,
            patch.display_name,
            patch.user_metadata.into_iter().collect(),
        )
    }
}

#[cfg(test)]
mod user_metadata_declaration_tests {
    use super::*;

    /// This kind's `supports_user_metadata` declaration is what a host reads to
    /// decide whether to compose its attribution layer over this backend's
    /// branch. Asserted here, in the crate that owns the answer, because a host
    /// crate cannot reach it: a plugin crate may not depend on a host-side
    /// crate, and two plugin rlibs in one test binary are a duplicate-symbol
    /// link error under `rust-lld`.
    ///
    /// Flipping it is a behaviour change for every host that loads this plugin —
    /// stores `x-amz-meta-*` on `PutObject`, on multipart, and signed into a presign.
    #[test]
    fn s3_declares_its_user_metadata_support() {
        let descriptor = kind_descriptor();
        assert_eq!(descriptor.kind, "s3");
        assert!(
            descriptor.supports_user_metadata,
            "s3's user-metadata declaration changed; a host composes its \
             attribution layer from it"
        );
    }
}
