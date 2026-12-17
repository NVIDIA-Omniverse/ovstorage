// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Native ABI-v2 `Layer` for the Hugging Face Hub backend (RFC-0066).
//!
//! A single [`HfLayer`] owns its connections and routes addresses to the
//! right [`HfBackend`] instance by longest prefix. Connection *lifecycle* is
//! delegated to a generic [`ConnectionSet<HfDriver>`]; the layer keeps only
//! the routing state. Roots are config-derived (`hf://{plural}/{repo_id}/`)
//! and fixed at connect time, so `list_address_roots` is snapshot-only.
//!
//! The read slots, `write`, `write_stream`, `delete`, `copy`, `rename` and
//! `watch_directory` are implemented. `watch_directory` follows a Storage
//! Bucket's change feed on a connection that carries a token; on a
//! repository connection and on a bucket connection added without a token
//! it answers `ErrorCode::Unsupported` before the prefix, the options or
//! the wire is touched. `copy` and `rename` act within one connection, a
//! Storage Bucket or a repository on a branch, that carries a token and may
//! mutate; `write_stream` is the write on every connection that may mutate.
//! On a connection that may not mutate `copy`, `rename` and `write_stream`
//! answer `ErrorCode::Unsupported` before the request's addresses, its body
//! or the wire is touched, matching the bits [`crate::capabilities_for`]
//! leaves false; an anonymous connection answers the same for `write` and
//! `delete`. Every other mutating slot keeps the `Layer` trait default,
//! which answers `ErrorCode::Unsupported` on a leaf backend.
//!
//! No answer of this layer's own to a streamed write is `Unsupported` once
//! its stream was pulled, so a Hub refusal never makes an emulated copy or
//! rename read as not performed after its source was read; an error the
//! stream itself yields keeps the code its source gave it.
//!
//! `write`, `write_stream`, a bucket `rename` and a repository `copy` and
//! `rename` run once under the connection set's promotion-only dispatch;
//! `delete` and a bucket `copy` run under the replayable recovery loop. A
//! write's body is consumed once. A bucket rename is two batches, and a
//! replay after the copy landed would misread the source. A repository
//! rename is one commit, and a replay after it landed would look up a
//! source its own commit moved; a repository copy replayed under
//! `IfDestExists::Fail` would answer `AlreadyExists` to its own commit.
//!
//! A retry layer above may still repeat a `copy` or a `rename` that failed
//! with a retryable code. A bucket rename fails retryably only up to and
//! including its copy batch, and the repeat converges; a failure after the
//! copy was confirmed is `CommitAmbiguous`. A repository copy or rename
//! answers no retryable code while a commit's fate is unknown: a commit
//! whose answer was lost is settled against the branch head or reported
//! `CommitAmbiguous`. Nor does either answer `Unsupported` for a commit the
//! Hub refused or for one whose fate is unknown, and a repository rename
//! within one connection that may mutate answers it on no path, so a layer
//! that emulates on that code never turns a rename the Hub refused into a
//! copy and a delete. A repository copy's one `Unsupported` is the decline of a regular
//! source; it follows a commit only when that commit applied nothing and
//! the judgement at the new head finds the source replaced by a regular
//! file.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use async_trait::async_trait;
use ovstorage_plugin::connection::{ConnectionSet, ProbeOutcome};
use ovstorage_plugin::content_cache::reqwest::parallel::LayerPartLimits;
use ovstorage_plugin::*;
use parking_lot::RwLock;

use crate::driver::{HfDriver, validate_credentials};
use crate::promotion::{OperationEvidence, with_operation_evidence};
use crate::{
    HfBackend, HfConnectionConfig, build_http_client, build_http_clients, capabilities_for,
    kind_descriptor,
};

/// `BackendFactory` the `ovstorage_layer_plugin!` macro instantiates. Holds
/// the static kind descriptor; every built layer owns its own `ConnectionSet`
/// and longest-prefix route table.
pub struct HfLayerFactory {
    descriptor: StorageBackendKindDescriptor,
}

impl Default for HfLayerFactory {
    fn default() -> Self {
        Self {
            descriptor: kind_descriptor(),
        }
    }
}

#[async_trait]
impl BackendFactory for HfLayerFactory {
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
        let layer = Arc::new(HfLayer {
            product_identity,
            name: name.to_string(),
            descriptor: self.descriptor.clone(),
            part_limits: LayerPartLimits::default(),
            connection_set: Arc::new(ConnectionSet::with_defaults()),
            state: RwLock::new(HfLayerState {
                instances: Vec::new(),
                routes: RouteTable::empty(),
            }),
            next_instance_counter: AtomicU64::new(0),
        });
        // Layer-config seeds are anonymous; credentials arrive via connections.
        if config.keys().any(|key| {
            !matches!(
                key.as_str(),
                ovstorage_plugin::content_cache::URL_KEY
                    | ovstorage_plugin::content_cache::TLS_VERIFY_KEY
            )
        }) {
            let request = ConnectionRequest {
                backend_kind: self.descriptor.kind.clone(),
                config: config.clone(),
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
            if let Err(error) = layer.install(instance) {
                let _ = layer.connection_set.unregister_connection(&id).await;
                return Err(error);
            }
            // Route installed → announce.
            layer.connection_set.announce_connection(&id);
        }
        Ok(layer)
    }
}

/// Native ABI-v2 `Layer` for the Hugging Face Hub backend.
pub(crate) struct HfLayer {
    part_limits: LayerPartLimits,
    product_identity: ovstorage_plugin::product_identity::ProductIdentity,
    name: String,
    descriptor: StorageBackendKindDescriptor,
    /// Owns connection identity + auth lifecycle. The layer keeps
    /// [`Self::state`] only for longest-prefix routing + `with_recovery`.
    connection_set: Arc<ConnectionSet<HfDriver>>,
    /// Connections and the longest-prefix route table derived from them,
    /// under a single lock so a mutation and its route-table rebuild publish
    /// atomically.
    state: RwLock<HfLayerState>,
    /// Disambiguates trace/routing-only `BackendId`s for byte-identical
    /// configs; connection identity is the `ConnectionId`.
    next_instance_counter: AtomicU64,
}

struct HfLayerState {
    instances: Vec<Arc<HfInstance>>,
    routes: RouteTable<Arc<HfInstance>>,
}

/// One backend instance serving one connection (one repository).
struct HfInstance {
    connection_id: ConnectionId,
    backend_id: BackendId,
    backend: Arc<HfBackend>,
    roots: Vec<RootInfo>,
    /// Whether the connection was added without credentials. The backend
    /// SHAPE is the same either way (only the live cell differs), but the
    /// anonymous/tokened distinction is frozen here so credential updates can
    /// refuse a shape change whose halves the live cell cannot express.
    anonymous: bool,
}

/// The refusal a mutating slot answers on a connection added without a
/// token, before its body or the wire is touched: the frozen shape has no
/// credential a commit or a bucket batch could carry, and the advertised set
/// said so. The next action names the root kind the token must be scoped to.
fn refuse_anonymous_mutation(instance: &HfInstance, op: &str) -> Result<()> {
    if !instance.anonymous {
        return Ok(());
    }
    let root_kind = if instance.backend.config.repo_type.is_bucket() {
        "Storage Bucket"
    } else {
        "repository"
    };
    Err(Error::new(
        ErrorCode::Unsupported,
        format!("this huggingface connection was added without a token, so it cannot {op}"),
    )
    .with_next_action(format!(
        "add the connection with a write-scoped token to modify the {root_kind}"
    )))
}

/// The refusals of a connection that may not mutate, before the request's
/// addresses, options or body are judged: a connection without a token,
/// then the configuration's own refusal (`read_only`, or for a repository a
/// revision that is not a branch). This is the predicate
/// [`crate::capabilities_for`] widens the advertised set on, so a root that
/// does not advertise a mutating slot answers `Unsupported` for it. `verb`
/// is what an anonymous connection is told it cannot do.
fn require_writable(instance: &HfInstance, verb: &str) -> Result<()> {
    refuse_anonymous_mutation(instance, verb)?;
    match instance.backend.config.mutation_refusal() {
        Some(refusal) => Err(refusal),
        None => Ok(()),
    }
}

/// The refusal `watch_directory` answers on a root that does not advertise
/// it, before the prefix, the options or the wire is touched: a repository,
/// for which the Hub publishes no change feed, and a Storage Bucket
/// connection added without a token, on which a change stream has not been
/// observed. This is the predicate [`crate::capabilities_for`] raises the
/// watch set on.
fn refuse_unwatchable(instance: &HfInstance) -> Result<()> {
    if !instance.backend.config.repo_type.is_bucket() {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "huggingface repository connections do not support watch_directory: the Hub \
             publishes a change feed for Storage Buckets only",
        ));
    }
    if instance.anonymous {
        return Err(Error::new(
            ErrorCode::Unsupported,
            "this huggingface bucket connection was added without credentials (anonymous) \
             and does not watch; remove it and re-add it with a token to watch the bucket",
        ));
    }
    Ok(())
}

/// Longest-prefix route table over the current instance set.
fn build_routes(instances: &[Arc<HfInstance>]) -> RouteTable<Arc<HfInstance>> {
    let items: Vec<(RootInfo, Arc<HfInstance>)> = instances
        .iter()
        .flat_map(|instance| {
            instance
                .roots
                .iter()
                .cloned()
                .map(|root| (root, instance.clone()))
                .collect::<Vec<_>>()
        })
        .collect();
    RouteTable::build(items)
}

/// The `user_metadata` every connection row derived from `config` carries:
/// the repository's ordinary Hub-URL spellings under
/// [`ACCEPTED_URL_SPELLINGS_METADATA_KEY`], so an alias wrapper above can
/// auto-generate hidden alias rules for them. Shared by
/// `instantiate_connection` and `probe` — like `owning_target`, the contract
/// is stamped on BOTH row-construction sites, so the preview row a probe
/// returns matches the row the subsequent add produces.
fn spellings_metadata(config: &HfConnectionConfig) -> UserMetadata {
    let mut user_metadata = UserMetadata::new();
    let url_spellings = config.alternate_url_prefixes();
    if !url_spellings.is_empty() {
        user_metadata.insert(
            ACCEPTED_URL_SPELLINGS_METADATA_KEY.to_string(),
            encode_url_spellings(&url_spellings),
        );
    }
    user_metadata
}

impl HfLayer {
    /// Build a connection: parse the config, wire the shared live-token cell
    /// into an [`HfBackend`] + [`HfDriver`] pair, hand the driver to the
    /// `ConnectionSet` (which validates and owns the lifecycle), then publish
    /// the config-derived root via `set_addresses`.
    ///
    /// Roots are published unconditionally (even for a parked `AwaitingAuth`
    /// connection): they derive from config, not from auth-gated discovery,
    /// so callers can still locate and re-credential a parked connection.
    async fn instantiate_connection(
        &self,
        mut request: ConnectionRequest,
        source: ConnectionSource,
        cancel: Option<CancellationToken>,
    ) -> Result<Arc<HfInstance>> {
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
        let config = HfConnectionConfig::from_request(&request)?;
        let anonymous = validate_credentials(&request.credentials)?.is_none();
        let counter = self.next_instance_counter.fetch_add(1, Ordering::Relaxed);
        let backend_id = BackendId(format!("huggingface:{}:{counter}", config.address_root));

        // The live cell starts empty; the `ConnectionSet` grant path
        // (obtain → verify → activate) installs the proven token, and the
        // backend re-reads the cell per request. The driver shares the
        // backend's direct client: credential verification never rides the
        // content cache.
        let clients = build_http_clients(&config)?;
        let live_token = Arc::new(RwLock::new(None));
        // The driver raises this each time it installs a token; the
        // backend's bucket watch reopens its stream under the new one.
        let token_changed = crate::watch::token_signal();
        let driver = Arc::new(
            HfDriver::new(config.clone(), clients.direct.clone(), live_token.clone())
                .with_token_signal(token_changed.clone()),
        );
        let backend = Arc::new(HfBackend::new(
            config.clone(),
            clients,
            live_token,
            token_changed,
            &self.part_limits,
        ));
        let capabilities = capabilities_for(&config, anonymous);

        let connection_id = ConnectionId(fresh_id("huggingface"));
        let display_name = request.display_name.clone().unwrap_or_else(|| {
            format!(
                "Hugging Face: {}/{}",
                config.repo_type.plural(),
                config.repo_id
            )
        });
        let connection = Connection {
            access_mode: None,
            visible: None,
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
            user_metadata: spellings_metadata(&config),
            // This layer owns the connection, and its instance name is the
            // `ConnectionKey::target` that reaches it — the same name
            // `owned_targets` reports and `remove_connection` gates on.
            owning_target: Some(self.name.clone()),
            realm: None,
        };
        // `ConnectionSet` validates (via the driver) and records auth state; a
        // soft obtain/verify failure parks the connection (`AwaitingAuth`)
        // instead of erroring, so one expired token cannot stop a host from
        // starting. `Added` is deferred until the caller installs the route
        // and calls `announce_connection`.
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

        Ok(Arc::new(HfInstance {
            connection_id,
            backend_id,
            backend,
            roots: vec![root],
            anonymous,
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
            // The resolve endpoint and the CDN both honor `Range`.
            range_read_strategy: RangeReadStrategy::Native,
            source: route_source,
            visible: true,
            visibility: AddressVisibility::Visible,
            alias_state: None,
            icon: self.descriptor.icon.clone(),
            user_metadata: UserMetadata::new(),
        }
    }

    /// Push an instance and republish the derived route table atomically.
    ///
    /// A caller-facing prefix another connection already serves is refused
    /// with `RouteConflict` rather than installed: `RouteTable::build` would
    /// shadow the duplicate with only a warning, leaving the second
    /// connection registered but permanently unroutable. Roots carry no
    /// revision, so two connections to one repository collide even with
    /// different `revision` configs — intended; alternate revisions ride as
    /// address pins on one connection.
    fn install(&self, instance: Arc<HfInstance>) -> Result<()> {
        let mut state = self.state.write();
        if let Some(clash) = state.instances.iter().find_map(|existing| {
            existing.roots.iter().find(|root| {
                instance
                    .roots
                    .iter()
                    .any(|new| address::same_node(&new.root, &root.root))
            })
        }) {
            // Name only the origin: a display name is free-form caller text
            // the shared redaction pass does not inspect.
            return Err(Error::new(
                ErrorCode::RouteConflict,
                format!(
                    "another connection already serves an address prefix on '{}'",
                    ovstorage_plugin::redact::origin_only(&clash.root)
                ),
            ));
        }
        state.instances.push(instance);
        state.routes = build_routes(&state.instances);
        Ok(())
    }

    /// Whether `instance` is still the one installed for its connection: an
    /// operation resolved against a retired instance must not vindicate
    /// whatever is registered now.
    fn instance_is_installed(&self, instance: &Arc<HfInstance>) -> bool {
        self.state
            .read()
            .instances
            .iter()
            .any(|installed| Arc::ptr_eq(installed, instance))
    }

    fn target(&self, url: &Url) -> Result<(Arc<HfInstance>, ResolvedTarget)> {
        let instance = self
            .state
            .read()
            .routes
            .lookup(url)
            .map(|(_, instance)| instance.clone())
            .ok_or_else(|| Error::new(ErrorCode::NoRoute, "no route matches address"))?;
        let target = ResolvedTarget {
            backend_id: instance.backend_id.clone(),
            resolved_address: url.clone(),
        };
        Ok((instance, target))
    }

    /// Route `url` to its instance and run `op` under the connection's
    /// data-path recovery loop. With `HfDriver::refresh` unsupported the
    /// recovery half degrades to classify-and-surface, which is correct for a
    /// static bearer. `op` must be replayable (every read slot is, and so is
    /// `delete`, whose request carries no body).
    async fn recover<T, F, Fut>(&self, url: &Url, op: F) -> Result<T>
    where
        F: Fn(Arc<HfInstance>, ResolvedTarget) -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        let (instance, target) = self.target(url)?;
        let id = instance.connection_id.clone();
        self.connection_set
            .with_recovery(&id, || op(instance.clone(), target.clone()))
            .await
    }

    /// Run `op` once, outside the replaying recovery loop. The Hub's answers
    /// to it still count as credential evidence, under the shared promotion
    /// bookkeeping: acceptance is credited to this operation's own sink,
    /// installed around it, so a neighbour's request on the same connection
    /// vindicates nothing; a `401` to anyone bumps the connection's refusal
    /// epoch, so a bearer revoked between two requests of this operation
    /// withholds the promotion the earlier request would have earned; and
    /// the instance that ran the operation must still be the one installed.
    async fn run_once<T, Fut>(&self, instance: &Arc<HfInstance>, op: Fut) -> Result<T>
    where
        Fut: std::future::Future<Output = Result<T>>,
    {
        let id = instance.connection_id.clone();
        let evidence = Arc::new(OperationEvidence::default());
        let epoch_before = instance.backend.refusal_epoch();
        let witness = {
            let instance = instance.clone();
            let evidence = evidence.clone();
            move || {
                evidence.require_installed("huggingface")
                    && evidence.saw_acceptance()
                    && instance.backend.refusal_epoch() == epoch_before
                    && self.instance_is_installed(&instance)
            }
        };
        self.connection_set
            .with_promotion_if(&id, witness, with_operation_evidence(evidence, op))
            .await
    }

    /// A write on a routed instance: the anonymous refusal, then the
    /// backend write under [`Self::run_once`]. A write consumes its body
    /// (bytes moved, a file handed over, a stream pulled), so it is never
    /// replayed.
    async fn dispatch_write(
        &self,
        instance: Arc<HfInstance>,
        target: ResolvedTarget,
        input: WriteRequest,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        refuse_anonymous_mutation(&instance, "write")?;
        let backend = instance.backend.clone();
        let WriteRequest { body, options, .. } = input;
        self.run_once(&instance, async move {
            backend.write(target, body, options, cancel).await
        })
        .await
    }

    /// Both ends of a copy or rename on one connection that may mutate, a
    /// Storage Bucket or a repository: the instance and the two targets. An
    /// address that routes nowhere is `NoRoute`; ends on two connections are
    /// `Unsupported`, as is every connection [`require_writable`] refuses.
    /// The two ends are one connection when they route to the same
    /// instance: two connections to one repository cannot be installed, and
    /// a retired instance is not the installed one. Nothing here sends a
    /// request.
    fn transfer_pair(
        &self,
        source: &Url,
        destination: &Url,
        op: &str,
    ) -> Result<(Arc<HfInstance>, ResolvedTarget, ResolvedTarget)> {
        let (source_instance, source) = self.target(source)?;
        let (dest_instance, destination) = self.target(destination)?;
        if !Arc::ptr_eq(&source_instance, &dest_instance) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                format!("huggingface does not support cross-connection {op}"),
            ));
        }
        require_writable(&source_instance, op)?;
        Ok((source_instance, source, destination))
    }

    /// Resolve a `ConnectionKey` to its id, enforcing the target-plus-id
    /// routing contract.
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

#[async_trait]
impl Layer for HfLayer {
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
        // Roots are fixed at connect time (config-derived): snapshot-only,
        // no dynamic-root stream.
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
        self.recover(&request.input.address, move |instance, target| {
            let options = options.clone();
            let cancel = cancel.clone();
            async move { instance.backend.stat(target, options, cancel).await }
        })
        .await
    }

    async fn read(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        let options = request.input.options;
        self.recover(&request.input.address, move |instance, target| {
            let options = options.clone();
            let cancel = cancel.clone();
            async move { instance.backend.read(target, options, cancel).await }
        })
        .await
    }

    async fn list_stream(
        &self,
        request: Request<ListRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        let prefix = request.input.prefix;
        let backend_options = request.input.options;
        let recursive = backend_options.recursive;
        let stream_cancel = cancel.clone();
        // The fold runs in the mode the root advertises: a repository has
        // real directories, a Storage Bucket is a flat namespace whose
        // prefixes the fold infers from byte-sorted pages (the bucket tree
        // sorts by path, which is that order). The bit is read from the
        // instance that opens the stream, so a route rebound mid-call cannot
        // pair one root's pages with another root's fold mode.
        let (stream, has_real_directories) = self
            .recover(&prefix, move |instance, target| {
                let options = backend_options.clone();
                let cancel = cancel.clone();
                async move {
                    let has_real_directories = instance
                        .roots
                        .first()
                        .is_some_and(|root| root.capabilities.has_real_directories);
                    let stream = instance
                        .backend
                        .list_stream(target, options, cancel)
                        .await?;
                    Ok((stream, has_real_directories))
                }
            })
            .await?;
        Ok(cancel_list_stream(
            Box::pin(IncrementalListFold::new(
                stream,
                &prefix,
                has_real_directories,
                recursive,
            )),
            stream_cancel,
        ))
    }

    async fn list_versions(
        &self,
        request: Request<ListVersionsRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        // The backend walks the Hub's commit history, following the `Link`
        // cursor privately; the layer streams the collected history.
        let options = request.input.options.clone();
        let stream_cancel = cancel.clone();
        let items = self
            .recover(&request.input.address, move |instance, target| {
                let options = options.clone();
                let cancel = cancel.clone();
                async move {
                    instance
                        .backend
                        .list_versions(target, options, cancel)
                        .await
                }
            })
            .await?;
        Ok(cancel_list_stream(
            Box::pin(futures::stream::iter(items.into_iter().map(Ok))),
            stream_cancel,
        ))
    }

    async fn get_latest_version(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        self.recover(&request.input.address, move |instance, target| {
            let cancel = cancel.clone();
            async move { instance.backend.get_latest_version(target, cancel).await }
        })
        .await
    }

    async fn write(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        let (instance, target) = self.target(&request.input.address)?;
        self.dispatch_write(instance, target, request.input, cancel)
            .await
    }

    async fn write_stream(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        let (instance, target) = self.target(&request.input.address)?;
        // Only a connection that may mutate advertises the slot; on one, it
        // is the write, whatever the body kind.
        require_writable(&instance, "write")?;
        self.dispatch_write(instance, target, request.input, cancel)
            .await
    }

    async fn delete(
        &self,
        request: Request<DeleteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let (instance, _) = self.target(&request.input.address)?;
        refuse_anonymous_mutation(&instance, "delete")?;
        let options = request.input.options;
        self.recover(&request.input.address, move |instance, target| {
            let options = options.clone();
            let cancel = cancel.clone();
            async move { instance.backend.delete(target, options, cancel).await }
        })
        .await
    }

    async fn copy(
        &self,
        request: Request<CopyRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        let CopyRequest {
            source,
            destination,
            options,
        } = request.input;
        let (instance, source, destination) = self.transfer_pair(&source, &destination, "copy")?;
        if !instance.backend.config.repo_type.is_bucket() {
            // Run once: a replay under `IfDestExists::Fail` would answer
            // `AlreadyExists` to the commit the first run landed.
            let backend = instance.backend.clone();
            return self
                .run_once(&instance, async move {
                    backend
                        .repo_copy(source, destination, options, cancel)
                        .await
                })
                .await;
        }
        let id = instance.connection_id.clone();
        // Replayable: every request a bucket copy sends is idempotent, and
        // its one batch line names content by hash, so a replay lands the
        // same state.
        self.connection_set
            .with_recovery(&id, || {
                let (instance, source, destination, options, cancel) = (
                    instance.clone(),
                    source.clone(),
                    destination.clone(),
                    options.clone(),
                    cancel.clone(),
                );
                async move {
                    instance
                        .backend
                        .bucket_copy(source, destination, options, cancel)
                        .await
                }
            })
            .await
    }

    async fn rename(
        &self,
        request: Request<RenameRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let RenameRequest {
            source,
            destination,
            options,
        } = request.input;
        let (instance, source, destination) =
            self.transfer_pair(&source, &destination, "rename")?;
        // Run once, on either root kind: a replay after a bucket's copy
        // batch or a repository's commit landed would look the source up
        // again, find it gone or changed, and misreport a rename that is
        // half done or finished.
        let backend = instance.backend.clone();
        self.run_once(&instance, async move {
            if backend.config.repo_type.is_bucket() {
                backend
                    .bucket_rename(source, destination, options, cancel)
                    .await
            } else {
                backend
                    .repo_rename(source, destination, options, cancel)
                    .await
            }
        })
        .await
    }

    async fn watch_directory(
        &self,
        request: Request<WatchDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ChangeStream> {
        let WatchDirectoryRequest { prefix, options } = request.input;
        let (instance, _) = self.target(&prefix)?;
        refuse_unwatchable(&instance)?;
        let stream = self
            .recover(&prefix, move |instance, target| {
                let (options, cancel) = (options.clone(), cancel.clone());
                async move {
                    instance
                        .backend
                        .watch_directory(target, options, cancel)
                        .await
                }
            })
            .await?;
        Ok(ChangeStream::from_iter(
            stream.map(|event| event.and_then(backend_change_to_change)),
        ))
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
        // prospective credentials but never registers the connection or emits
        // connection-change events.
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
        let config = HfConnectionConfig::from_request(&req)?;
        let is_anonymous = validate_credentials(&req.credentials)?.is_none();
        let capabilities = capabilities_for(&config, is_anonymous);
        let driver = Arc::new(HfDriver::new(
            config.clone(),
            build_http_client(
                crate::endpoint_is_cleartext_loopback(&config.endpoint),
                config.product_token.as_deref(),
            )?,
            Arc::new(RwLock::new(None)),
        ));
        let now = SystemTime::now();
        let mut view = Connection {
            access_mode: None,
            visible: None,
            id: ConnectionId(fresh_id("huggingface")),
            backend_kind: self.descriptor.kind.clone(),
            display_name: req.display_name.clone().unwrap_or_else(|| {
                format!(
                    "Hugging Face: {}/{}",
                    config.repo_type.plural(),
                    config.repo_id
                )
            }),
            source: ConnectionSource::Runtime { persisted: false },
            capabilities,
            current_addresses: Vec::new(),
            auth_state: ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::NeverAuthenticated,
                last_attempt: None,
            },
            last_probed: None,
            user_metadata: spellings_metadata(&config),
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
                debug_assert!(is_anonymous);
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
            // A static token is never one-time-consuming; unreachable, but
            // handled honestly.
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
        let persist = request.input.connection.persist;
        let instance = self
            .instantiate_connection(
                request.input.connection,
                ConnectionSource::Runtime { persisted: persist },
                cancel,
            )
            .await?;
        let id = instance.connection_id.clone();
        if let Err(error) = self.install(instance) {
            // Roll back the registered-but-unannounced connection so a
            // refused route does not strand an orphan row.
            let _ = self.connection_set.unregister_connection(&id).await;
            return Err(error);
        }
        // Snapshot the (not-yet-announced) view BEFORE announcing, then
        // announce now that the route is installed.
        let connection = self.connection_set.connection(&id).ok_or_else(|| {
            // Defensive rollback: an empty lookup would otherwise strand the
            // just-installed route as an orphan.
            let mut state = self.state.write();
            state
                .instances
                .retain(|instance| instance.connection_id != id);
            state.routes = build_routes(&state.instances);
            Error::new(
                ErrorCode::Internal,
                "add_connection did not create a connection",
            )
        })?;
        self.connection_set.announce_connection(&id);
        Ok(connection)
    }

    async fn list_connections(
        &self,
        _cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<(ConnectionSnapshot, Option<ConnectionUpdateStream>)> {
        bail_if_cancelled(&cancel)?;
        // Subscribe BEFORE snapshotting so a change emitted between the two
        // calls lands on the stream rather than being lost from both.
        let updates = self.connection_set.subscribe();
        Ok((self.connection_set.list_connections(), Some(updates)))
    }

    async fn remove_connection(
        &self,
        key: Request<ConnectionKey>,
        _cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let id = self.checked_key_id(&key.input)?;
        self.connection_set.remove_connection(&id).await?;
        // One write guard unpublishes the instance and the route table that
        // held it atomically; both drop after the guard is released, so the
        // backend's teardown (the removal of hf-xet's staging directory, a
        // filesystem walk) never runs under the route-table lock. The
        // connection's watches are ended first: dropping the instance ends
        // them only when nothing else holds a clone of its backend.
        let unpublished = {
            let mut state = self.state.write();
            let (removed, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut state.instances)
                .into_iter()
                .partition(|instance| instance.connection_id == id);
            state.instances = kept;
            let rebuilt = build_routes(&state.instances);
            let routes = std::mem::replace(&mut state.routes, rebuilt);
            (removed, routes)
        };
        for instance in &unpublished.0 {
            instance.backend.close_watches();
        }
        drop(unpublished);
        Ok(())
    }

    async fn update_connection_credentials(
        &self,
        request: Request<UpdateConnectionCredentialsRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        let id = self.checked_key_id(&request.input.key)?;
        // The anonymous/tokened distinction is frozen at instantiate time, so
        // a shape-changing update is rejected with guidance in both
        // directions: `activate` only ever installs a token (an empty bundle
        // never clears the cell), so accepting either flip would report a
        // state the live cell does not express. Remove-and-re-add is the
        // shape change.
        let anonymous_instance = self
            .state
            .read()
            .instances
            .iter()
            .find(|instance| instance.connection_id == id)
            .map(|instance| instance.anonymous);
        let empty_bundle = validate_credentials(&request.input.credentials)?.is_none();
        match anonymous_instance {
            None => {
                return Err(Error::new(ErrorCode::NotFound, "connection not found"));
            }
            Some(true) => {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    "this huggingface connection was added without credentials (anonymous); \
                     remove it and re-add it with a token to attach one",
                ));
            }
            Some(false) if empty_bundle => {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    "this huggingface connection was added with a token; updating with an \
                     empty bundle cannot detach it — remove the connection and re-add it \
                     without credentials for anonymous access",
                ));
            }
            Some(false) => {}
        }
        // obtain → verify → activate installs the proven token into the live
        // cell the backend reads; roots are config-derived and unchanged.
        self.connection_set
            .update_credentials(&id, request.input.credentials, cancel)
            .await?;
        self.connection_set
            .connection(&id)
            .ok_or_else(|| Error::new(ErrorCode::NotFound, "connection not found"))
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
                "the huggingface backend does not support updating 'access_mode'",
            ));
        }
        if patch.visible.is_some() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "the huggingface backend does not support updating 'visible'",
            ));
        }
        self.connection_set.update_attributes(
            &id,
            patch.display_name,
            patch.user_metadata.into_iter().collect(),
        )
    }

    // `authenticate_connection` deliberately keeps the trait default
    // (`Unsupported`): there is no interactive flow, and the default is the
    // simpler honest spelling of the same answer the driver would give.
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn root_info_for_cached_matches_connection_root() {
        let config =
            LayerConfig::from([("repo_id".into(), ConfigValue::String("acme/demo".into()))]);
        let layer = HfLayerFactory::default()
            .create_backend("assets", &config, None)
            .await
            .unwrap();
        let cx = Extensions::new();
        let url = address::parse("hf://models/acme/demo/scene.usd").unwrap();
        let root = layer.root_info_for_cached(&url, &cx).unwrap().unwrap();
        assert_eq!(root, layer.root_info_for(&url, &cx, None).await.unwrap());
        assert!(root.connection_id.is_some());
        assert_eq!(root.owning_target.as_deref(), Some("assets"));

        let miss = address::parse("file:///scene.usd").unwrap();
        let err = layer.root_info_for_cached(&miss, &cx).unwrap().unwrap_err();
        assert_eq!(err.code(), ErrorCode::NoRoute);
    }
}
