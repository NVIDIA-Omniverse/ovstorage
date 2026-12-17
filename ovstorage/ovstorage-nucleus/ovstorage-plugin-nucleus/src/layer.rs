// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Native ABI-v2 `Layer` for the Nucleus backend (RFC-0066).
//!
//! A single [`NucleusLayer`] owns its connections and routes addresses to
//! the right [`NucleusBackend`] instance by longest prefix. Connection
//! *lifecycle* is delegated to a generic [`ConnectionSet<NucleusDriver>`]
//! (RFC-0066); the layer keeps only the routing state.
//! Nucleus roots are config-derived and fixed at connect time
//! (`omniverse://{server}/`), so `list_address_roots` is snapshot-only — no
//! dynamic-root stream. With the opt-in `signed_in_fallback = ["omniverse"]`
//! grant, [`crate::fallback`] supplies a hidden, read-only scheme root. A
//! read that misses all configured roots registers a connection on first
//! touch of its server. That connection also serves checkpoint-pinned reads.
//!
//! Sessions are live state on the connection's `NucleusShared` cell: the
//! driver's verify-time handshake proves the credential and stages the
//! session, `on_authenticated` installs it, and the `recover` loop
//! (via `NucleusDriver::refresh`) re-establishes it when the server reports
//! `TOKEN_EXPIRED` mid-stream through the shared retry-once recovery path.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use async_trait::async_trait;
use ovstorage_plugin::connection::{ConnectionSet, ProbeOutcome};
use ovstorage_plugin::fallback::{
    SCHEME_FALLBACK_METADATA_KEY, SCHEME_FALLBACK_SIGNED_IN, decode_signed_in_fallback,
    is_signed_in_fallback_key, read_only_capabilities, signed_in_schemes_for_kind,
    split_signed_in_fallback_keys,
};
use ovstorage_plugin::*;
use parking_lot::RwLock;

use crate::backend::session::NucleusShared;
use crate::backend::spi::{NucleusBackend, native_capabilities};
use crate::config::{
    NucleusConfig, nucleus_config_schema, nucleus_credential_methods, nucleus_credential_schema,
    parse_signed_in_fallback_policy,
};
use crate::driver::NucleusDriver;
use crate::fallback::{NucleusFallback, SCHEME};

/// Adapt one complete omni1 `list2` result into the pull-based Layer stream.
///
/// `list2` has no continuation cursor, so the vector (and therefore one whole
/// directory level) remains resident until the consumer drains or drops the
/// stream. Each poll releases at most one entry and observes the token supplied
/// when the stream was opened.
fn stream_complete_list(items: Vec<ObjectInfo>, cancel: Option<CancellationToken>) -> ListStream {
    Box::pin(futures::stream::unfold(
        (items.into_iter(), cancel, false),
        |(mut items, cancel, finished)| async move {
            if finished {
                return None;
            }
            if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
                return Some((
                    Err(Error::new(ErrorCode::Cancelled, "cancelled by host")),
                    (items, cancel, true),
                ));
            }
            items.next().map(|item| (Ok(item), (items, cancel, false)))
        },
    ))
}

/// The static backend descriptor; converted to the v2 `LayerKindDescriptor`
/// via `descriptor_to_layer_kind` at the factory/layer surface.
pub(crate) fn kind_descriptor() -> StorageBackendKindDescriptor {
    StorageBackendKindDescriptor {
        kind: crate::address::NUCLEUS_KIND.into(),
        display_name: "Nucleus".into(),
        description: Some(
            "Native Omniverse Nucleus backend (SOWS discovery + ConnLib + LFT)".into(),
        ),
        config_schema: nucleus_config_schema(),
        credential_schema: nucleus_credential_schema(),
        credential_methods: nucleus_credential_methods(),
        icon: None,
        supports_runtime_add: true,
        // Nucleus has no metadata facet: `write`, `write_stream` and
        // `write_redirect` reject a non-empty `user_metadata` with
        // `Unsupported` rather than dropping it silently, and `stat` never
        // returns any. A host that stamped a reserved key here would fail every
        // write it touched.
        supports_user_metadata: false,
    }
}

/// `BackendFactory` the `ovstorage_layer_plugin!` macro instantiates. Holds
/// the static kind descriptor; every built layer owns its own `ConnectionSet`
/// and longest-prefix route table.
pub struct NucleusLayerFactory {
    descriptor: StorageBackendKindDescriptor,
}

impl Default for NucleusLayerFactory {
    fn default() -> Self {
        Self {
            descriptor: kind_descriptor(),
        }
    }
}

#[async_trait]
impl BackendFactory for NucleusLayerFactory {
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
        let (policy, connection) = split_signed_in_fallback_keys(&config);
        let served = signed_in_schemes_for_kind(&self.descriptor.kind);
        let grant = decode_signed_in_fallback(&policy)?;
        // The decoder accepts schemes across all kinds. This check keeps the
        // grant scoped to Nucleus if another kind adds a signed-in scheme.
        if let Some(scheme) = grant
            .iter()
            .find(|scheme| !served.contains(&scheme.as_str()))
        {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "`signed_in_fallback` on layer `{name}` (kind {}) names scheme `{scheme}`, \
                     which this kind does not serve; it serves {}",
                    self.descriptor.kind,
                    served.join(", ")
                ),
            ));
        }
        let tunables = parse_signed_in_fallback_policy(&policy, name)?;
        let connection_set = Arc::new(ConnectionSet::with_defaults());
        connection_set.bind_token_target(name);
        let fallback = if grant.contains(SCHEME) {
            Some(Arc::new(NucleusFallback::new(
                tunables,
                &self.descriptor.kind,
                self.descriptor.icon.clone(),
                Arc::clone(&connection_set),
            )?))
        } else {
            None
        };
        let mut state = NucleusLayerState {
            instances: Vec::new(),
            fallback,
            routes: RouteTable::empty(),
            pending_roots: Vec::new(),
        };
        state.rebuild_routes();
        let layer = Arc::new(NucleusLayer {
            product_identity,
            name: name.to_string(),
            descriptor: self.descriptor.clone(),
            connection_set,
            state: Arc::new(RwLock::new(state)),
            next_instance_counter: AtomicU64::new(0),
        });
        // A non-empty connection config seeds one static connection (the
        // config-as-Stack path); runtime connections arrive via
        // `add_connection`.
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
            layer.commit_installed(instance)?;
        }
        Ok(layer)
    }
}

/// Native ABI-v2 `Layer` for the Nucleus backend.
pub(crate) struct NucleusLayer {
    product_identity: ovstorage_plugin::product_identity::ProductIdentity,
    name: String,
    descriptor: StorageBackendKindDescriptor,
    /// Owns connection identity + auth lifecycle (RFC-0066). The layer
    /// keeps [`Self::state`] only for longest-prefix routing + `with_recovery`.
    connection_set: Arc<ConnectionSet<NucleusDriver>>,
    /// Connections and the longest-prefix route table derived from them,
    /// under a single lock so a mutation and its route-table rebuild are
    /// published atomically.
    state: Arc<RwLock<NucleusLayerState>>,
    /// Disambiguates trace/routing-only `BackendId`s for byte-identical configs;
    /// connection identity is the `ConnectionId`.
    next_instance_counter: AtomicU64,
}

struct NucleusLayerState {
    instances: Vec<Arc<NucleusInstance>>,
    fallback: Option<Arc<NucleusFallback>>,
    routes: RouteTable<NucleusRoute>,
    /// Configured roots reserved during registration or durable credential removal.
    /// A same-root add returns `RouteConflict` until registration publishes the
    /// route or removal finishes purging the old credential.
    pending_roots: Vec<Url>,
}

/// The cleanup task owns the root reservation even if the removal caller leaves.
struct RemovingConfiguredRoots {
    state: Arc<RwLock<NucleusLayerState>>,
    instance: Arc<NucleusInstance>,
}

impl Drop for RemovingConfiguredRoots {
    fn drop(&mut self) {
        let mut state = self.state.write();
        for root in &self.instance.roots {
            state.release_root_reservation(&root.root);
        }
    }
}

impl NucleusLayerState {
    fn release_root_reservation(&mut self, root: &Url) {
        if let Some(position) = self.pending_roots.iter().position(|held| held == root) {
            self.pending_roots.swap_remove(position);
        }
    }

    fn install(&mut self, instance: Arc<NucleusInstance>) -> Vec<Arc<NucleusInstance>> {
        let mut evicted = Vec::new();
        if let Some(fallback) = &self.fallback {
            for root in &instance.roots {
                // NucleusConfig validates the server of every configured root.
                let server =
                    NucleusFallback::server_of(&root.root).expect("validated Nucleus root");
                evicted.extend(fallback.evict_server(&server));
            }
        }
        self.instances.push(instance);
        self.rebuild_routes();
        evicted
    }

    fn rebuild_routes(&mut self) {
        self.routes = build_routes(&self.instances, self.fallback.as_ref());
    }
}

#[derive(Clone)]
enum NucleusRoute {
    Connection(Arc<NucleusInstance>),
    Fallback(Arc<NucleusFallback>),
}

/// One backend instance serving one connection. Routing/dispatch state only —
/// connection identity + auth live in the layer's [`ConnectionSet`], keyed by
/// [`Self::connection_id`].
pub(crate) struct NucleusInstance {
    pub(crate) connection_id: ConnectionId,
    pub(crate) backend_id: BackendId,
    pub(crate) backend: Arc<NucleusBackend>,
    pub(crate) roots: Vec<RootInfo>,
}

impl NucleusInstance {
    fn is_fallback(&self) -> bool {
        self.backend.shared().config.signed_in_fallback
    }
}

/// Owns the hidden registration until the mint can publish it to the cache.
struct PendingFallbackRegistration {
    set: Arc<ConnectionSet<NucleusDriver>>,
    id: Option<ConnectionId>,
}

impl Drop for PendingFallbackRegistration {
    fn drop(&mut self) {
        if let Some(id) = &self.id {
            // Cancellation can also arrive before the set inserts the entry.
            let _ = self.set.unregister_connection_now(id);
        }
    }
}

/// Configured prefixes take precedence over the optional scheme root.
fn build_routes(
    instances: &[Arc<NucleusInstance>],
    fallback: Option<&Arc<NucleusFallback>>,
) -> RouteTable<NucleusRoute> {
    let mut items: Vec<_> = instances
        .iter()
        .flat_map(|instance| {
            instance
                .roots
                .iter()
                .cloned()
                .map(move |root| (root, NucleusRoute::Connection(Arc::clone(instance))))
        })
        .collect();
    if let Some(fallback) = fallback {
        items.push((
            fallback.root().clone(),
            NucleusRoute::Fallback(Arc::clone(fallback)),
        ));
    }
    RouteTable::build(items)
}

impl NucleusLayer {
    /// Build a connection: parse the config, build the per-connection live
    /// session cell + [`NucleusBackend`], hand a [`NucleusDriver`] to the
    /// `ConnectionSet` (which validates + owns the lifecycle), then publish
    /// the config-derived root via `set_addresses`.
    ///
    /// `NucleusShared` is deduplicated per address root: multiple `Connection`
    /// handles share one cell, and a re-add with a different
    /// `prefix`/`endpoint` is `InvalidArgument`. One connection owns
    /// one cell, so a second connection for the SAME server is a
    /// `RouteConflict` — the root is `omniverse://{server}/` regardless of
    /// `prefix` (the prefix scopes paths, it does not distinguish roots), so
    /// two same-server connections would otherwise FIFO-shadow each other in
    /// the route table (all I/O silently routed to whichever registered
    /// first). The root is RESERVED atomically before the `ConnectionSet`
    /// registration and released on any failure, so a concurrent same-root
    /// add cannot slip between the check and `install`.
    ///
    /// Roots are published **unconditionally** (even for a parked
    /// `AwaitingAuth` connection): they derive from config rather than
    /// auth-gated discovery.
    async fn instantiate_connection(
        &self,
        mut request: ConnectionRequest,
        source: ConnectionSource,
        cancel: Option<CancellationToken>,
    ) -> Result<Arc<NucleusInstance>> {
        self.refuse_fallback_keys(&request.config)?;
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
        // Config SHAPE errors fail the add outright (deterministic); the
        // handshake runs on the driver's verify path
        // below, so an unreachable server or rejected credential PARKS the
        // connection (`AwaitingAuth`) instead of hard-failing the add.
        let config = NucleusConfig::from_request(&request)?;
        self.reserve_root(&config)?;
        let root = config.root.clone();
        let result = self
            .instantiate_reserved(request, source, cancel, config)
            .await;
        if result.is_err() {
            self.state.write().release_root_reservation(&root);
        }
        result
    }

    /// The reserved remainder of [`Self::instantiate_connection`]; the caller
    /// holds the root reservation and releases it if this returns `Err`.
    async fn instantiate_reserved(
        &self,
        request: ConnectionRequest,
        source: ConnectionSource,
        cancel: Option<CancellationToken>,
        config: NucleusConfig,
    ) -> Result<Arc<NucleusInstance>> {
        let counter = self.next_instance_counter.fetch_add(1, Ordering::Relaxed);
        let backend_id = BackendId(format!("nucleus:{}:{counter}", config.root));
        let capabilities = native_capabilities();

        let shared = NucleusShared::new(config.clone(), request.credentials.clone());
        let backend = Arc::new(NucleusBackend::from_shared(Arc::clone(&shared)));
        let driver = Arc::new(NucleusDriver::new(Arc::clone(&shared)));

        let connection_id = ConnectionId(fresh_id("nucleus"));
        let display_name = request
            .display_name
            .clone()
            .unwrap_or_else(|| format!("Nucleus {}", config.server));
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
            user_metadata: UserMetadata::new(),
            // This layer owns the connection, and its instance name is the
            // `ConnectionKey::target` that reaches it -- the same name
            // `owned_targets` reports and `remove_connection` gates on. Stamped
            // at construction so the row carries it wherever it goes, including
            // out of `ConnectionSet`'s change stream.
            owning_target: Some(self.name.clone()),
            access_mode: None,
            visible: None,
            realm: ovstorage_plugin::nucleus_realm(&config.server).ok(),
        };
        // `ConnectionSet` validates (via the driver) and records auth state; a
        // soft obtain/verify failure parks the connection (`AwaitingAuth`)
        // instead of erroring. `Added` is DEFERRED until the route is installed
        // and `announce_connection` runs. `set_addresses` below therefore
        // rides pre-announce and is folded into the pending `Added`.
        self.connection_set
            .add_connection_deferred(connection, driver, request.credentials, cancel)
            .await?;

        let root = self.root_info(
            config.root.clone(),
            &connection_id,
            &source,
            capabilities.clone(),
        );
        self.connection_set.set_addresses(
            &connection_id,
            vec![root.root.clone()],
            capabilities.clone(),
        );

        Ok(Arc::new(NucleusInstance {
            connection_id,
            backend_id,
            backend,
            roots: vec![root],
        }))
    }

    /// Register a hidden connection for a server. Only the scheme root enters
    /// the route table, so an explicit connection can claim the server prefix.
    async fn mint_fallback_instance(
        &self,
        server: String,
        claim: ovstorage_plugin::fallback_cache::FallbackMint,
    ) -> Result<NucleusInstance> {
        let mut request = NucleusFallback::connection_request(&server);
        self.product_identity.apply(&mut request.config);
        let config = NucleusConfig {
            signed_in_fallback: true,
            ..NucleusConfig::from_request(&request)?
        };
        let realm = nucleus_realm(&config.server).ok();
        let node_root = config.root.clone();
        let shared = NucleusShared::new(config, request.credentials.clone());
        let backend = Arc::new(NucleusBackend::from_shared(Arc::clone(&shared)));
        let driver = Arc::new(NucleusDriver::new(shared));
        let counter = self.next_instance_counter.fetch_add(1, Ordering::Relaxed);
        let connection_id = ConnectionId(fresh_id("nucleus-fallback"));
        let capabilities = read_only_capabilities(native_capabilities());
        let connection = Connection {
            id: connection_id.clone(),
            backend_kind: request.backend_kind,
            display_name: format!("Nucleus {server} (signed-in fallback)"),
            source: ConnectionSource::Runtime { persisted: false },
            capabilities: capabilities.clone(),
            current_addresses: Vec::new(),
            auth_state: ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::NeverAuthenticated,
                last_attempt: None,
            },
            last_probed: None,
            user_metadata: UserMetadata::from([(
                SCHEME_FALLBACK_METADATA_KEY.into(),
                SCHEME_FALLBACK_SIGNED_IN.into(),
            )]),
            owning_target: Some(self.name.clone()),
            access_mode: None,
            visible: Some(false),
            realm,
        };
        let pending = PendingFallbackRegistration {
            set: Arc::clone(&self.connection_set),
            id: Some(connection_id.clone()),
        };
        // A warm grant can spend a one-time refresh token. Keep its registration
        // and single-flight claim until the set has persisted the successor.
        let mut pending = claim
            .run_transaction(move |cancel| async move {
                pending
                    .set
                    .add_fresh_connection_deferred(
                        connection,
                        driver,
                        request.credentials,
                        Some(cancel),
                    )
                    .await?;
                Ok(pending)
            })
            .await?;
        self.connection_set
            .set_addresses(&connection_id, vec![node_root], capabilities);
        pending.id = None;
        Ok(NucleusInstance {
            connection_id,
            backend_id: NucleusFallback::backend_id(&server, counter),
            backend,
            roots: Vec::new(),
        })
    }

    /// Reserve `root` against installed instances and in-flight adds or removals.
    /// An exact duplicate returns `RouteConflict`.
    fn reserve_root(&self, config: &NucleusConfig) -> Result<()> {
        let root = &config.root;
        let mut state = self.state.write();
        let occupied = state
            .instances
            .iter()
            .any(|instance| instance.roots.iter().any(|info| info.root == *root))
            || state.pending_roots.contains(root);
        if occupied {
            return Err(Error::new(
                ErrorCode::RouteConflict,
                format!(
                    "a nucleus connection for '{root}' already exists; remove it before adding \
                     another connection to the same server"
                ),
            ));
        }
        if state
            .fallback
            .as_ref()
            .is_some_and(|fallback| fallback.removal_pending(&config.server))
        {
            return Err(Error::new(
                ErrorCode::RouteConflict,
                format!("connection removal for '{root}' is pending"),
            ));
        }
        state.pending_roots.push(root.clone());
        Ok(())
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
            // The omni1 read path rejects every populated byte range
            // (`read_with_range_returns_unsupported`), so advertising
            // `Native` would steer capability-driven random-access clients
            // onto a guaranteed failure; honest until ranged reads exist.
            range_read_strategy: RangeReadStrategy::Unsupported,
            source: route_source,
            visible: true,
            visibility: AddressVisibility::Visible,
            alias_state: None,
            icon: self.descriptor.icon.clone(),
            user_metadata: UserMetadata::new(),
        }
    }

    /// Publish the configured route before announcing it. Checking registration
    /// under the route write guard orders installation with a concurrent remove.
    fn commit_installed(&self, instance: Arc<NucleusInstance>) -> Result<Connection> {
        let mut state = self.state.write();
        for root in &instance.roots {
            state.release_root_reservation(&root.root);
        }
        let connection = self
            .connection_set
            .connection(&instance.connection_id)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::Internal,
                    "add_connection did not create a connection",
                )
            })?;
        let evicted = state.install(instance);
        self.connection_set.announce_connection(&connection.id);
        self.unregister_fallback_sessions(evicted);
        Ok(connection)
    }

    /// A configured connection can take over while a first touch is still
    /// minting. After publication any caller can announce the session, including
    /// a cache waiter that resumes before the minter. LRU eviction can retire
    /// the connection before the announcement reaches the set.
    fn fallback_is_current(
        &self,
        fallback: &NucleusFallback,
        instance: &NucleusInstance,
        url: &Url,
        minted: bool,
    ) -> Result<bool> {
        let state = self.state.read();
        if matches!(
            state.routes.lookup(url),
            Some((_, NucleusRoute::Connection(_)))
        ) {
            if minted {
                self.unregister_fallback_sessions(
                    fallback.evict_connection(&instance.connection_id),
                );
            }
            return Ok(false);
        }
        fallback.check_pending_removal(&instance.backend.shared().config.server)?;
        self.connection_set
            .announce_connection(&instance.connection_id);
        fallback.ensure_resident(&instance.connection_id)?;
        if minted {
            tracing::info!(target: "ovstorage.fallback", scheme = SCHEME,
                root = %origin_only(&instance.backend.shared().config.root),
                "signed-in fallback session registered");
        }
        Ok(true)
    }

    fn unregister_fallback_sessions(
        &self,
        evicted: impl IntoIterator<Item = Arc<NucleusInstance>>,
    ) {
        for instance in evicted {
            let id = &instance.connection_id;
            tracing::info!(target: "ovstorage.fallback", connection_id = %id.0,
                server = %instance.backend.shared().config.server,
                "configured Nucleus connection retires fallback session");
            if let Err(error) = self.connection_set.unregister_connection_now(id) {
                tracing::info!(target: "ovstorage.fallback", connection_id = %id.0, %error,
                    "could not unregister retired Nucleus fallback session");
            }
        }
    }

    fn instance_for_connection(&self, id: &ConnectionId) -> Option<Arc<NucleusInstance>> {
        let state = self.state.read();
        state
            .instances
            .iter()
            .find(|instance| &instance.connection_id == id)
            .cloned()
            .or_else(|| state.fallback.as_ref()?.cached_instance(id))
    }

    #[cfg(test)]
    fn fallback(&self) -> Option<Arc<NucleusFallback>> {
        self.state.read().fallback.clone()
    }

    fn target(&self, url: &Url) -> Result<(NucleusRoute, ResolvedTarget)> {
        let route = self
            .state
            .read()
            .routes
            .lookup(url)
            .map(|(_, route)| route.clone())
            .ok_or_else(|| Error::new(ErrorCode::NoRoute, "no route matches address"))?;
        let backend_id = match &route {
            NucleusRoute::Connection(instance) => {
                self.connection_set
                    .ensure_credential_dispatch_allowed(&instance.connection_id)?;
                instance.backend_id.clone()
            }
            NucleusRoute::Fallback(_) => {
                NucleusFallback::backend_id(&NucleusFallback::server_of(url)?, 0)
            }
        };
        Ok((
            route,
            ResolvedTarget {
                backend_id,
                resolved_address: url.clone(),
            },
        ))
    }

    fn configured_target(&self, url: &Url) -> Result<(Arc<NucleusInstance>, ResolvedTarget)> {
        match self.target(url)? {
            (NucleusRoute::Connection(instance), target) => Ok((instance, target)),
            (NucleusRoute::Fallback(fallback), _) => Err(fallback.refuse_mutation(url)),
        }
    }

    fn configured_pair(
        &self,
        source: &Url,
        destination: &Url,
    ) -> Result<(
        Arc<NucleusInstance>,
        ResolvedTarget,
        Arc<NucleusInstance>,
        ResolvedTarget,
    )> {
        match (self.target(source), self.target(destination)) {
            (Ok((NucleusRoute::Fallback(fallback), _)), _) => Err(fallback.refuse_mutation(source)),
            (_, Ok((NucleusRoute::Fallback(fallback), _))) => {
                Err(fallback.refuse_mutation(destination))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
            (
                Ok((NucleusRoute::Connection(src), src_target)),
                Ok((NucleusRoute::Connection(dst), dst_target)),
            ) => Ok((src, src_target, dst, dst_target)),
        }
    }

    /// Run a replayable operation under its connection's credential recovery.
    /// A fallback session uses the same driver, and its ID lets the host sign
    /// in even though the scheme root has no connection of its own.
    async fn recover<T, F, Fut>(
        &self,
        url: &Url,
        cancel: Option<CancellationToken>,
        op: F,
    ) -> Result<T>
    where
        F: Fn(Arc<NucleusInstance>, ResolvedTarget) -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        let (route, mut target) = self.target(url)?;
        match route {
            NucleusRoute::Connection(instance) => {
                self.connection_set
                    .with_recovery(&instance.connection_id, || {
                        op(instance.clone(), target.clone())
                    })
                    .await
            }
            NucleusRoute::Fallback(fallback) => {
                let mut minted = false;
                let instance = fallback
                    .instance_for(url, cancel.clone(), |server, claim| {
                        minted = true;
                        self.mint_fallback_instance(server, claim)
                    })
                    .await?;
                #[cfg(test)]
                tests::pause_after_fallback_publication(&instance.connection_id).await;
                if !self.fallback_is_current(&fallback, &instance, url, minted)? {
                    return self.recover_configured(url, op).await;
                }
                target.backend_id = instance.backend_id.clone();
                let id = &instance.connection_id;
                match self
                    .connection_set
                    .with_recovery(id, || op(instance.clone(), target.clone()))
                    .await
                {
                    Err(error)
                        if matches!(
                            error.code(),
                            ErrorCode::AuthRequired | ErrorCode::AuthExpired
                        ) =>
                    {
                        // A read can outlive its cache entry. Only offer sign-in
                        // for the session that still owns this server.
                        fallback.ensure_resident(id)?;
                        let (reason, expired_at) = match error.context() {
                            None => (Some("signed_in_fallback_awaiting_sign_in".into()), None),
                            Some(ErrorContext::Auth {
                                connection_id,
                                reason,
                                expired_at,
                            }) if connection_id.0.is_empty() => (reason.clone(), *expired_at),
                            Some(_) => return Err(error),
                        };
                        Err(error.with_context(ErrorContext::Auth {
                            connection_id: id.clone(),
                            reason,
                            expired_at,
                        }).with_next_action(format!(
                            "call authenticate_connection for target `{}` and connection `{}`, or add a connection for {}",
                            self.name, id.0, instance.backend.shared().config.root
                        )))
                    }
                    outcome => outcome,
                }
            }
        }
    }

    async fn recover_configured<T, F, Fut>(&self, url: &Url, op: F) -> Result<T>
    where
        F: Fn(Arc<NucleusInstance>, ResolvedTarget) -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        let (instance, target) = self.configured_target(url)?;
        self.connection_set
            .with_recovery(&instance.connection_id, || {
                op(instance.clone(), target.clone())
            })
            .await
    }

    fn refuse_fallback_keys(&self, config: &LayerConfig) -> Result<()> {
        if let Some(key) = config.keys().find(|key| is_signed_in_fallback_key(key)) {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "`{key}` is a layer key, not connection config; set it on [ovstorage.layers.{}]",
                    self.name
                ),
            ));
        }
        Ok(())
    }

    /// Resolve a `ConnectionKey` to its id, enforcing the target-plus-id
    /// routing contract (a request addressed to another target must not act
    /// on this layer's connection even if the id collides).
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
impl Layer for NucleusLayer {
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
        _cancel: Option<CancellationToken>,
    ) -> Result<RootInfo> {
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
        _cancel: Option<CancellationToken>,
    ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
        // Roots are fixed at connect time (config-derived), so this is
        // snapshot-only.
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
            cancel.clone(),
            move |instance, target| {
                let options = options.clone();
                let cancel = cancel.clone();
                async move { instance.backend.stat(target, options, cancel).await }
            },
        )
        .await
    }

    async fn read(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        // `read` may return `ReadResult::Redirect` (an LFT direct GET), which
        // the host follows.
        let options = request.input.options;
        self.recover(
            &request.input.address,
            cancel.clone(),
            move |instance, target| {
                let options = options.clone();
                let cancel = cancel.clone();
                async move { instance.backend.read(target, options, cancel).await }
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
        // run under the retry-once recovery loop (the sibling template); a
        // credential error surfaces to the caller.
        let (instance, target) = self.configured_target(&request.input.address)?;
        match request.input.body {
            Body::Bytes(bytes) => {
                instance
                    .backend
                    .write(target, bytes, request.input.options, cancel)
                    .await
            }
            Body::LocalFile(path) => {
                let stream = body_stream_from_file(&path)?;
                instance
                    .backend
                    .write_stream(target, stream, request.input.options, cancel)
                    .await
            }
            Body::Stream(stream) => {
                instance
                    .backend
                    .write_stream(target, stream, request.input.options, cancel)
                    .await
            }
        }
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
        let (instance, target) = self.configured_target(&request.input.address)?;
        instance
            .backend
            .write_redirect(target, request.input.options, cancel)
            .await
    }

    async fn continue_write(
        &self,
        request: Request<ContinueWriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        // The finalization is REPLAYABLE (keyed by content_id; the body was
        // consumed by the redirect rounds, not here), so it runs under the
        // one-shot recovery fence; a `TOKEN_EXPIRED` at finalize time would
        // otherwise strand fully-uploaded multipart content.
        let (instance, target) = self.configured_target(&request.input.address)?;
        let id = instance.connection_id.clone();
        let (redirects, results) = (request.input.redirects, request.input.results);
        self.connection_set
            .with_recovery(&id, || {
                let (instance, target, redirects, results, cancel) = (
                    instance.clone(),
                    target.clone(),
                    redirects.clone(),
                    results.clone(),
                    cancel.clone(),
                );
                async move {
                    instance
                        .backend
                        .continue_write(target, redirects, results, cancel)
                        .await
                }
            })
            .await
    }

    async fn delete(
        &self,
        request: Request<DeleteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let options = request.input.options;
        self.recover_configured(&request.input.address, move |instance, target| {
            let options = options.clone();
            let cancel = cancel.clone();
            async move { instance.backend.delete(target, options, cancel).await }
        })
        .await
    }

    async fn list_stream(
        &self,
        request: Request<ListRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        // omni1 `list2` is a complete one-level fetch with no wire cursor. The
        // stream is still pull-based between entries, but its unavoidable
        // protocol-level residency is the complete fetched directory level.
        // The backend's recursive refusal passes through unchanged.
        let options = request.input.options;
        let stream_cancel = cancel.clone();
        let items = self
            .recover(
                &request.input.prefix,
                cancel.clone(),
                move |instance, target| {
                    let options = options.clone();
                    let cancel = cancel.clone();
                    async move { instance.backend.list(target, options, cancel).await }
                },
            )
            .await?;
        Ok(stream_complete_list(items, stream_cancel))
    }

    async fn list_versions(
        &self,
        request: Request<ListVersionsRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        // omni1 `get_checkpoints` answers the whole history in one call; the
        // stream delivers it entry by entry.
        let options = request.input.options;
        let stream_cancel = cancel.clone();
        let items = self
            .recover(
                &request.input.address,
                cancel.clone(),
                move |instance, target| {
                    let options = options.clone();
                    let cancel = cancel.clone();
                    async move {
                        instance
                            .backend
                            .list_versions(target, options, cancel)
                            .await
                    }
                },
            )
            .await?;
        Ok(stream_complete_list(items, stream_cancel))
    }

    async fn get_latest_version(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        self.recover(
            &request.input.address,
            cancel.clone(),
            move |instance, target| {
                let cancel = cancel.clone();
                async move { instance.backend.get_latest_version(target, cancel).await }
            },
        )
        .await
    }

    async fn watch_directory(
        &self,
        request: Request<WatchDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ChangeStream> {
        // The first frame can fail the open. On `TOKEN_EXPIRED`, credential
        // recovery refreshes and retries the open once. After establishment,
        // an error status ends the stream with its mapped error. Transport
        // loss ends the stream with a `Lapsed` event.
        let options = request.input.options;
        let stream = self
            .recover_configured(&request.input.prefix, move |instance, target| {
                let options = options.clone();
                let cancel = cancel.clone();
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

    async fn create_directory(
        &self,
        request: Request<CreateDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        let options = request.input.options;
        self.recover_configured(&request.input.address, move |instance, target| {
            let options = options.clone();
            let cancel = cancel.clone();
            async move {
                instance
                    .backend
                    .create_directory(target, options, cancel)
                    .await
            }
        })
        .await
    }

    async fn delete_directory(
        &self,
        request: Request<DeleteDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let options = request.input.options;
        self.recover_configured(&request.input.address, move |instance, target| {
            let options = options.clone();
            let cancel = cancel.clone();
            async move {
                instance
                    .backend
                    .delete_directory(target, options, cancel)
                    .await
            }
        })
        .await
    }

    async fn copy(
        &self,
        request: Request<CopyRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        let (source_instance, source, dest_instance, destination) =
            self.configured_pair(&request.input.source, &request.input.destination)?;
        if !Arc::ptr_eq(&source_instance, &dest_instance) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "nucleus does not support cross-connection copy",
            ));
        }
        let id = source_instance.connection_id.clone();
        let options = request.input.options;
        self.connection_set
            .with_recovery(&id, || {
                let (instance, source, destination, options, cancel) = (
                    source_instance.clone(),
                    source.clone(),
                    destination.clone(),
                    options.clone(),
                    cancel.clone(),
                );
                async move {
                    instance
                        .backend
                        .copy(source, destination, options, cancel)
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
        let (source_instance, source, dest_instance, destination) =
            self.configured_pair(&request.input.source, &request.input.destination)?;
        if !Arc::ptr_eq(&source_instance, &dest_instance) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "nucleus does not support cross-connection rename",
            ));
        }
        let id = source_instance.connection_id.clone();
        let options = request.input.options;
        self.connection_set
            .with_recovery(&id, || {
                let (instance, source, destination, options, cancel) = (
                    source_instance.clone(),
                    source.clone(),
                    destination.clone(),
                    options.clone(),
                    cancel.clone(),
                );
                async move {
                    instance
                        .backend
                        .rename(source, destination, options, cancel)
                        .await
                }
            })
            .await
    }

    async fn update_metadata(
        &self,
        request: Request<UpdateMetadataRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        // Always `Unsupported` on the omni1 wire, but routed through the
        // backend so the refusal (and its message) stay pinned in one place.
        let options = request.input.options;
        self.recover_configured(&request.input.address, move |instance, target| {
            let options = options.clone();
            let cancel = cancel.clone();
            async move {
                instance
                    .backend
                    .update_metadata(target, options, cancel)
                    .await
            }
        })
        .await
    }

    async fn check_access(
        &self,
        request: Request<CheckAccessRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<AccessDecision> {
        let operations = request.input.operations;
        self.recover(
            &request.input.address,
            cancel.clone(),
            move |instance, target| {
                let operations = operations.clone();
                let cancel = cancel.clone();
                async move {
                    let mut decision = instance
                        .backend
                        .check_access(target, operations.clone(), cancel)
                        .await?;
                    if instance.is_fallback()
                        && (operations.write || operations.delete || operations.update_metadata)
                    {
                        decision.denied_ops.write |= operations.write;
                        decision.denied_ops.delete |= operations.delete;
                        decision.denied_ops.update_metadata |= operations.update_metadata;
                        decision.allowed = false;
                    }
                    Ok(decision)
                }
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
        // prospective credentials (obtain classification + the verify-time
        // handshake for credentialed shapes, staged on a THROWAWAY driver so
        // nothing reaches a live cell) but never registers the connection or
        // emits connection-change events. Bail before any validation work if
        // the caller already cancelled.
        if cancel.as_ref().is_some_and(|token| token.is_cancelled()) {
            return Err(Error::new(ErrorCode::Cancelled, "cancelled by host"));
        }
        let mut req = request.input.connection;
        self.refuse_fallback_keys(&req.config)?;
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
        let config = NucleusConfig::from_request(&req)?;
        let capabilities = native_capabilities();
        let shared = NucleusShared::new(config.clone(), req.credentials.clone());
        let driver = Arc::new(NucleusDriver::new(shared));
        let now = SystemTime::now();
        let mut view = Connection {
            id: ConnectionId(fresh_id("nucleus")),
            backend_kind: self.descriptor.kind.clone(),
            display_name: req
                .display_name
                .clone()
                .unwrap_or_else(|| format!("Nucleus {}", config.server)),
            source: ConnectionSource::Runtime { persisted: false },
            capabilities,
            current_addresses: Vec::new(),
            auth_state: ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::NeverAuthenticated,
                last_attempt: None,
            },
            last_probed: None,
            user_metadata: UserMetadata::new(),
            // This layer owns the connection, and its instance name is the
            // `ConnectionKey::target` that reaches it -- the same name
            // `owned_targets` reports and `remove_connection` gates on. Stamped
            // at construction so the row carries it wherever it goes, including
            // out of `ConnectionSet`'s change stream.
            owning_target: Some(self.name.clone()),
            access_mode: None,
            visible: None,
            realm: ovstorage_plugin::nucleus_realm(&config.server).ok(),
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
            // `obtain` never consumes (pure classification) and the verify
            // handshake is a repeatable grant, so nothing a probe drives is
            // one-time-consuming; unreachable, but handled honestly.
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
        view.current_addresses = vec![config.root];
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
        self.commit_installed(instance)
    }

    /// Fallback sessions appear with `visible: Some(false)` and the signed-in
    /// scheme-fallback marker in their user metadata.
    async fn list_connections(
        &self,
        _cx: &Extensions,
        _cancel: Option<CancellationToken>,
    ) -> Result<(ConnectionSnapshot, Option<ConnectionUpdateStream>)> {
        // Subscribe BEFORE snapshotting so a `ConnectionChange` emitted
        // between the two calls lands on the stream rather than being lost
        // from both.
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
            let mut state = self.state.write();
            let position = state
                .instances
                .iter()
                .position(|instance| instance.connection_id == id);
            let configured = position.map(|index| Arc::clone(&state.instances[index]));
            let removal = match &state.fallback {
                Some(fallback) => fallback.begin_removal(
                    &id,
                    configured
                        .as_ref()
                        .map(|instance| &instance.backend.shared().config),
                )?,
                None => None,
            };
            let layer_state = Arc::clone(&self.state);
            let cleanup =
                self.connection_set
                    .remove_connection_deferred_when_ready(&id, async move {
                        let roots = configured.map(|instance| RemovingConfiguredRoots {
                            state: layer_state,
                            instance,
                        });
                        let removal = match removal {
                            Some(removal) => Some(removal.drain_mint().await),
                            None => None,
                        };
                        (roots, removal)
                    })?;
            if let Some(index) = position {
                let instance = state.instances.remove(index);
                state
                    .pending_roots
                    .extend(instance.roots.iter().map(|root| root.root.clone()));
            }
            state.rebuild_routes();
            cleanup
        };
        cleanup.await;
        Ok(())
    }

    /// The connection's Nucleus session token; an anonymous connection
    /// holds none.
    async fn current_access_token(
        &self,
        key: Request<ConnectionKey>,
        _cancel: Option<CancellationToken>,
    ) -> Result<AccessToken> {
        let id = self.checked_key_id(&key.input)?;
        self.connection_set.current_access_token(&id).await
    }

    async fn update_connection_credentials(
        &self,
        request: Request<UpdateConnectionCredentialsRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        // Nucleus has ONE credentialed shape (every connection needs a
        // session), so rotation delegates to the `ConnectionSet`: obtain runs
        // a fresh handshake on private staging, then activate atomically
        // installs the effective bundle + session under the identity fence.
        // Roots are config-derived and unchanged, so no routing refresh is
        // needed.
        let id = self.checked_key_id(&request.input.key)?;
        let instance = self.instance_for_connection(&id);
        // Observed BEFORE the rotation: the failure-path teardown below must
        // not erase a session a concurrent CREDENTIAL WINNER installed after
        // this point (the clear runs outside the set's per-connection lock).
        // `identity_gen`, not a bump-on-every-install counter, is the fence: a
        // same-identity background refresh landing in the window must still let
        // the teardown proceed (the old identity has to go), so it deliberately
        // does not advance this generation.
        let observed_gen = instance.as_ref().map(|instance| {
            instance
                .backend
                .shared()
                .identity_gen
                .load(std::sync::atomic::Ordering::Acquire)
        });
        let updated = self
            .connection_set
            .update_credentials(&id, request.input.credentials, cancel)
            .await;
        if let Err(error) = &updated {
            // A failed rotation must not leave the old
            // identity's live state serving — data dispatch gates on session
            // presence, not `ConnectionAuthState`, so the set's park() alone
            // would report `AwaitingAuth { CredentialsRotated }` while
            // stat/read/write kept flowing as the previous identity. The
            // teardown covers BOTH halves of that identity: the live session
            // (identity-generation-gated, so a concurrently installed newer
            // IDENTITY survives while a same-identity refresh does not block the
            // teardown) and the durable identity-scoped keyring refresh_token,
            // here on the completed-failure outcome so a later interactive
            // attempt cannot warm-continue as the previous identity). A
            // cancelled rotation is the one exception on both: nothing was
            // proven or disproven, so the working session AND its
            // warm-continuation token survive. A SUCCESSFUL rotation needs
            // neither: `install_handshake_output` replaces the token, or
            // deletes it when the fresh session carries none.
            if error.code() != ErrorCode::Cancelled
                && let (Some(instance), Some(observed_gen)) = (instance.as_ref(), observed_gen)
                && crate::backend::session::clear_session_state_if_identity_unchanged(
                    instance.backend.shared(),
                    observed_gen,
                )
            {
                // BOTH teardown halves ride the same generation outcome. Route
                // durable deletion through `ConnectionSet`, which owns the
                // driver's persistence hooks and preserves a shared stable-id
                // entry while another live connection still uses it.
                let _ = self.connection_set.purge_persisted_credentials(&id).await;
            }
        }
        updated?;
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
        let fallback = self
            .state
            .read()
            .fallback
            .as_ref()
            .filter(|fallback| fallback.server_for(&id).is_some())
            .cloned();
        if let Some(fallback) = fallback {
            let session = id.clone();
            return self
                .connection_set
                .authenticate_recording_interruptions(
                    &id,
                    request.input.capability,
                    cancel,
                    move |succeeded| fallback.finish_sign_in(&session, succeeded),
                )
                .await;
        }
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
        // Fail closed on patch fields this layer cannot store/enforce:
        // silently dropping a requested restriction (`access_mode:
        // read-only`, `visible: false`) while returning Ok would let a
        // caller mistake an ignored restriction for an applied one.
        // Rejected BEFORE any part of the patch applies, so a mixed patch
        // cannot be half-honored.
        if patch.access_mode.is_some() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "the nucleus backend does not support updating 'access_mode'",
            ));
        }
        if patch.visible.is_some() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "the nucleus backend does not support updating 'visible'",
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
mod tests {
    use super::*;
    use futures::StreamExt as _;
    use std::collections::HashMap;
    use std::sync::atomic::AtomicUsize;

    use crate::backend::session::{HandshakeOverride, TEST_HANDSHAKE_OVERRIDE};
    use crate::handshake::{HandshakeOutput, NucleusSession};
    use crate::ops::{NucleusOps, RuntimeOps};
    use crate::test_support::{CannedResponse, MockTransport, MockTransportHandle, RawFrame};
    use serde_json::json;

    tokio::task_local! {
        static FALLBACK_PUBLICATION: tokio::sync::mpsc::UnboundedSender<(
            ConnectionId,
            tokio::sync::oneshot::Sender<()>,
        )>;
    }

    pub(super) async fn pause_after_fallback_publication(id: &ConnectionId) {
        if let Ok(resume) = FALLBACK_PUBLICATION.try_with(|published| {
            let (resume, wait) = tokio::sync::oneshot::channel();
            published.send((id.clone(), resume)).unwrap();
            wait
        }) {
            resume.await.unwrap();
        }
    }

    fn synthetic_session() -> NucleusSession {
        NucleusSession {
            access_token: "test-access".into(),
            refresh_token: None,
            tokens_url: "wss://test.invalid/tokens".into(),
            principal: "test-user".into(),
        }
    }

    /// Install an ambient handshake override whose "session" serves ops from
    /// the returned `MockTransport`; also returns the handshake call counter.
    fn install_mock_handshake() -> (Arc<MockTransport>, Arc<AtomicUsize>) {
        install_mock_handshake_with_session(synthetic_session(), None)
    }

    fn install_mock_handshake_with_session(
        session: NucleusSession,
        lft: Option<Arc<nucleus_client::LftClient>>,
    ) -> (Arc<MockTransport>, Arc<AtomicUsize>) {
        let mock = Arc::new(MockTransport::new());
        let counter = Arc::new(AtomicUsize::new(0));
        let mock_for_cb = Arc::clone(&mock);
        let counter_for_cb = Arc::clone(&counter);
        let callback: HandshakeOverride = Arc::new(move || {
            counter_for_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let ops: Arc<dyn NucleusOps> = Arc::new(RuntimeOps::new(MockTransportHandle::new(
                Arc::clone(&mock_for_cb),
            )));
            Ok(HandshakeOutput {
                ops,
                lft: lft.clone(),
                session: session.clone(),
            })
        });
        TEST_HANDSHAKE_OVERRIDE.with(|slot| *slot.borrow_mut() = Some(callback));
        (mock, counter)
    }

    fn install_failing_handshake(code: ErrorCode) -> Arc<AtomicUsize> {
        let attempts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&attempts);
        let callback: HandshakeOverride = Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            Err(Error::new(code, "handshake denied by test"))
        });
        TEST_HANDSHAKE_OVERRIDE.with(|slot| *slot.borrow_mut() = Some(callback));
        attempts
    }

    fn clear_handshake_override() {
        TEST_HANDSHAKE_OVERRIDE.with(|slot| *slot.borrow_mut() = None);
        crate::backend::session::TEST_REFRESH_OVERRIDE.with(|slot| *slot.borrow_mut() = None);
    }

    /// Install an ambient refresh override serving ops from `mock`; returns
    /// the refresh call counter. Cleared by [`clear_handshake_override`].
    fn install_mock_refresh(mock: &Arc<MockTransport>) -> Arc<AtomicUsize> {
        let counter = Arc::new(AtomicUsize::new(0));
        let mock_for_cb = Arc::clone(mock);
        let counter_for_cb = Arc::clone(&counter);
        let callback: crate::backend::session::RefreshOverride = Arc::new(move || {
            counter_for_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let ops: Arc<dyn NucleusOps> = Arc::new(RuntimeOps::new(MockTransportHandle::new(
                Arc::clone(&mock_for_cb),
            )));
            Ok((ops, None, synthetic_session()))
        });
        crate::backend::session::TEST_REFRESH_OVERRIDE
            .with(|slot| *slot.borrow_mut() = Some(callback));
        counter
    }

    fn api_token_request(server: &str) -> ConnectionRequest {
        let mut config = HashMap::new();
        config.insert("server".into(), ConfigValue::String(server.into()));
        crate::driver::tests::isolate_test_connection(&mut config);
        let mut credentials = SecretBundle::default();
        credentials.fields.insert(
            "api_token".into(),
            SecretValue::Bytes(SecretBytes(b"tok".to_vec())),
        );
        ConnectionRequest {
            backend_kind: "nucleus".into(),
            config,
            credentials,
            persist: false,
            display_name: None,
        }
    }

    fn anonymous_request(server: &str) -> ConnectionRequest {
        let mut request = api_token_request(server);
        request.credentials = SecretBundle::default();
        request
    }

    fn concrete_test_layer() -> Arc<NucleusLayer> {
        let factory = NucleusLayerFactory::default();
        Arc::new(NucleusLayer {
            product_identity: Default::default(),
            name: "nucleus".into(),
            descriptor: factory.descriptor,
            connection_set: Arc::new(ConnectionSet::with_defaults()),
            state: Arc::new(RwLock::new(NucleusLayerState {
                instances: Vec::new(),
                fallback: None,
                routes: RouteTable::empty(),
                pending_roots: Vec::new(),
            })),
            next_instance_counter: AtomicU64::new(0),
        })
    }

    fn fallback_test_layer() -> Arc<NucleusLayer> {
        fallback_test_layer_with_policy(Default::default())
    }

    fn fallback_test_layer_with_policy(
        policy: crate::config::SignedInFallbackPolicy,
    ) -> Arc<NucleusLayer> {
        crate::driver::tests::registered_host();
        let layer = concrete_test_layer();
        let fallback =
            NucleusFallback::new(policy, "nucleus", None, Arc::clone(&layer.connection_set))
                .unwrap();
        let mut state = layer.state.write();
        state.fallback = Some(Arc::new(fallback));
        state.rebuild_routes();
        drop(state);
        layer
    }

    async fn stat_error(layer: &NucleusLayer, url: &Url) -> Error {
        layer
            .stat(
                Request::new(StatRequest {
                    address: url.clone(),
                    options: Default::default(),
                }),
                None,
            )
            .await
            .unwrap_err()
    }

    async fn touch_parked_fallback(layer: &NucleusLayer, url: &Url) -> ConnectionKey {
        ConnectionKey {
            target: layer.name.clone(),
            id: auth_required_id(stat_error(layer, url).await),
        }
    }

    fn auth_required_id(error: Error) -> ConnectionId {
        assert_eq!(error.code(), ErrorCode::AuthRequired);
        let Some(ErrorContext::Auth { connection_id, .. }) = error.context() else {
            panic!("first touch must identify the connection to sign in");
        };
        connection_id.clone()
    }

    fn store_test_pair(stable: &ConnectionId) -> ovstorage_plugin::oauth_secret_store::StoredPair {
        use ovstorage_plugin::oauth_secret_store::{
            StoredPair, read_pair, replace_pair, with_store_lock,
        };
        let pair = StoredPair {
            access_token: "test-access".into(),
            refresh_token: "test-refresh".into(),
            access_expires_at: None,
            refresh_expires_at: None,
            generation: 1,
            sign_in_generation: 1,
        };
        with_store_lock("nucleus", stable, || {
            replace_pair("nucleus", "nucleus", stable, &pair)
        })
        .unwrap();
        read_pair("nucleus", "nucleus", stable).unwrap().unwrap()
    }

    async fn empty_layer() -> LayerHandle {
        NucleusLayerFactory::default()
            .create_backend("nucleus", &LayerConfig::new(), None)
            .await
            .unwrap()
    }

    async fn add(layer: &LayerHandle, request: ConnectionRequest) -> Connection {
        layer
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "nucleus".into(),
                    connection: request,
                }),
                None,
            )
            .await
            .unwrap()
    }

    const UNCONFIGURED_ADDRESS: &str = "omniverse://unconfigured.invalid/Users/a.usd";

    fn grant(schemes: &[&str]) -> ConfigValue {
        ConfigValue::Toml(format!("signed_in_fallback = {schemes:?}\n"))
    }

    fn fallback_grant() -> LayerConfig {
        LayerConfig::from([("signed_in_fallback".into(), grant(&["omniverse"]))])
    }

    async fn fallback_layer(extra: &[(&str, ConfigValue)]) -> LayerHandle {
        crate::driver::tests::registered_host();
        let mut config = fallback_grant();
        for (key, value) in extra {
            config.insert((*key).into(), value.clone());
        }
        NucleusLayerFactory::default()
            .create_backend("nucleus", &config, None)
            .await
            .unwrap()
    }

    async fn roots_of(layer: &LayerHandle) -> Vec<RootInfo> {
        layer
            .list_address_roots(&Extensions::new(), None)
            .await
            .unwrap()
            .0
            .roots
    }

    async fn root_for(layer: &LayerHandle, address: &str) -> Result<RootInfo> {
        layer
            .root_info_for(&address::parse(address).unwrap(), &Extensions::new(), None)
            .await
    }

    async fn stat_at(layer: &LayerHandle, address: &str) -> Result<ObjectInfo> {
        layer
            .stat(
                Request::new(StatRequest {
                    address: address::parse(address).unwrap(),
                    options: Default::default(),
                }),
                None,
            )
            .await
    }

    async fn connection_view(layer: &dyn Layer) -> (Vec<Connection>, ConnectionUpdateStream) {
        let (snapshot, updates) = layer
            .list_connections(&Extensions::new(), None)
            .await
            .unwrap();
        (
            snapshot.connections,
            updates.expect("Nucleus publishes connection changes"),
        )
    }

    async fn next_change(updates: &mut ConnectionUpdateStream) -> ConnectionChange {
        tokio::time::timeout(std::time::Duration::from_secs(5), updates.next())
            .await
            .expect("timed out waiting for a connection change")
            .expect("connection stream closed")
            .unwrap()
    }

    async fn browser_sign_in(layer: &LayerHandle, id: &ConnectionId) -> AuthEvent {
        let stream = layer
            .authenticate_connection(
                Request::new(AuthenticateRequest {
                    key: ConnectionKey {
                        target: "nucleus".into(),
                        id: id.clone(),
                    },
                    capability: InteractiveAuthCapability::Browser,
                    auto_open_browser: false,
                }),
                None,
            )
            .await
            .unwrap();
        tokio::task::spawn_blocking(move || stream.last().unwrap().unwrap())
            .await
            .unwrap()
    }

    async fn assert_no_connections(layer: &dyn Layer) {
        let (snapshot, _) = layer
            .list_connections(&Extensions::new(), None)
            .await
            .unwrap();
        assert!(
            snapshot.connections.is_empty(),
            "{:?}",
            snapshot.connections
        );
    }

    #[tokio::test]
    async fn root_info_for_cached_respects_the_signed_in_fallback_grant() {
        let url = address::parse(UNCONFIGURED_ADDRESS).unwrap();
        let cx = Extensions::new();
        let layer = fallback_layer(&[]).await;
        let root = layer.root_info_for_cached(&url, &cx).unwrap().unwrap();
        assert_eq!(root.root.as_str(), "omniverse:///");
        assert_eq!(root, layer.root_info_for(&url, &cx, None).await.unwrap());
        assert_no_connections(layer.as_ref()).await;

        let layer = empty_layer().await;
        let error = layer.root_info_for_cached(&url, &cx).unwrap().unwrap_err();
        assert_eq!(error.code(), ErrorCode::NoRoute);
        assert_eq!(error.message(), "no route matches address");
    }

    #[tokio::test]
    async fn sync_fallback_lookup_leaves_the_session_cache_empty() {
        let layer = fallback_test_layer();
        let url = address::parse(UNCONFIGURED_ADDRESS).unwrap();
        let cx = Extensions::new();
        let root = layer.root_info_for_cached(&url, &cx).unwrap().unwrap();
        assert_eq!(root.connection_id, None);
        assert!(layer.fallback().unwrap().cache_is_empty());

        let _writer = layer.state.write();
        assert!(layer.root_info_for_cached(&url, &cx).is_none());
    }

    #[tokio::test]
    async fn fallback_is_off_by_default() {
        let layer = empty_layer().await;
        let error = stat_at(&layer, UNCONFIGURED_ADDRESS).await.unwrap_err();
        assert_eq!(error.code(), ErrorCode::NoRoute);
        assert_eq!(error.message(), "no route matches address");
        assert!(roots_of(&layer).await.is_empty());
        assert_eq!(
            root_for(&layer, UNCONFIGURED_ADDRESS)
                .await
                .unwrap_err()
                .code(),
            ErrorCode::NoRoute
        );
        assert_no_connections(layer.as_ref()).await;
    }

    #[tokio::test]
    async fn a_layer_holding_only_the_grant_seeds_no_connection_and_publishes_the_marked_scheme_root()
     {
        let layer = fallback_layer(&[]).await;
        let roots = roots_of(&layer).await;
        let [scheme] = roots.as_slice() else {
            panic!("expected one scheme root, got {roots:?}")
        };
        assert_eq!(scheme.root.as_str(), "omniverse:///");
        assert_eq!(scheme.layer_kind, "nucleus");
        assert_eq!(scheme.connection_id, None);
        assert!(!scheme.visible);
        assert_eq!(scheme.visibility, AddressVisibility::Hidden);
        assert_eq!(
            scheme.user_metadata[SCHEME_FALLBACK_METADATA_KEY],
            SCHEME_FALLBACK_SIGNED_IN
        );
        assert!(ovstorage_plugin::fallback::is_scheme_fallback_root(scheme));
        assert_eq!(scheme.range_read_strategy, RangeReadStrategy::Unsupported);
        assert_eq!(
            scheme.capabilities,
            Capabilities {
                has_real_directories: true,
                supports_list: true,
                wants_list_backed_stat: true,
                list_entry_fields: ovstorage_plugin::InfoFields::SIZE
                    | ovstorage_plugin::InfoFields::MTIME
                    | ovstorage_plugin::InfoFields::ETAG,
                stat_fields: ovstorage_plugin::InfoFields::SIZE
                    | ovstorage_plugin::InfoFields::MTIME
                    | ovstorage_plugin::InfoFields::ETAG,
                populates_subdirectory_metadata: true,
                supports_version_listing: true,
                version_list_order: Some(VersionListOrder::Newest),
                populates_effective_permissions_on_stat: true,
                supports_access_check: true,
                ..Capabilities::empty()
            }
        );
        assert_eq!(
            &root_for(&layer, UNCONFIGURED_ADDRESS).await.unwrap(),
            scheme
        );
        assert_no_connections(layer.as_ref()).await;

        let connection = add(&layer, anonymous_request("srv.invalid")).await;
        let url = address::parse("omniverse://srv.invalid/x").unwrap();
        let cx = Extensions::new();
        let configured = layer.root_info_for(&url, &cx, None).await.unwrap();
        assert_eq!(configured.root.as_str(), "omniverse://srv.invalid/");
        assert_eq!(configured.connection_id, Some(connection.id));
        assert_eq!(configured.owning_target.as_deref(), Some("nucleus"));
        assert_eq!(
            layer.root_info_for_cached(&url, &cx).unwrap().unwrap(),
            configured
        );
        assert_eq!(
            &root_for(&layer, UNCONFIGURED_ADDRESS).await.unwrap(),
            scheme
        );
        let roots = roots_of(&layer).await;
        assert_eq!(roots.len(), 2);
        assert!(roots.contains(scheme));
        assert!(roots.contains(&RootInfo {
            owning_target: None,
            ..configured
        }));
    }

    #[tokio::test]
    async fn fallback_root_is_opt_in_and_explicit_connections_take_precedence() {
        let cx = Extensions::new();
        let url = address::parse("omniverse://precedence.invalid/file").unwrap();
        let layer = fallback_layer(&[("server", ConfigValue::String("seed.invalid".into()))]).await;
        let (snapshot, _) = layer.list_address_roots(&cx, None).await.unwrap();
        let scheme = layer.root_info_for(&url, &cx, None).await.unwrap();
        assert_eq!(scheme.root.as_str(), "omniverse:///");
        assert_eq!(scheme.visibility, AddressVisibility::Hidden);
        assert_eq!(
            scheme.user_metadata[SCHEME_FALLBACK_METADATA_KEY],
            SCHEME_FALLBACK_SIGNED_IN
        );
        assert_eq!(snapshot.roots.len(), 2);
        assert_eq!(snapshot.roots[0], scheme);
        assert_eq!(snapshot.roots[1].root.as_str(), "omniverse://seed.invalid/");

        let explicit = add(&layer, anonymous_request("precedence.invalid")).await;
        assert_eq!(
            layer
                .root_info_for(&url, &cx, None)
                .await
                .unwrap()
                .connection_id
                .as_ref(),
            Some(&explicit.id)
        );
        layer
            .remove_connection(
                Request::new(ConnectionKey {
                    target: "nucleus".into(),
                    id: explicit.id,
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(layer.root_info_for(&url, &cx, None).await.unwrap(), scheme);
    }

    async fn invalid_policy(config: LayerConfig) -> Error {
        let error = NucleusLayerFactory::default()
            .create_backend("nucleus", &config, None)
            .await
            .err()
            .expect("invalid layer policy was accepted");
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        error
    }

    #[tokio::test]
    async fn a_grant_naming_a_scheme_this_kind_does_not_serve_is_refused() {
        for scheme in ["s3", "omni"] {
            let error = invalid_policy(LayerConfig::from([(
                "signed_in_fallback".into(),
                grant(&[scheme]),
            )]))
            .await;
            assert!(error.message().contains(&format!("`{scheme}`")));
            assert!(
                error
                    .message()
                    .contains("the accepted schemes are omniverse")
            );
        }
    }

    #[tokio::test]
    async fn a_non_array_grant_is_refused() {
        let error = invalid_policy(LayerConfig::from([(
            "signed_in_fallback".into(),
            ConfigValue::String("omniverse".into()),
        )]))
        .await;
        assert_eq!(
            error.message(),
            "`signed_in_fallback` must be a TOML array of scheme strings"
        );
    }

    #[tokio::test]
    async fn an_unknown_signed_in_fallback_key_is_refused_even_without_a_grant() {
        let key = "signed_in_fallback_max_backends";
        let error = invalid_policy(LayerConfig::from([(key.into(), ConfigValue::Int(10))])).await;
        assert!(error.message().contains(key));
    }

    #[tokio::test]
    async fn tunables_out_of_range_are_refused() {
        for (key, max) in [
            ("signed_in_fallback_max_sessions", 100_000),
            ("signed_in_fallback_mints_per_minute", 1_000_000),
        ] {
            for value in [0, max + 1] {
                let error =
                    invalid_policy(LayerConfig::from([(key.into(), ConfigValue::Int(value))]))
                        .await;
                assert!(error.message().contains(key));
            }
        }
    }

    #[tokio::test]
    async fn a_connection_request_carrying_a_fallback_key_is_refused() {
        for target in ["nucleus", "studio"] {
            let layer = NucleusLayerFactory::default()
                .create_backend(target, &LayerConfig::new(), None)
                .await
                .unwrap();
            let request = || {
                let mut connection = anonymous_request("misplaced.invalid");
                connection.config.extend(fallback_grant());
                Request::new(LayerConnectionRequest {
                    target: target.into(),
                    connection,
                })
            };
            for error in [
                layer.add_connection(request(), None).await.unwrap_err(),
                layer.probe(request(), None).await.unwrap_err(),
            ] {
                assert_eq!(error.code(), ErrorCode::InvalidArgument);
                assert!(
                    error
                        .message()
                        .contains(&format!("[ovstorage.layers.{target}]"))
                );
            }
            assert_no_connections(layer.as_ref()).await;
        }
    }

    #[tokio::test]
    async fn first_touch_announces_one_hidden_connection_and_reads_use_its_session() {
        use futures::FutureExt as _;

        crate::driver::tests::registered_host();
        let (mock, handshakes) = install_mock_handshake();
        let layer = NucleusLayerFactory::default()
            .create_backend("studio", &fallback_grant(), None)
            .await
            .unwrap();
        let cx = Extensions::new();
        let (snapshot, updates) = layer.list_connections(&cx, None).await.unwrap();
        assert!(snapshot.connections.is_empty());
        let mut updates = updates.unwrap();
        let root = address::parse("omniverse://first-touch.invalid:444/").unwrap();
        let read = |path| {
            layer.read(
                Request::new(ReadRequest {
                    address: root.join(path).unwrap(),
                    options: ReadOptions::default(),
                }),
                None,
            )
        };
        let (first, concurrent) = tokio::join!(read("a"), read("b"));
        let hit = read("c").await;
        clear_handshake_override();

        let Some(Some(Ok(ConnectionChange::Added(connection)))) = updates.next().now_or_never()
        else {
            panic!("first touch must announce the connection with its address");
        };
        assert_eq!(connection.visible, Some(false));
        assert_eq!(connection.current_addresses, vec![root.clone()]);
        assert_eq!(
            connection.capabilities,
            read_only_capabilities(native_capabilities())
        );
        assert_eq!(
            connection.user_metadata[SCHEME_FALLBACK_METADATA_KEY],
            SCHEME_FALLBACK_SIGNED_IN
        );
        assert_eq!(connection.owning_target.as_deref(), Some("studio"));
        assert!(matches!(
            connection.auth_state,
            ConnectionAuthState::AwaitingAuth { .. }
        ));
        for outcome in [first, concurrent, hit] {
            let error = outcome.unwrap_err();
            assert_eq!(error.code(), ErrorCode::AuthRequired);
            assert_eq!(
                error.context(),
                Some(&ErrorContext::Auth {
                    connection_id: connection.id.clone(),
                    reason: Some("signed_in_fallback_awaiting_sign_in".into()),
                    expired_at: None,
                })
            );
            let action = error.next_action().unwrap();
            for expected in [
                "authenticate_connection",
                "studio",
                &connection.id.0,
                root.as_str(),
            ] {
                assert!(action.contains(expected));
            }
        }
        assert!(updates.next().now_or_never().is_none());
        assert_eq!(handshakes.load(Ordering::SeqCst), 0);
        let (roots, _) = layer.list_address_roots(&cx, None).await.unwrap();
        assert_eq!(roots.roots.len(), 1);
        assert_eq!(roots.roots[0].root.as_str(), "omniverse:///");

        let authenticate = |capability| {
            layer.authenticate_connection(
                Request::new(AuthenticateRequest {
                    key: ConnectionKey {
                        target: "studio".into(),
                        id: connection.id.clone(),
                    },
                    capability,
                    auto_open_browser: false,
                }),
                None,
            )
        };
        let terminal = |stream: AuthEventStream| {
            tokio::task::spawn_blocking(move || stream.last().unwrap().unwrap())
        };
        let stream = authenticate(InteractiveAuthCapability::None).await.unwrap();
        let AuthEvent::Failed { error } = terminal(stream).await.unwrap() else {
            panic!("a host without interactive auth must receive the refusal");
        };
        assert_eq!(error.code(), ErrorCode::AuthRequired);
        let Some(Some(Ok(ConnectionChange::Updated(parked)))) = updates.next().now_or_never()
        else {
            panic!("a failed sign-in must publish the parked connection");
        };
        assert_eq!(parked.id, connection.id);
        assert!(matches!(
            parked.auth_state,
            ConnectionAuthState::AwaitingAuth {
                last_attempt: Some(AuthAttempt { error: Some(_), .. }),
                ..
            }
        ));
        assert_eq!(
            read("a").await.unwrap_err().code(),
            ErrorCode::CredentialUnavailable
        );

        let stream = authenticate(InteractiveAuthCapability::Browser)
            .await
            .unwrap();
        assert!(matches!(
            terminal(stream).await.unwrap(),
            AuthEvent::Succeeded { .. }
        ));
        let payload = b"first-touch asset";
        mock.enqueue_read_answer(RawFrame::from_json_with_blob(
            &json!({"status": "OK", "size": payload.len()}),
            payload.to_vec(),
        ));
        let ReadResult::Bytes { bytes, .. } = read("a").await.unwrap() else {
            panic!("expected inline asset bytes after sign-in");
        };
        assert_eq!(bytes.as_slice(), payload);
        enqueue_three_entry_listing(&mock);
        let mut listing = layer
            .list_stream(
                Request::new(ListRequest {
                    prefix: root.join("Users/alice/").unwrap(),
                    options: ListOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            listing.next().await.unwrap().unwrap().address,
            root.join("Users/alice/a.usd").unwrap()
        );
        assert_eq!(handshakes.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn signed_in_fallback_reads_the_checkpoint_returned_by_list_versions() {
        let (mock, _) = install_mock_handshake();
        let layer = fallback_layer(&[]).await;
        let asset = "omniverse://version-list.invalid/asset";
        let id = auth_required_id(stat_at(&layer, asset).await.unwrap_err());
        clear_handshake_override();
        assert!(matches!(
            browser_sign_in(&layer, &id).await,
            AuthEvent::Succeeded { .. }
        ));

        mock.enqueue(CannedResponse {
            interface: "Connection".into(),
            method: "get_checkpoints".into(),
            frames: vec![RawFrame::from_json(&json!({
                "status": "OK", "checkpoints": [{"status": "OK", "checkpoint_id": 7}]
            }))],
        });
        let mut versions = layer
            .list_versions(
                Request::new(ListVersionsRequest {
                    address: address::parse(asset).unwrap(),
                    options: Default::default(),
                }),
                None,
            )
            .await
            .unwrap();
        let version = versions
            .next()
            .await
            .unwrap()
            .unwrap()
            .versioned_address
            .unwrap();
        assert_eq!(version.query(), Some("&7"));
        assert_eq!(
            root_for(&layer, version.as_str())
                .await
                .unwrap()
                .root
                .as_str(),
            "omniverse:///"
        );

        let payload = b"version seven";
        mock.enqueue_read_answer(RawFrame::from_json_with_blob(
            &json!({"status": "OK", "size": payload.len()}),
            payload.to_vec(),
        ));
        let result = layer
            .read(
                Request::new(ReadRequest {
                    address: version,
                    options: Default::default(),
                }),
                None,
            )
            .await
            .unwrap();
        let ReadResult::Bytes { bytes, .. } = result else {
            panic!("expected inline checkpoint bytes")
        };
        assert_eq!(bytes.as_slice(), payload);
        assert_eq!(
            mock.requests().last().unwrap().params["path"]["checkpoint"],
            7
        );
    }

    #[tokio::test]
    async fn unauthenticated_fallback_read_identifies_the_session_to_sign_in_again() {
        let (mock, _) = install_mock_handshake();
        let layer = fallback_layer(&[]).await;
        let address = "omniverse://invalidated-session.invalid/asset";
        let parked = stat_at(&layer, address).await.unwrap_err();
        let action = parked.next_action().unwrap().to_owned();
        let id = auth_required_id(parked);
        clear_handshake_override();
        assert!(matches!(
            browser_sign_in(&layer, &id).await,
            AuthEvent::Succeeded { .. }
        ));

        mock.enqueue(CannedResponse {
            interface: "Connection".into(),
            method: "read_asset_version".into(),
            frames: vec![RawFrame::from_json(&json!({"status": "UNAUTHENTICATED"}))],
        });
        let error = layer
            .read(
                Request::new(ReadRequest {
                    address: address::parse(address).unwrap(),
                    options: ReadOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::AuthRequired);
        assert_eq!(
            error.context(),
            Some(&ErrorContext::Auth {
                connection_id: id,
                reason: Some("status_unauthenticated".into()),
                expired_at: None,
            })
        );
        assert_eq!(error.next_action(), Some(action.as_str()));
    }

    #[tokio::test]
    async fn expired_fallback_read_identifies_the_session_after_a_failed_refresh() {
        let session = NucleusSession {
            refresh_token: Some("revoked-refresh".into()),
            ..synthetic_session()
        };
        let (mock, _) = install_mock_handshake_with_session(session, None);
        let refreshes = Arc::new(AtomicUsize::new(0));
        let attempts = Arc::clone(&refreshes);
        crate::backend::session::TEST_REFRESH_OVERRIDE.with(|slot| {
            *slot.borrow_mut() = Some(Arc::new(move || {
                attempts.fetch_add(1, Ordering::SeqCst);
                Err(Error::new(ErrorCode::AuthRequired, "refresh token revoked"))
            }));
        });
        let layer = fallback_layer(&[]).await;
        let address = "omniverse://expired-fallback-session.invalid/asset";
        let parked = stat_at(&layer, address).await.unwrap_err();
        let action = parked.next_action().unwrap().to_owned();
        let id = auth_required_id(parked);
        clear_handshake_override();
        assert!(matches!(
            browser_sign_in(&layer, &id).await,
            AuthEvent::Succeeded { .. }
        ));

        mock.enqueue(CannedResponse {
            interface: "Connection".into(),
            method: "read_asset_version".into(),
            frames: vec![RawFrame::from_json(&json!({"status": "TOKEN_EXPIRED"}))],
        });
        let error = layer
            .read(
                Request::new(ReadRequest {
                    address: address::parse(address).unwrap(),
                    options: ReadOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(refreshes.load(Ordering::SeqCst), 1);
        assert_eq!(error.code(), ErrorCode::AuthExpired);
        assert_eq!(
            error.context(),
            Some(&ErrorContext::Auth {
                connection_id: id,
                reason: Some("status_token_expired".into()),
                expired_at: None,
            })
        );
        assert_eq!(error.next_action(), Some(action.as_str()));
    }

    async fn check_fallback_lft_redirects(
        address: &str,
        origin: &str,
        denied: &[&str],
        allowed: &[&str],
    ) {
        let address_url = address::parse(address).unwrap();
        let lft = crate::net::lft_client(
            origin.into(),
            0,
            "test-connection".into(),
            None,
            None,
            None,
            None,
            1024,
        )
        .unwrap()
        .with_cleartext_session(nucleus_discovery::is_local_cleartext(
            address_url.host_str().unwrap(),
        ));
        let expected_headers = lft.auth_headers();
        let (mock, _) =
            install_mock_handshake_with_session(synthetic_session(), Some(Arc::new(lft)));
        let layer = fallback_layer(&[]).await;
        let id = auth_required_id(stat_at(&layer, address).await.unwrap_err());
        clear_handshake_override();
        assert!(matches!(
            browser_sign_in(&layer, &id).await,
            AuthEvent::Succeeded { .. }
        ));

        let read_redirect = |destination: &str| {
            mock.enqueue_read_answer(RawFrame::from_json(&json!({
                "status": "OK",
                "uri_redirection": destination,
            })));
            layer.read(
                Request::new(ReadRequest {
                    address: address_url.clone(),
                    options: Default::default(),
                }),
                None,
            )
        };
        for &destination in denied {
            let error = read_redirect(destination).await.unwrap_err();
            assert_eq!(error.code(), ErrorCode::PermissionDenied);
        }
        for &destination in allowed {
            let ReadResult::Redirect(redirect) = read_redirect(destination).await.unwrap() else {
                panic!("expected an LFT redirect");
            };
            assert_eq!(redirect.request.url, destination);
            assert_eq!(redirect.request.headers, expected_headers);
            assert_eq!(redirect.scope.credential, RedirectCredential::Connection);
        }
    }

    #[tokio::test]
    async fn signed_in_fallback_refuses_an_advertised_https_origin_on_another_host() {
        check_fallback_lft_redirects(
            "omniverse://fallback-cross-host-lft.invalid/asset",
            "https://intranet.invalid",
            &["https://intranet.invalid/asset"],
            &[],
        )
        .await;
    }

    #[tokio::test]
    async fn signed_in_fallback_accepts_the_https_spelling_of_a_unicode_lft_host() {
        check_fallback_lft_redirects(
            "omniverse://büro.invalid:3030/asset",
            "https://xn--bro-hoa.invalid",
            &[],
            &["https://xn--bro-hoa.invalid/asset"],
        )
        .await;
    }

    #[tokio::test]
    async fn signed_in_fallback_only_returns_redirects_to_the_session_lft_origin() {
        check_fallback_lft_redirects(
            "omniverse://lft.invalid:3030/asset",
            "https://lft.invalid",
            &[
                "file:///fixture.usd",
                "relative/asset",
                "http://lft.invalid/asset",
                "https://other.invalid/asset",
                "https://lft.invalid:8443/asset",
            ],
            &["https://lft.invalid/asset", "https://lft.invalid:443/asset"],
        )
        .await;
        check_fallback_lft_redirects(
            "omniverse://fallback-remote-http-lft.invalid/asset",
            "http://fallback-remote-http-lft.invalid",
            &["http://fallback-remote-http-lft.invalid/asset"],
            &[],
        )
        .await;
        check_fallback_lft_redirects(
            "omniverse://fallback-remote-loopback-lft.invalid/asset",
            "http://localhost:8080",
            &["http://localhost:8080/asset"],
            &[],
        )
        .await;
        check_fallback_lft_redirects(
            "omniverse://fallback-local-remote-lft.local/asset",
            "http://lft.invalid",
            &["http://lft.invalid/asset"],
            &[],
        )
        .await;
        check_fallback_lft_redirects(
            "omniverse://fallback-local-http-lft.local:3030/asset",
            "http://fallback-local-http-lft.local:8080",
            &[],
            &["http://fallback-local-http-lft.local:8080/asset"],
        )
        .await;
        check_fallback_lft_redirects(
            "omniverse://fallback-metadata-lft.invalid/asset",
            "https://metadata.google.internal",
            &["https://metadata.google.internal/asset"],
            &[],
        )
        .await;
    }

    #[tokio::test]
    async fn fallback_stat_and_list_intersect_object_permissions_with_read() {
        let (mock, _) = install_mock_handshake();
        let layer = fallback_layer(&[]).await;
        let folder = "omniverse://fallback-object-acl.invalid/Projects/";
        let id = auth_required_id(stat_at(&layer, folder).await.unwrap_err());
        assert!(matches!(
            browser_sign_in(&layer, &id).await,
            AuthEvent::Succeeded { .. }
        ));

        for expected in [EffectivePermissions::READ, EffectivePermissions::all()] {
            if expected == EffectivePermissions::all() {
                add(&layer, api_token_request("fallback-object-acl.invalid")).await;
            }
            mock.enqueue(CannedResponse {
                interface: "Connection".into(),
                method: "stat2".into(),
                frames: vec![RawFrame::from_json(&json!({
                    "status": "OK", "type": "folder", "acl": ["write"]
                }))],
            });
            assert_eq!(
                stat_at(&layer, folder).await.unwrap().effective_permissions,
                Some(expected)
            );
            mock.enqueue(CannedResponse {
                interface: "Connection".into(),
                method: "list2".into(),
                frames: vec![RawFrame::from_json(&json!({
                    "status": "DONE", "entries": [
                        {"path": "/Projects/a", "path_type": "asset", "acl": ["admin"]},
                        {"path": "/Projects/b", "path_type": "asset", "acl": []},
                        {"path": "/Projects/c", "path_type": "asset"},
                    ]
                }))],
            });
            let mut entries = layer
                .list_stream(
                    Request::new(ListRequest {
                        prefix: address::parse(folder).unwrap(),
                        options: Default::default(),
                    }),
                    None,
                )
                .await
                .unwrap();
            for permissions in [Some(expected), Some(EffectivePermissions::empty()), None] {
                assert_eq!(
                    entries.next().await.unwrap().unwrap().effective_permissions,
                    permissions
                );
            }
            assert!(entries.next().await.is_none());
        }
        clear_handshake_override();
    }

    #[tokio::test]
    async fn fallback_check_access_combines_the_server_acl_with_the_read_only_route() {
        let (mock, _) = install_mock_handshake();
        let layer = fallback_layer(&[]).await;
        let address = "omniverse://fallback-acl.invalid/model.usd";
        let id = auth_required_id(stat_at(&layer, address).await.unwrap_err());
        assert!(matches!(
            browser_sign_in(&layer, &id).await,
            AuthEvent::Succeeded { .. }
        ));

        let check = |acl: &[&str], operations| {
            mock.enqueue(CannedResponse {
                interface: "Connection".into(),
                method: "get_acl_resolved".into(),
                frames: vec![RawFrame::from_json(&json!({
                    "status": "OK",
                    "ts": {},
                    "responses": [{
                        "status": "OK",
                        "acl": {"test-user": {"acl": acl, "path": "/"}}
                    }]
                }))],
            });
            layer.check_access(
                Request::new(CheckAccessRequest {
                    address: address::parse(address).unwrap(),
                    operations,
                }),
                None,
            )
        };
        let operations = AccessOps {
            read: true,
            write: true,
            delete: true,
            update_metadata: true,
        };
        let decision = check(&["write"], operations.clone()).await.unwrap();
        assert!(!decision.allowed);
        assert_eq!(
            decision.denied_ops,
            AccessOps {
                read: false,
                ..operations.clone()
            }
        );
        let read = AccessOps {
            read: true,
            ..Default::default()
        };
        assert!(check(&["read"], read.clone()).await.unwrap().allowed);
        let denied = check(&[], read.clone()).await.unwrap();
        assert!(!denied.allowed);
        assert_eq!(denied.denied_ops, read);

        add(&layer, api_token_request("fallback-acl.invalid")).await;
        let configured = check(&["write"], operations).await.unwrap();
        assert!(configured.allowed);
        assert_eq!(configured.denied_ops, AccessOps::default());
        clear_handshake_override();
    }

    #[tokio::test]
    async fn a_first_touch_registers_one_hidden_connection_and_signs_in_through_authenticate_connection()
     {
        let (mock, handshakes) = install_mock_handshake();
        let layer = fallback_layer(&[]).await;
        let (initial, mut updates) = connection_view(layer.as_ref()).await;
        assert!(initial.is_empty());

        let id = auth_required_id(stat_at(&layer, UNCONFIGURED_ADDRESS).await.unwrap_err());
        let (connections, _) = connection_view(layer.as_ref()).await;
        let [parked] = connections.as_slice() else {
            panic!("expected one fallback connection, got {connections:?}");
        };
        assert_eq!(parked.id, id);
        assert_eq!(parked.visible, Some(false));
        assert_eq!(
            parked.user_metadata[SCHEME_FALLBACK_METADATA_KEY],
            SCHEME_FALLBACK_SIGNED_IN
        );
        assert_eq!(parked.owning_target.as_deref(), Some("nucleus"));
        assert_eq!(
            parked.current_addresses,
            [address::parse("omniverse://unconfigured.invalid/").unwrap()]
        );
        assert!(matches!(
            parked.auth_state,
            ConnectionAuthState::AwaitingAuth { .. }
        ));
        assert_eq!(
            next_change(&mut updates).await,
            ConnectionChange::Added(parked.clone())
        );
        assert_eq!(handshakes.load(Ordering::SeqCst), 0);

        let AuthEvent::Succeeded { connection, .. } = browser_sign_in(&layer, &id).await else {
            panic!("expected browser sign-in to succeed");
        };
        assert_eq!(connection.id, id);
        assert!(matches!(
            connection.auth_state,
            ConnectionAuthState::Authenticated { .. }
        ));
        enqueue_asset_stat(&mock, "/Users/a.usd");
        let info = stat_at(&layer, UNCONFIGURED_ADDRESS).await.unwrap();
        assert_eq!(info.etag.as_deref(), Some("etag-1"));
        assert_eq!(handshakes.load(Ordering::SeqCst), 1);
        assert_eq!(
            next_change(&mut updates).await,
            ConnectionChange::Updated((*connection).clone())
        );
        assert_eq!(connection_view(layer.as_ref()).await.0, [*connection]);
        assert_eq!(
            root_for(&layer, UNCONFIGURED_ADDRESS)
                .await
                .unwrap()
                .root
                .as_str(),
            "omniverse:///"
        );
        clear_handshake_override();
    }

    async fn wait_for_registered_connections(layer: &NucleusLayer, count: usize) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while layer.connection_set.registered_connection_count() != count {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("fallback registration count");
    }

    #[tokio::test]
    async fn abandoned_first_touch_rolls_back_the_unannounced_connection() {
        use crate::backend::session::TEST_WARM_CONTINUE_REQUEST;
        use futures::FutureExt as _;
        use ovstorage_plugin::oauth_secret_store::{delete_pair, read_pair, with_store_lock};
        use std::time::Duration;

        let layer = fallback_test_layer();
        let fallback = layer.fallback().unwrap();
        let mut updates = layer.connection_set.subscribe();
        let server = "abandoned-first-touch.invalid";
        let url = address::parse(&format!("omniverse://{server}/asset")).unwrap();
        let mut request = anonymous_request(server);
        request.config.remove("persistence_id");
        let stable = NucleusConfig::from_request(&request).unwrap().stable_id;
        let pair = store_test_pair(&stable);

        for cancel_by_token in [true, false] {
            let lock_key = stable.clone();
            let (locked, acquired) = tokio::sync::oneshot::channel();
            let (unlock, release) = std::sync::mpsc::channel();
            let holder = std::thread::spawn(move || {
                with_store_lock("nucleus", &lock_key, || {
                    locked.send(()).unwrap();
                    let _ = release.recv();
                    Ok(())
                })
                .unwrap();
            });
            acquired.await.unwrap();
            let (request, received) = tokio::sync::oneshot::channel();
            TEST_WARM_CONTINUE_REQUEST.with(|slot| *slot.borrow_mut() = Some(request));
            let token = CancellationToken::new();
            let mut read = layer.read(
                Request::new(ReadRequest {
                    address: url.clone(),
                    options: ReadOptions::default(),
                }),
                cancel_by_token.then(|| token.clone()),
            );
            tokio::select! {
                result = &mut read => panic!("first touch completed while the store was locked: {result:?}"),
                () = wait_for_registered_connections(&layer, 1) => {}
            }
            assert!(
                layer
                    .connection_set
                    .list_connections()
                    .connections
                    .is_empty()
            );
            if cancel_by_token {
                token.cancel();
                let outcome = tokio::time::timeout(Duration::from_secs(5), read.as_mut())
                    .await
                    .expect("the cancelled read returns while the store is locked");
                assert_eq!(outcome.unwrap_err().code(), ErrorCode::Cancelled);
            }
            drop(read);
            unlock.send(()).unwrap();
            holder.join().unwrap();
            wait_for_registered_connections(&layer, 0).await;
            assert!(
                tokio::time::timeout(Duration::from_secs(5), received)
                    .await
                    .expect("release the mock warm-continue request on rollback")
                    .is_err(),
                "cancelled before token redemption"
            );
            assert!(fallback.cache_is_empty());
            assert!(updates.next().now_or_never().is_none());
            assert_eq!(
                read_pair("nucleus", "nucleus", &stable).unwrap().as_ref(),
                Some(&pair)
            );
        }
        with_store_lock("nucleus", &stable, || {
            delete_pair("nucleus", "nucleus", &stable)
        })
        .unwrap();

        let fresh = touch_parked_fallback(&layer, &url).await;
        assert!(fallback.cached_instance(&fresh.id).is_some());
        assert_eq!(layer.connection_set.registered_connection_count(), 1);
    }

    #[tokio::test]
    async fn dropped_first_touch_persists_the_rotated_warm_continue_token() {
        use crate::backend::session::TEST_WARM_CONTINUE_REQUEST;
        use futures::FutureExt as _;
        use ovstorage_plugin::oauth_secret_store::read_pair;

        let layer = fallback_test_layer();
        let server = "dropped-warm-continue.invalid";
        let mut request = anonymous_request(server);
        request.config.remove("persistence_id");
        let stable = NucleusConfig::from_request(&request).unwrap().stable_id;
        let original = store_test_pair(&stable);
        let mut updates = layer.connection_set.subscribe();
        let (request, received) = tokio::sync::oneshot::channel();
        TEST_WARM_CONTINUE_REQUEST.with(|slot| *slot.borrow_mut() = Some(request));
        let address = address::parse(&format!("omniverse://{server}/asset")).unwrap();
        let read_asset = || {
            layer.read(
                Request::new(ReadRequest {
                    address: address.clone(),
                    options: Default::default(),
                }),
                None,
            )
        };
        let mut read = read_asset();
        let (consumed, respond) = tokio::select! {
            result = &mut read => panic!("first touch completed before token rotation: {result:?}"),
            request = tokio::time::timeout(std::time::Duration::from_secs(5), received) => {
                request.expect("first touch must redeem the stored token").unwrap()
            }
        };
        assert_eq!(consumed, original.refresh_token);
        drop(read);
        // A second caller still waits for the grant that consumed the predecessor.
        assert!(read_asset().now_or_never().is_none());
        assert_eq!(layer.next_instance_counter.load(Ordering::Relaxed), 1);
        let output = HandshakeOutput {
            ops: Arc::new(RuntimeOps::new(MockTransportHandle::new(Arc::new(
                MockTransport::new(),
            )))),
            lft: None,
            session: NucleusSession {
                refresh_token: Some("new-refresh".into()),
                ..synthetic_session()
            },
        };
        assert!(
            respond.send(output).is_ok(),
            "warm continuation must accept its successor"
        );
        wait_for_registered_connections(&layer, 0).await;
        let pair = read_pair("nucleus", "nucleus", &stable).unwrap().unwrap();
        assert_eq!(pair.refresh_token, "new-refresh");
        assert!(pair.generation > original.generation);
        assert_eq!(pair.sign_in_generation, original.sign_in_generation);
        assert!(layer.fallback().unwrap().cache_is_empty());
        assert!(updates.next().now_or_never().is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_first_touches_of_one_host_build_once() {
        let layer = fallback_test_layer();
        let url = address::parse("omniverse://concurrent-touch.invalid/file").unwrap();
        let start = Arc::new(tokio::sync::Barrier::new(8));
        let mut touches = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let layer = Arc::clone(&layer);
            let url = url.clone();
            let start = Arc::clone(&start);
            touches.spawn(async move {
                start.wait().await;
                touch_parked_fallback(&layer, &url).await
            });
        }
        let mut keys = Vec::new();
        while let Some(key) = touches.join_next().await {
            keys.push(key.unwrap());
        }
        let (connections, _) = connection_view(layer.as_ref()).await;
        assert_eq!(connections.len(), 1);
        assert!(keys.iter().all(|key| key.id == connections[0].id));
        assert_eq!(layer.fallback().unwrap().cache_len(), 1);
        assert_eq!(layer.next_instance_counter.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn a_refused_sign_in_is_remembered_and_reads_are_not_retried_within_the_backoff() {
        let attempts = install_failing_handshake(ErrorCode::PermissionDenied);
        let layer = fallback_layer(&[]).await;
        let address = "omniverse://refused-sign-in.invalid/scene";
        let id = auth_required_id(stat_at(&layer, address).await.unwrap_err());
        let (_, mut updates) = connection_view(layer.as_ref()).await;
        let AuthEvent::Failed { error } = browser_sign_in(&layer, &id).await else {
            panic!("expected a refused sign-in");
        };
        assert_eq!(error.code(), ErrorCode::PermissionDenied);
        let refusal = stat_at(&layer, address).await.unwrap_err();
        assert_eq!(refusal.code(), ErrorCode::CredentialUnavailable);
        assert!(refusal.message().contains("sign-in"));
        let action = refusal.next_action().unwrap();
        assert!(
            action.starts_with("retry after ~60 s") || action.starts_with("retry after ~59 s"),
            "{action}"
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 1);

        let ConnectionChange::Updated(parked) = next_change(&mut updates).await else {
            panic!("expected a connection update after the refused sign-in");
        };
        assert_eq!(parked.id, id);
        assert!(matches!(
            parked.auth_state,
            ConnectionAuthState::AwaitingAuth {
                last_attempt: Some(_),
                ..
            }
        ));
        assert_eq!(connection_view(layer.as_ref()).await.0, [parked]);
        for _ in 2..=6 {
            assert!(
                matches!(browser_sign_in(&layer, &id).await, AuthEvent::Failed { error } if error.code() == ErrorCode::PermissionDenied)
            );
            let ConnectionChange::Updated(connection) = next_change(&mut updates).await else {
                panic!("expected an update for each refused sign-in");
            };
            assert_eq!(connection.id, id);
            assert!(matches!(
                connection.auth_state,
                ConnectionAuthState::AwaitingAuth {
                    last_attempt: Some(AuthAttempt { error: Some(error), .. }),
                    ..
                } if error.code() == ErrorCode::PermissionDenied
            ));
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 6);
        clear_handshake_override();
    }

    #[tokio::test]
    async fn a_recent_refusal_survives_lru_eviction_with_a_full_refusal_history() {
        install_failing_handshake(ErrorCode::PermissionDenied);
        let layer = fallback_test_layer_with_policy(crate::config::SignedInFallbackPolicy {
            max_sessions: 1,
            ..Default::default()
        });
        let fallback = layer.fallback().unwrap();
        let (server, fill_history) = fallback.full_expired_refusal_history();
        let url = address::parse(&format!("omniverse://{server}/scene")).unwrap();
        let first = touch_parked_fallback(&layer, &url).await;
        fill_history();
        let handle: LayerHandle = layer.clone();
        assert!(
            matches!(browser_sign_in(&handle, &first.id).await, AuthEvent::Failed { error } if error.code() == ErrorCode::PermissionDenied)
        );

        let other = address::parse("omniverse://extra-refusal.invalid/scene").unwrap();
        let second = touch_parked_fallback(&layer, &other).await;
        assert!(layer.connection_set.connection(&first.id).is_none());
        assert!(
            matches!(browser_sign_in(&handle, &second.id).await, AuthEvent::Failed { error } if error.code() == ErrorCode::PermissionDenied)
        );
        clear_handshake_override();
        let refusal = stat_error(&layer, &url).await;
        assert_eq!(refusal.code(), ErrorCode::CredentialUnavailable);
        assert!(refusal.message().contains(&server));
        assert!(fallback.cached_instance(&second.id).is_some());
    }

    #[tokio::test]
    async fn lru_retirement_preserves_a_refusal_before_its_callback_runs() {
        install_failing_handshake(ErrorCode::PermissionDenied);
        let layer = fallback_test_layer_with_policy(crate::config::SignedInFallbackPolicy {
            max_sessions: 1,
            ..Default::default()
        });
        let url = address::parse("omniverse://delayed-refusal.invalid/scene").unwrap();
        let key = touch_parked_fallback(&layer, &url).await;
        clear_handshake_override();
        let (_, mut updates) = connection_view(layer.as_ref()).await;
        let fallback = layer.fallback().unwrap();
        let id = key.id.clone();
        let (resume, paused) = std::sync::mpsc::channel();
        let paused = std::sync::Mutex::new(paused);
        let stream = layer
            .connection_set
            .authenticate_recording_interruptions(
                &key.id,
                InteractiveAuthCapability::Browser,
                None,
                move |succeeded| {
                    paused
                        .lock()
                        .unwrap()
                        .recv_timeout(std::time::Duration::from_secs(5))
                        .unwrap();
                    fallback.finish_sign_in(&id, succeeded);
                },
            )
            .await
            .unwrap();
        let delayed = tokio::task::spawn_blocking(move || stream.last().unwrap());
        assert!(
            matches!(next_change(&mut updates).await, ConnectionChange::Updated(view)
            if view.id == key.id && matches!(&view.auth_state, ConnectionAuthState::AwaitingAuth {
                last_attempt: Some(AuthAttempt { error: Some(error), .. }), ..
            } if error.code() == ErrorCode::PermissionDenied))
        );

        tokio::time::pause();
        tokio::time::advance(std::time::Duration::from_secs(50)).await;
        let other = address::parse("omniverse://replaces-delayed-refusal.invalid/scene").unwrap();
        touch_parked_fallback(&layer, &other).await;
        assert!(layer.connection_set.connection(&key.id).is_none());
        assert_eq!(
            stat_error(&layer, &url).await.code(),
            ErrorCode::CredentialUnavailable
        );
        resume.send(()).unwrap();
        assert!(matches!(
            delayed.await.unwrap(),
            Ok(AuthEvent::Failed { .. })
        ));

        tokio::time::advance(std::time::Duration::from_secs(11)).await;
        assert_ne!(touch_parked_fallback(&layer, &url).await.id, key.id);
    }

    #[tokio::test]
    async fn the_build_budget_refuses_a_second_host_while_hits_keep_answering() {
        let layer =
            fallback_layer(&[("signed_in_fallback_mints_per_minute", ConfigValue::Int(1))]).await;
        let a = "omniverse://budget-a.invalid/asset";
        let id = auth_required_id(stat_at(&layer, a).await.unwrap_err());
        let error = stat_at(&layer, "omniverse://budget-b.invalid/asset")
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::ResourceExhausted);
        assert_eq!(
            error.message(),
            "signed-in fallback mint budget exhausted; retry later"
        );
        assert!(error.code().retryable());
        assert_eq!(auth_required_id(stat_at(&layer, a).await.unwrap_err()), id);
        let (connections, _) = connection_view(layer.as_ref()).await;
        assert_eq!(connections.len(), 1);
        assert_eq!(connections[0].id, id);
    }

    #[tokio::test]
    async fn least_recently_used_sessions_are_retired_from_the_connection_set() {
        use futures::FutureExt as _;

        let layer =
            fallback_layer(&[("signed_in_fallback_max_sessions", ConfigValue::Int(1))]).await;
        let a = "omniverse://lru-a.invalid/asset";
        let first = auth_required_id(stat_at(&layer, a).await.unwrap_err());
        let (_, mut updates) = connection_view(layer.as_ref()).await;
        let b = auth_required_id(
            stat_at(&layer, "omniverse://lru-b.invalid/asset")
                .await
                .unwrap_err(),
        );

        // The mint retires A before B is announced, even on a current-thread runtime.
        assert_eq!(
            updates.next().now_or_never().unwrap().unwrap().unwrap(),
            ConnectionChange::Removed { id: first.clone() }
        );
        let added = updates.next().now_or_never().unwrap().unwrap().unwrap();
        let (connections, _) = connection_view(layer.as_ref()).await;
        assert_eq!(connections.len(), 1);
        assert_eq!(connections[0].id, b);
        assert_eq!(added, ConnectionChange::Added(connections[0].clone()));
        let fresh = auth_required_id(stat_at(&layer, a).await.unwrap_err());
        assert_ne!(fresh, first);
    }

    #[tokio::test]
    async fn first_read_evicted_before_announcement_returns_a_retryable_error() {
        use futures::FutureExt as _;

        let layer =
            fallback_layer(&[("signed_in_fallback_max_sessions", ConfigValue::Int(1))]).await;
        let (_, mut updates) = connection_view(layer.as_ref()).await;
        let (published, mut publication) = tokio::sync::mpsc::unbounded_channel();
        let first_read = FALLBACK_PUBLICATION.scope(
            published,
            layer.read(
                Request::new(ReadRequest {
                    address: address::parse("omniverse://unannounced-a.invalid/asset").unwrap(),
                    options: ReadOptions::default(),
                }),
                None,
            ),
        );

        let evict_first = async {
            let (first_id, resume) =
                tokio::time::timeout(std::time::Duration::from_secs(5), publication.recv())
                    .await
                    .expect("first read must reach cache publication")
                    .unwrap();
            assert_no_connections(layer.as_ref()).await;
            let second_id = auth_required_id(
                stat_at(&layer, "omniverse://unannounced-b.invalid/asset")
                    .await
                    .unwrap_err(),
            );
            assert_ne!(second_id, first_id);
            let ConnectionChange::Added(second) = next_change(&mut updates).await else {
                panic!("only the second connection should be announced");
            };
            assert_eq!(second.id, second_id);
            resume.send(()).unwrap();
            second
        };
        let (result, second) = tokio::join!(first_read, evict_first);
        let error = result.unwrap_err();
        assert_eq!(error.code(), ErrorCode::Transient);
        assert!(error.code().retryable());
        assert!(error.context().is_none());
        assert_eq!(connection_view(layer.as_ref()).await.0, [second]);
        assert!(updates.next().now_or_never().is_none());
    }

    #[tokio::test]
    async fn eviction_during_read_does_not_attach_the_retired_auth_id() {
        let layer = fallback_test_layer_with_policy(crate::config::SignedInFallbackPolicy {
            max_sessions: 1,
            ..Default::default()
        });
        let layer = layer.as_ref();
        let a = address::parse("omniverse://in-flight-a.invalid/asset").unwrap();
        let b = address::parse("omniverse://in-flight-b.invalid/asset").unwrap();
        let b = &b;
        let error = layer
            .recover(&a, None, |instance, target| async move {
                assert!(
                    layer
                        .connection_set
                        .connection(&instance.connection_id)
                        .is_some()
                );
                // B evicts A while A's dispatched read still owns its backend.
                touch_parked_fallback(layer, b).await;
                assert!(
                    layer
                        .connection_set
                        .connection(&instance.connection_id)
                        .is_none()
                );
                let error = instance
                    .backend
                    .read(target, ReadOptions::default(), None)
                    .await
                    .unwrap_err();
                assert_eq!(error.code(), ErrorCode::AuthRequired);
                Err::<(), _>(error)
            })
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Transient);
        assert!(error.code().retryable());
        assert!(error.context().is_none());
    }

    #[tokio::test]
    async fn an_explicit_connection_for_a_fallback_host_takes_over_and_retires_the_session() {
        use futures::FutureExt as _;
        use ovstorage_plugin::oauth_secret_store::read_pair;

        let layer = fallback_test_layer();
        let server = "srv.invalid";
        let url = address::parse(&format!("omniverse://{server}/asset")).unwrap();
        let key = touch_parked_fallback(&layer, &url).await;
        let fallback = layer.fallback().unwrap();
        let instance = fallback.cached_instance(&key.id).unwrap();
        let stable = &instance.backend.shared().config.stable_id;
        let pair = store_test_pair(stable);
        let mut updates = layer.connection_set.subscribe();

        // A distinct persistence ID makes an accidental purge observable even
        // with the set's protection for live connections sharing a stable ID.
        // A configured prefix scopes backend operations; its route still owns
        // the whole server, including the asset outside /Projects.
        let mut request = anonymous_request(server);
        request
            .config
            .insert("prefix".into(), ConfigValue::String("/Projects".into()));
        let explicit = layer
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: layer.name.clone(),
                    connection: request,
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            layer
                .root_info_for(&url, &Extensions::new(), None)
                .await
                .unwrap()
                .connection_id,
            Some(explicit.id.clone())
        );
        assert!(fallback.cache_is_empty());
        assert_eq!(
            connection_view(layer.as_ref()).await.0,
            vec![explicit.clone()]
        );
        assert_eq!(
            updates.next().now_or_never().unwrap().unwrap().unwrap(),
            ConnectionChange::Added(explicit)
        );
        assert_eq!(
            updates.next().now_or_never().unwrap().unwrap().unwrap(),
            ConnectionChange::Removed { id: key.id }
        );
        assert_eq!(read_pair("nucleus", "nucleus", stable).unwrap(), Some(pair));
    }

    #[tokio::test]
    async fn takeover_during_a_mint_retires_it_before_announcement() {
        use futures::FutureExt as _;

        let (mock, _) = install_mock_handshake();
        let layer = fallback_test_layer();
        let url = address::parse("omniverse://takeover-during-mint.invalid/asset").unwrap();
        let fallback = layer.fallback().unwrap();
        let mut updates = layer.connection_set.subscribe();
        let mut waiter = std::pin::pin!(layer.stat(
            Request::new(StatRequest {
                address: url.clone(),
                options: Default::default(),
            }),
            None,
        ));
        let instance = fallback
            .instance_for(&url, None, |server, claim| {
                let layer = &layer;
                let waiter = waiter.as_mut();
                async move {
                    let instance = layer.mint_fallback_instance(server.clone(), claim).await?;
                    // The second stat waits for this same claim. Install the
                    // explicit route before either caller sees the cached session.
                    assert!(futures::poll!(waiter).is_pending());
                    layer
                        .add_connection(
                            Request::new(LayerConnectionRequest {
                                target: layer.name.clone(),
                                connection: api_token_request(&server),
                            }),
                            None,
                        )
                        .await?;
                    Ok(instance)
                }
            })
            .await
            .unwrap();
        enqueue_asset_stat(&mock, "/asset");
        assert_eq!(waiter.await.unwrap().address, url);
        clear_handshake_override();
        assert!(
            !layer
                .fallback_is_current(&fallback, &instance, &url, true)
                .unwrap()
        );
        assert!(fallback.cache_is_empty());
        assert!(
            layer
                .connection_set
                .connection(&instance.connection_id)
                .is_none()
        );
        let Some(Some(Ok(ConnectionChange::Added(explicit)))) = updates.next().now_or_never()
        else {
            panic!("expected the explicit connection's announcement");
        };
        assert_ne!(explicit.id, instance.connection_id);
        assert!(updates.next().now_or_never().is_none());
    }

    #[tokio::test]
    async fn configured_removal_purges_the_pair_while_a_fallback_mint_is_unpublished() {
        use ovstorage_plugin::oauth_secret_store::read_pair;
        use tokio::sync::oneshot;

        let layer = fallback_test_layer();
        let fallback = layer.fallback().unwrap();
        let server = "unpublished-purge.invalid";
        let url = address::parse(&format!("omniverse://{server}/asset")).unwrap();
        let (registered, wait_for_registration) = oneshot::channel();
        let (resume, wait_for_removal) = oneshot::channel();
        let first_touch = async {
            let instance = fallback
                .instance_for(&url, None, |server, claim| {
                    let layer = &layer;
                    async move {
                        let instance = layer.mint_fallback_instance(server, claim).await?;
                        registered.send(instance.connection_id.clone()).unwrap();
                        wait_for_removal.await.unwrap();
                        Ok(instance)
                    }
                })
                .await?;
            layer.fallback_is_current(&fallback, &instance, &url, true)
        };
        let remove_configured = async {
            let hidden = wait_for_registration.await.unwrap();
            assert!(layer.connection_set.connection(&hidden).is_some());
            assert!(fallback.cache_is_empty());
            let request = NucleusFallback::connection_request(server);
            let stable = NucleusConfig::from_request(&request).unwrap().stable_id;
            let handle: LayerHandle = layer.clone();
            let configured = add(&handle, request).await;
            store_test_pair(&stable);
            let key = ConnectionKey {
                target: layer.name.clone(),
                id: configured.id,
            };
            let mut updates = layer.connection_set.subscribe();
            let (removal, ()) = tokio::join!(
                layer.remove_connection(Request::new(key.clone()), None),
                async {
                    assert_eq!(
                        next_change(&mut updates).await,
                        ConnectionChange::Removed { id: key.id }
                    );
                    resume.send(()).unwrap();
                }
            );
            removal.unwrap();
            assert!(read_pair("nucleus", "nucleus", &stable).unwrap().is_none());
            hidden
        };
        let (published, hidden) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(first_touch, remove_configured)
        })
        .await
        .expect("the mint and credential purge must both settle");
        assert!(!matches!(published, Ok(true)));
        assert!(layer.connection_set.connection(&hidden).is_none());
        assert!(fallback.cache_is_empty());
        let fresh = touch_parked_fallback(&layer, &url).await;
        assert_ne!(fresh.id, hidden);
    }

    #[tokio::test]
    async fn dropping_removal_during_purge_leaves_the_fallback_session_retired() {
        let layer = fallback_test_layer_with_policy(crate::config::SignedInFallbackPolicy {
            mints_per_minute: 2,
            ..Default::default()
        });
        let url = address::parse("omniverse://blocked-purge.invalid/asset").unwrap();
        let key = touch_parked_fallback(&layer, &url).await;
        let (removed, fresh) = assert_purge_blocks_fallback_reads(&layer, &url, &key).await;
        assert_eq!(removed, fresh);
    }

    #[tokio::test]
    async fn configured_removal_blocks_a_same_root_add_until_its_credential_is_purged() {
        let layer = fallback_test_layer();
        let request = NucleusFallback::connection_request("configured-readd-purge.invalid");
        let handle: LayerHandle = layer.clone();
        let configured = add(&handle, request.clone()).await;
        assert_removal_blocks_same_root_add(&layer, configured.id, request).await;
    }

    #[tokio::test]
    async fn hidden_removal_blocks_a_same_root_add_until_its_credential_is_purged() {
        let layer = fallback_test_layer();
        let server = "hidden-readd-purge.invalid";
        let url = address::parse(&format!("omniverse://{server}/asset")).unwrap();
        let hidden = touch_parked_fallback(&layer, &url).await;
        let request = NucleusFallback::connection_request(server);
        assert_removal_blocks_same_root_add(&layer, hidden.id, request).await;
    }

    async fn assert_removal_blocks_same_root_add(
        layer: &NucleusLayer,
        id: ConnectionId,
        request: ConnectionRequest,
    ) {
        use futures::FutureExt as _;
        use ovstorage_plugin::oauth_secret_store::{read_pair, with_store_lock};
        use std::time::Duration;

        let stable = NucleusConfig::from_request(&request).unwrap().stable_id;
        let instance = layer.instance_for_connection(&id).unwrap();
        assert_eq!(instance.backend.shared().config.stable_id, stable);
        let add_same_root = || {
            layer.add_connection(
                Request::new(LayerConnectionRequest {
                    target: layer.name.clone(),
                    connection: request.clone(),
                }),
                None,
            )
        };
        let pair = store_test_pair(&stable);
        let key = ConnectionKey {
            target: layer.name.clone(),
            id: id.clone(),
        };
        with_store_lock("nucleus", &stable, || {
            let mut removal = layer.remove_connection(Request::new(key), None);
            assert!(removal.as_mut().now_or_never().is_none());
            assert!(layer.connection_set.connection(&id).is_none());
            drop(removal);

            let error = add_same_root()
                .now_or_never()
                .expect("a same-root add must be refused while the purge is pending")
                .unwrap_err();
            assert_eq!(error.code(), ErrorCode::RouteConflict);
            assert_eq!(layer.connection_set.registered_connection_count(), 0);
            assert_eq!(read_pair("nucleus", "nucleus", &stable)?, Some(pair));
            Ok(())
        })
        .unwrap();
        let replacement = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match add_same_root().await {
                    Ok(connection) => break connection,
                    Err(error) => assert_eq!(error.code(), ErrorCode::RouteConflict),
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the root reservation must be released after the purge");
        assert!(read_pair("nucleus", "nucleus", &stable).unwrap().is_none());
        assert_ne!(replacement.id, id);
    }

    #[tokio::test]
    async fn removing_a_server_only_connection_blocks_fallback_until_its_credential_is_purged() {
        let layer = fallback_test_layer_with_policy(crate::config::SignedInFallbackPolicy {
            mints_per_minute: 1,
            ..Default::default()
        });
        let server = "configured-purge.invalid";
        let url = address::parse(&format!("omniverse://{server}/asset")).unwrap();
        let mut request = anonymous_request(server);
        request.config.remove("persistence_id");
        let handle: LayerHandle = layer.clone();
        let connection = add(&handle, request).await;
        let key = ConnectionKey {
            target: layer.name.clone(),
            id: connection.id,
        };
        let (removed, fresh) = assert_purge_blocks_fallback_reads(&layer, &url, &key).await;
        assert_eq!(removed, fresh);
    }

    #[tokio::test]
    async fn purging_a_distinct_credential_blocks_fallback_on_the_same_server() {
        let layer = fallback_test_layer_with_policy(crate::config::SignedInFallbackPolicy {
            mints_per_minute: 1,
            ..Default::default()
        });
        let server = "distinct-purge.invalid";
        let url = address::parse(&format!("omniverse://{server}/asset")).unwrap();
        let handle: LayerHandle = layer.clone();
        let connection = add(&handle, anonymous_request(server)).await;
        let key = ConnectionKey {
            target: layer.name.clone(),
            id: connection.id,
        };
        let (removed, fresh) = assert_purge_blocks_fallback_reads(&layer, &url, &key).await;
        assert_ne!(removed, fresh);
    }

    async fn assert_purge_blocks_fallback_reads(
        layer: &NucleusLayer,
        url: &Url,
        key: &ConnectionKey,
    ) -> (ConnectionId, ConnectionId) {
        use futures::FutureExt as _;
        use ovstorage_plugin::oauth_secret_store::{read_pair, with_store_lock};
        use std::time::Duration;

        let fallback = layer.fallback().unwrap();
        let instance = layer.instance_for_connection(&key.id).unwrap();
        let stable = &instance.backend.shared().config.stable_id;
        let pair = store_test_pair(stable);
        let mut updates = layer.connection_set.subscribe();
        let read_asset = || {
            layer.read(
                Request::new(ReadRequest {
                    address: url.clone(),
                    options: ReadOptions::default(),
                }),
                None,
            )
        };
        let assert_pending_removal = |error: &Error| {
            assert!(error.code().retryable(), "{error}");
            assert!(error.message().contains("remov"), "{error}");
            assert!(error.message().contains(url.host_str().unwrap()), "{error}");
        };
        with_store_lock("nucleus", stable, || {
            let mut removal = layer.remove_connection(Request::new(key.clone()), None);
            assert!(removal.as_mut().now_or_never().is_none());
            assert_eq!(
                updates.next().now_or_never().unwrap().unwrap()?,
                ConnectionChange::Removed { id: key.id.clone() }
            );
            let mut check_blocked_read = || {
                let error = read_asset()
                    .now_or_never()
                    .expect("the read should be refused while the purge is pending")
                    .unwrap_err();
                assert_pending_removal(&error);
                assert_eq!(layer.connection_set.registered_connection_count(), 0);
                assert!(fallback.cache_is_empty());
                assert!(updates.next().now_or_never().is_none());
            };
            check_blocked_read();
            drop(removal);
            check_blocked_read();
            assert_eq!(read_pair("nucleus", "nucleus", stable)?, Some(pair));
            Ok(())
        })
        .unwrap();
        assert_no_connections(layer).await;
        let fresh = tokio::time::timeout(Duration::from_secs(5), async {
            while read_pair("nucleus", "nucleus", stable).unwrap().is_some() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            loop {
                let error = read_asset().await.unwrap_err();
                if error.code() == ErrorCode::AuthRequired {
                    break auth_required_id(error);
                }
                assert_pending_removal(&error);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the durable credential purge must finish after the caller drops");
        assert_ne!(key.id, fresh);
        assert!(layer.connection_set.connection(&fresh).is_some());
        let fresh_instance = fallback.cached_instance(&fresh).unwrap();
        (
            stable.clone(),
            fresh_instance.backend.shared().config.stable_id.clone(),
        )
    }

    fn wait_for_cancel(cancel: Option<CancellationToken>) -> AuthEventStream {
        let (events, stream) = std::sync::mpsc::channel();
        tokio::spawn(async move {
            cancel.unwrap().cancelled().await;
            events.send(Ok(AuthEvent::Cancelled)).unwrap();
        });
        Box::new(stream.into_iter())
    }

    async fn interrupt_fallback_sign_in(
        layer: &NucleusLayer,
        key: &ConnectionKey,
        stream_override: crate::backend::session::InteractiveStreamOverride,
        cancel_flow: bool,
    ) -> Result<AuthEvent> {
        let instance = layer.fallback().unwrap().cached_instance(&key.id).unwrap();
        *instance
            .backend
            .shared()
            .interactive_stream_override
            .lock()
            .unwrap() = Some(stream_override);
        let cancel = CancellationToken::new();
        let stream = layer
            .authenticate_connection(
                Request::new(AuthenticateRequest {
                    key: key.clone(),
                    capability: InteractiveAuthCapability::Browser,
                    auto_open_browser: false,
                }),
                Some(cancel.clone()),
            )
            .await
            .unwrap();
        if cancel_flow {
            cancel.cancel();
        }
        tokio::task::spawn_blocking(move || stream.last().unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn eviction_cancels_pending_sign_in_without_backing_off_the_next_read() {
        let layer = fallback_test_layer_with_policy(crate::config::SignedInFallbackPolicy {
            max_sessions: 1,
            ..Default::default()
        });
        let url = address::parse("omniverse://pending-sign-in.invalid/asset").unwrap();
        let key = touch_parked_fallback(&layer, &url).await;
        let instance = layer.fallback().unwrap().cached_instance(&key.id).unwrap();
        *instance
            .backend
            .shared()
            .interactive_stream_override
            .lock()
            .unwrap() = Some(wait_for_cancel);
        let stream = layer
            .authenticate_connection(
                Request::new(AuthenticateRequest {
                    key: key.clone(),
                    capability: InteractiveAuthCapability::Browser,
                    auto_open_browser: false,
                }),
                None,
            )
            .await
            .unwrap();

        let other = address::parse("omniverse://evict-pending-sign-in.invalid/asset").unwrap();
        touch_parked_fallback(&layer, &other).await;
        assert!(layer.connection_set.connection(&key.id).is_none());
        let terminal = tokio::task::spawn_blocking(move || stream.last().unwrap())
            .await
            .unwrap();
        assert_eq!(terminal, Ok(AuthEvent::Cancelled));

        let error = layer
            .read(
                Request::new(ReadRequest {
                    address: url,
                    options: ReadOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        let fresh = auth_required_id(error);
        assert_ne!(fresh, key.id);
        assert!(layer.connection_set.connection(&fresh).is_some());
    }

    #[tokio::test]
    async fn interrupted_fallback_sign_in_publishes_the_attempt_and_backs_off_reads() {
        fn stream_error(_: Option<CancellationToken>) -> AuthEventStream {
            Box::new(std::iter::once(Err(Error::new(
                ErrorCode::Transient,
                "stream failed",
            ))))
        }

        let cases: [(_, _, crate::backend::session::InteractiveStreamOverride); 2] = [
            (
                "omniverse://cancelled-sign-in.invalid/asset",
                ErrorCode::AuthCancelled,
                wait_for_cancel,
            ),
            (
                "omniverse://sign-in-stream-error.invalid/asset",
                ErrorCode::Transient,
                stream_error,
            ),
        ];
        for (address, expected_code, stream_override) in cases {
            let layer = fallback_test_layer();
            let url = address::parse(address).unwrap();
            let key = touch_parked_fallback(&layer, &url).await;
            let (_, mut updates) = connection_view(layer.as_ref()).await;
            let event = interrupt_fallback_sign_in(
                &layer,
                &key,
                stream_override,
                expected_code == ErrorCode::AuthCancelled,
            )
            .await;
            if expected_code == ErrorCode::AuthCancelled {
                assert_eq!(event, Ok(AuthEvent::Cancelled));
            } else {
                assert_eq!(event.unwrap_err().code(), expected_code);
            }
            let ConnectionChange::Updated(parked) = next_change(&mut updates).await else {
                panic!("expected the interrupted sign-in to update the connection");
            };
            assert_eq!(parked.id, key.id);
            assert!(matches!(
                &parked.auth_state,
                ConnectionAuthState::AwaitingAuth {
                    last_attempt: Some(AuthAttempt { error: Some(error), .. }),
                    ..
                } if error.code() == expected_code
            ));
            assert_eq!(connection_view(layer.as_ref()).await.0, [parked]);
            assert_eq!(
                stat_error(&layer, &url).await.code(),
                ErrorCode::CredentialUnavailable
            );
        }
    }

    fn browser_then_cancel(cancel: Option<CancellationToken>) -> AuthEventStream {
        let (events, stream) = std::sync::mpsc::channel();
        events
            .send(Ok(AuthEvent::OpenBrowser {
                url: "https://login.invalid/".into(),
                expires_at: SystemTime::now() + std::time::Duration::from_secs(60),
            }))
            .unwrap();
        tokio::spawn(async move {
            cancel.unwrap().cancelled().await;
            let _ = events.send(Ok(AuthEvent::Cancelled));
        });
        Box::new(stream.into_iter())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancelling_and_dropping_a_foreign_auth_stream_records_the_attempt() {
        let layer = fallback_test_layer();
        let foreign: LayerHandle = ovstorage_plugin::consume_v2::ForeignVtableLayer::from_handle(
            ovstorage_plugin::export_handle(layer.clone()),
            None,
        )
        .unwrap();
        let address = "omniverse://cancel-foreign-stream.invalid/asset";
        let id = auth_required_id(stat_at(&foreign, address).await.unwrap_err());
        let instance = layer.fallback().unwrap().cached_instance(&id).unwrap();
        *instance
            .backend
            .shared()
            .interactive_stream_override
            .lock()
            .unwrap() = Some(browser_then_cancel);
        let (_, updates) = foreign
            .list_connections(&Extensions::new(), Some(CancellationToken::new()))
            .await
            .unwrap();
        let mut updates = updates.unwrap();
        let cancel = CancellationToken::new();
        let mut stream = foreign
            .authenticate_connection(
                Request::new(AuthenticateRequest {
                    key: ConnectionKey {
                        target: layer.name.clone(),
                        id: id.clone(),
                    },
                    capability: InteractiveAuthCapability::Browser,
                    auto_open_browser: false,
                }),
                Some(cancel.clone()),
            )
            .await
            .unwrap();
        assert!(matches!(
            stream.next(),
            Some(Ok(AuthEvent::OpenBrowser { .. }))
        ));
        // These run in the same turn, before the host's bridge task can wake.
        cancel.cancel();
        drop(stream);
        let ConnectionChange::Updated(parked) = next_change(&mut updates).await else {
            panic!("expected cancellation to update the live connection");
        };
        assert_eq!(parked.id, id);
        assert!(
            matches!(parked.auth_state, ConnectionAuthState::AwaitingAuth {
            last_attempt: Some(AuthAttempt { error: Some(error), .. }), ..
        } if error.code() == ErrorCode::AuthCancelled)
        );
        assert_eq!(
            stat_at(&foreign, address).await.unwrap_err().code(),
            ErrorCode::CredentialUnavailable
        );
    }

    async fn open_fallback_browser(
        layer: &NucleusLayer,
        key: &ConnectionKey,
        cancel: Option<CancellationToken>,
    ) -> AuthEventStream {
        let instance = layer.fallback().unwrap().cached_instance(&key.id).unwrap();
        *instance
            .backend
            .shared()
            .interactive_stream_override
            .lock()
            .unwrap() = Some(browser_then_cancel);
        let mut stream = layer
            .authenticate_connection(
                Request::new(AuthenticateRequest {
                    key: key.clone(),
                    capability: InteractiveAuthCapability::Browser,
                    auto_open_browser: false,
                }),
                cancel,
            )
            .await
            .unwrap();
        assert!(matches!(
            stream.next(),
            Some(Ok(AuthEvent::OpenBrowser { .. }))
        ));
        stream
    }

    #[tokio::test]
    async fn cancelling_after_open_browser_records_the_attempt_without_a_terminal_poll() {
        use futures::FutureExt as _;

        for (address, drop_immediately) in [
            ("omniverse://cancel-drop.invalid/asset", true),
            ("omniverse://cancel-unpolled.invalid/asset", false),
        ] {
            let layer = fallback_test_layer();
            let url = address::parse(address).unwrap();
            let key = touch_parked_fallback(&layer, &url).await;
            let (_, mut updates) = connection_view(layer.as_ref()).await;
            let cancel = CancellationToken::new();
            let stream = open_fallback_browser(&layer, &key, Some(cancel.clone())).await;
            let mut stream = Some(stream);
            cancel.cancel();
            if drop_immediately {
                drop(stream.take());
                assert_eq!(
                    stat_error(&layer, &url).await.code(),
                    ErrorCode::CredentialUnavailable
                );
            }
            let ConnectionChange::Updated(parked) = next_change(&mut updates).await else {
                panic!("expected cancellation to update the live connection");
            };
            assert_eq!(parked.id, key.id);
            assert!(
                matches!(&parked.auth_state, ConnectionAuthState::AwaitingAuth {
                last_attempt: Some(AuthAttempt { error: Some(error), .. }), ..
            } if error.code() == ErrorCode::AuthCancelled)
            );
            assert_eq!(
                stat_error(&layer, &url).await.code(),
                ErrorCode::CredentialUnavailable
            );
            drop(stream);
            assert_eq!(connection_view(layer.as_ref()).await.0, [parked]);
            assert_eq!(
                stat_error(&layer, &url).await.code(),
                ErrorCode::CredentialUnavailable
            );
            assert!(updates.next().now_or_never().is_none());
        }
    }

    #[tokio::test]
    async fn dropping_an_unfinished_sign_in_records_cancellation_with_or_without_a_token() {
        use futures::FutureExt as _;

        for caller in [Some(CancellationToken::new()), None] {
            let layer = fallback_test_layer();
            let url = address::parse("omniverse://abandoned-browser.invalid/asset").unwrap();
            let key = touch_parked_fallback(&layer, &url).await;
            let (_, mut updates) = connection_view(layer.as_ref()).await;
            let stream = open_fallback_browser(&layer, &key, caller.clone()).await;
            drop(stream);

            assert_eq!(
                stat_error(&layer, &url).await.code(),
                ErrorCode::CredentialUnavailable
            );
            let ConnectionChange::Updated(parked) = next_change(&mut updates).await else {
                panic!("abandoning a sign-in must update the connection");
            };
            assert_eq!(parked.id, key.id);
            assert!(matches!(parked.auth_state,
                ConnectionAuthState::AwaitingAuth {
                    last_attempt: Some(AuthAttempt { error: Some(ref error), .. }), ..
                } if error.code() == ErrorCode::AuthCancelled));
            assert_eq!(connection_view(layer.as_ref()).await.0, [parked]);
            assert!(updates.next().now_or_never().is_none());
            assert!(caller.is_none_or(|token| !token.is_cancelled()));
        }
    }

    #[tokio::test]
    async fn retry_after_cancelled_update_survives_the_first_pump_exiting() {
        check_retry_after_cancelled_handshake(
            "omniverse://retry-during-cancellation.invalid/asset",
            Err(Error::new(ErrorCode::AuthCancelled, "sign-in cancelled")),
        )
        .await;
    }

    #[tokio::test]
    async fn retry_after_cancelled_update_survives_the_first_handshake_succeeding() {
        check_retry_after_cancelled_handshake(
            "omniverse://late-success-after-cancellation.invalid/asset",
            Ok(mock_interactive_output()),
        )
        .await;
    }

    async fn queue_sign_in_success(
        layer: &dyn Layer,
        shared: &NucleusShared,
        key: &ConnectionKey,
        cancel: &CancellationToken,
    ) -> AuthEventStream {
        let (pump, mut status) = tokio::sync::mpsc::unbounded_channel();
        *shared.handshake_override.lock().unwrap() = Some(Arc::new(move || {
            pump.send(()).unwrap();
            Ok(mock_interactive_output())
        }));
        let stream = layer
            .authenticate_connection(
                Request::new(AuthenticateRequest {
                    key: key.clone(),
                    capability: InteractiveAuthCapability::Browser,
                    auto_open_browser: false,
                }),
                Some(cancel.clone()),
            )
            .await
            .unwrap();
        status.recv().await.unwrap();
        // The pump drops its copy of the callback after sending its terminal
        // event. Wait for that send without pulling the success from the stream.
        shared.handshake_override.lock().unwrap().take();
        assert_eq!(status.recv().await, None);
        assert!(shared.has_session());
        stream
    }

    #[tokio::test]
    async fn cancelled_update_discards_an_unpolled_pump_success() {
        let layer = fallback_test_layer();
        let url = address::parse("omniverse://cancel-queued-success.invalid/asset").unwrap();
        let key = touch_parked_fallback(&layer, &url).await;
        let instance = layer.fallback().unwrap().cached_instance(&key.id).unwrap();
        let (_, mut updates) = connection_view(layer.as_ref()).await;
        let cancel = CancellationToken::new();
        let stream =
            queue_sign_in_success(layer.as_ref(), instance.backend.shared(), &key, &cancel).await;
        cancel.cancel();
        let ConnectionChange::Updated(parked) = next_change(&mut updates).await else {
            panic!("expected cancellation to park the connection");
        };
        assert_eq!(parked.id, key.id);
        assert!(
            matches!(&parked.auth_state, ConnectionAuthState::AwaitingAuth {
            last_attempt: Some(AuthAttempt { error: Some(error), .. }), ..
        } if error.code() == ErrorCode::AuthCancelled)
        );
        assert_eq!(stream.last().unwrap(), Ok(AuthEvent::Cancelled));
        assert_eq!(connection_view(layer.as_ref()).await.0, [parked]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_foreign_auth_pull_observes_cancellation_before_a_queued_success() {
        let layer = fallback_test_layer();
        let foreign = ovstorage_plugin::consume_v2::ForeignVtableLayer::from_handle(
            ovstorage_plugin::export_handle(layer.clone()),
            None,
        )
        .unwrap();
        let url = address::parse("omniverse://foreign-queued-success.invalid/asset").unwrap();
        let key = touch_parked_fallback(&layer, &url).await;
        let instance = layer.fallback().unwrap().cached_instance(&key.id).unwrap();
        let (_, mut updates) = connection_view(layer.as_ref()).await;
        let cancel = CancellationToken::new();
        let mut stream =
            queue_sign_in_success(foreign.as_ref(), instance.backend.shared(), &key, &cancel).await;

        // Pull in the same turn, before the host's async cancel bridge can run.
        cancel.cancel();
        assert_eq!(stream.next(), Some(Ok(AuthEvent::Cancelled)));
        assert!(stream.next().is_none());
        let ConnectionChange::Updated(parked) = next_change(&mut updates).await else {
            panic!("expected cancellation to park the connection");
        };
        assert_eq!(parked.id, key.id);
        assert!(matches!(
            parked.auth_state,
            ConnectionAuthState::AwaitingAuth {
                last_attempt: Some(AuthAttempt { error: Some(error), .. }), ..
            } if error.code() == ErrorCode::AuthCancelled
        ));
        assert_eq!(
            stat_error(&layer, &url).await.code(),
            ErrorCode::CredentialUnavailable
        );
    }

    fn mock_interactive_output() -> HandshakeOutput {
        HandshakeOutput {
            ops: Arc::new(RuntimeOps::new(MockTransport::new())),
            lft: None,
            session: synthetic_session(),
        }
    }

    async fn check_retry_after_cancelled_handshake(
        address: &str,
        first_result: Result<HandshakeOutput>,
    ) {
        let layer = fallback_test_layer();
        let url = address::parse(address).unwrap();
        let key = touch_parked_fallback(&layer, &url).await;
        let instance = layer.fallback().unwrap().cached_instance(&key.id).unwrap();
        let shared = instance.backend.shared();
        let (started, mut pumps) = tokio::sync::mpsc::unbounded_channel();
        *shared.handshake_override.lock().unwrap() = Some(Arc::new(move || {
            let (complete, result) = std::sync::mpsc::channel();
            started.send(complete).unwrap();
            result.recv().unwrap()
        }));
        let authenticate = |cancel| {
            layer.authenticate_connection(
                Request::new(AuthenticateRequest {
                    key: key.clone(),
                    capability: InteractiveAuthCapability::Browser,
                    auto_open_browser: false,
                }),
                cancel,
            )
        };
        let (_, mut updates) = connection_view(layer.as_ref()).await;
        let cancel = CancellationToken::new();
        let first = authenticate(Some(cancel.clone())).await.unwrap();
        let first_pump = pumps.recv().await.unwrap();
        cancel.cancel();
        let ConnectionChange::Updated(parked) = next_change(&mut updates).await else {
            panic!("expected the cancellation update");
        };
        assert_eq!(parked.id, key.id);
        assert!(
            matches!(parked.auth_state, ConnectionAuthState::AwaitingAuth {
            last_attempt: Some(AuthAttempt { error: Some(error), .. }), ..
        } if error.code() == ErrorCode::AuthCancelled)
        );

        let retry = authenticate(None).await.unwrap();
        let retry_pump = pumps.recv().await.unwrap();
        let retry_generation = shared.identity_gen.load(Ordering::Acquire);
        // The retry has captured its identity generation. Let the cancelled
        // pump exit completely before the retry can install its session.
        first_pump.send(first_result).unwrap();
        assert_eq!(
            tokio::task::spawn_blocking(move || first.last().unwrap())
                .await
                .unwrap(),
            Ok(AuthEvent::Cancelled)
        );
        assert!(!shared.has_session());
        assert_eq!(
            shared.identity_gen.load(Ordering::Acquire),
            retry_generation
        );
        retry_pump.send(Ok(mock_interactive_output())).unwrap();
        let terminal = tokio::task::spawn_blocking(move || retry.last().unwrap())
            .await
            .unwrap();
        assert!(
            matches!(terminal, Ok(AuthEvent::Succeeded { .. })),
            "{terminal:?}"
        );
        assert!(shared.has_session());
    }

    #[tokio::test]
    async fn delayed_fallback_sign_in_success_preserves_a_later_refusal() {
        let layer = fallback_test_layer();
        let url = address::parse("omniverse://delayed-sign-in-success.invalid/asset").unwrap();
        install_mock_handshake();
        let key = touch_parked_fallback(&layer, &url).await;
        clear_handshake_override();

        let fallback = layer.fallback().unwrap();
        let instance = fallback.cached_instance(&key.id).unwrap();
        let id = key.id.clone();
        let (committed, wait_for_commit) = tokio::sync::oneshot::channel();
        let committed = std::sync::Mutex::new(Some(committed));
        let (resume, wait_for_refusal) = std::sync::mpsc::channel();
        let wait_for_refusal = std::sync::Mutex::new(wait_for_refusal);
        let stream = layer
            .connection_set
            .authenticate_recording_interruptions(
                &key.id,
                InteractiveAuthCapability::Browser,
                None,
                move |succeeded| {
                    assert!(succeeded);
                    committed.lock().unwrap().take().unwrap().send(()).unwrap();
                    wait_for_refusal.lock().unwrap().recv().unwrap();
                    fallback.finish_sign_in(&id, succeeded);
                },
            )
            .await
            .unwrap();
        let delayed = tokio::task::spawn_blocking(move || stream.last().unwrap());
        wait_for_commit.await.unwrap();

        *instance.backend.shared().handshake_override.lock().unwrap() = Some(Arc::new(|| {
            Err(Error::new(ErrorCode::PermissionDenied, "sign-in refused"))
        }));
        let handle: LayerHandle = layer.clone();
        assert!(matches!(
            browser_sign_in(&handle, &key.id).await,
            AuthEvent::Failed { error } if error.code() == ErrorCode::PermissionDenied
        ));
        assert_eq!(
            stat_error(&layer, &url).await.code(),
            ErrorCode::CredentialUnavailable
        );
        resume.send(()).unwrap();
        assert!(matches!(
            delayed.await.unwrap(),
            Ok(AuthEvent::Succeeded { .. })
        ));
        assert_eq!(
            stat_error(&layer, &url).await.code(),
            ErrorCode::CredentialUnavailable
        );
    }

    #[tokio::test]
    async fn cancelled_fallback_reauthentication_denies_reads_after_backoff() {
        let layer = fallback_test_layer();
        let url = address::parse("omniverse://cancel-live-fallback.invalid/asset").unwrap();
        let (mock, _) = install_mock_handshake();
        let key = touch_parked_fallback(&layer, &url).await;
        clear_handshake_override();
        let instance = layer.fallback().unwrap().cached_instance(&key.id).unwrap();
        let layer: LayerHandle = layer;
        assert!(matches!(
            browser_sign_in(&layer, &key.id).await,
            AuthEvent::Succeeded { .. }
        ));
        assert!(instance.backend.shared().has_session());

        let (finish, wait) = std::sync::mpsc::channel();
        let wait = std::sync::Mutex::new(wait);
        *instance.backend.shared().handshake_override.lock().unwrap() = Some(Arc::new(move || {
            wait.lock().unwrap().recv().unwrap();
            Err(Error::new(ErrorCode::AuthCancelled, "sign-in cancelled"))
        }));
        let (_, mut updates) = connection_view(layer.as_ref()).await;
        let cancel = CancellationToken::new();
        let stream = layer
            .authenticate_connection(
                Request::new(AuthenticateRequest {
                    key: key.clone(),
                    capability: InteractiveAuthCapability::Browser,
                    auto_open_browser: false,
                }),
                Some(cancel.clone()),
            )
            .await
            .unwrap();
        cancel.cancel();
        let ConnectionChange::Updated(parked) = next_change(&mut updates).await else {
            panic!("expected the cancelled sign-in attempt");
        };
        assert_eq!(parked.id, key.id);
        assert!(
            matches!(parked.auth_state, ConnectionAuthState::AwaitingAuth {
            last_attempt: Some(AuthAttempt { error: Some(error), .. }), ..
        } if error.code() == ErrorCode::AuthCancelled)
        );
        finish.send(()).unwrap();
        assert_eq!(
            tokio::task::spawn_blocking(move || stream.last().unwrap())
                .await
                .unwrap(),
            Ok(AuthEvent::Cancelled)
        );

        tokio::time::pause();
        tokio::time::advance(std::time::Duration::from_secs(61)).await;
        mock.enqueue_read_answer(RawFrame::from_json_with_blob(
            &json!({"status": "OK", "size": 1}),
            vec![42],
        ));
        let result = layer
            .read(
                Request::new(ReadRequest {
                    address: url,
                    options: Default::default(),
                }),
                None,
            )
            .await;
        assert_eq!(auth_required_id(result.unwrap_err()), key.id);
        assert!(mock.requests().is_empty());
    }

    #[tokio::test]
    async fn failed_fallback_sign_in_commit_publishes_the_attempt_and_backs_off_reads() {
        let layer = fallback_test_layer();
        let url = address::parse("omniverse://fallback-sign-in-commit.invalid/asset").unwrap();
        let (mock, handshakes) = install_mock_handshake();
        let key = touch_parked_fallback(&layer, &url).await;
        clear_handshake_override();
        let fallback = layer.fallback().unwrap();
        let instance = fallback.cached_instance(&key.id).unwrap();
        crate::driver::tests::registered_host()
            .fail_next_try_lock(&instance.backend.shared().config.stable_id);
        let (_, mut updates) = connection_view(layer.as_ref()).await;
        let layer: LayerHandle = layer;
        let AuthEvent::Failed { error } = browser_sign_in(&layer, &key.id).await else {
            panic!("expected the credential store lock to fail the sign-in commit");
        };
        assert_eq!(handshakes.load(Ordering::SeqCst), 1);
        assert_eq!(error.code(), ErrorCode::CredentialUnavailable);
        let ConnectionChange::Updated(parked) = next_change(&mut updates).await else {
            panic!("expected an update for the failed sign-in commit");
        };
        assert_eq!(parked.id, key.id);
        assert!(matches!(
            &parked.auth_state,
            ConnectionAuthState::AwaitingAuth {
                last_attempt: Some(AuthAttempt { error: Some(recorded), .. }),
                ..
            } if recorded == &error
        ));
        assert_eq!(connection_view(layer.as_ref()).await.0, [parked]);
        let read = || {
            layer.read(
                Request::new(ReadRequest {
                    address: url.clone(),
                    options: Default::default(),
                }),
                None,
            )
        };
        assert_eq!(
            read().await.unwrap_err().code(),
            ErrorCode::CredentialUnavailable
        );

        tokio::time::pause();
        tokio::time::advance(std::time::Duration::from_secs(60)).await;
        let payload = b"asset after committed sign-in";
        mock.enqueue_read_answer(RawFrame::from_json_with_blob(
            &json!({"status": "OK", "size": payload.len()}),
            payload.to_vec(),
        ));
        assert_eq!(auth_required_id(read().await.unwrap_err()), key.id);
        assert!(mock.requests().is_empty());

        assert!(matches!(
            browser_sign_in(&layer, &key.id).await,
            AuthEvent::Succeeded { .. }
        ));
        let ReadResult::Bytes { bytes, .. } = read().await.unwrap() else {
            panic!("expected inline bytes after the successful sign-in");
        };
        assert_eq!(bytes.as_slice(), payload);
        assert_eq!(handshakes.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn repeated_fallback_cancellations_keep_the_connection_awaiting_sign_in() {
        let layer = fallback_test_layer();
        let url = address::parse("omniverse://cancelled-attempt-limit.invalid/asset").unwrap();
        install_mock_handshake();
        let key = touch_parked_fallback(&layer, &url).await;
        clear_handshake_override();
        let (_, mut updates) = connection_view(layer.as_ref()).await;
        for _ in 0..6 {
            assert_eq!(
                interrupt_fallback_sign_in(&layer, &key, wait_for_cancel, true).await,
                Ok(AuthEvent::Cancelled)
            );
            let ConnectionChange::Updated(connection) = next_change(&mut updates).await else {
                panic!("expected an update for each cancelled sign-in");
            };
            assert_eq!(connection.id, key.id);
            assert!(matches!(
                &connection.auth_state,
                ConnectionAuthState::AwaitingAuth {
                    last_attempt: Some(AuthAttempt { error: Some(error), .. }),
                    ..
                } if error.code() == ErrorCode::AuthCancelled
            ));
            assert_eq!(connection_view(layer.as_ref()).await.0, [connection]);
        }
        let layer: LayerHandle = layer;
        assert!(matches!(
            browser_sign_in(&layer, &key.id).await,
            AuthEvent::Succeeded { connection, .. }
                if matches!(connection.auth_state, ConnectionAuthState::Authenticated { .. })
        ));
    }

    #[tokio::test]
    async fn failed_fallback_rotation_clears_the_session_and_stored_credential() {
        use ovstorage_plugin::oauth_secret_store::read_pair;

        let layer = fallback_test_layer();
        let server = "fallback-rotation.invalid";
        let url = address::parse(&format!("omniverse://{server}/asset")).unwrap();
        install_mock_handshake();
        let key = touch_parked_fallback(&layer, &url).await;
        clear_handshake_override();
        let rotate = |credentials| {
            layer.update_connection_credentials(
                Request::new(UpdateConnectionCredentialsRequest {
                    key: key.clone(),
                    credentials,
                }),
                None,
            )
        };
        let mut credentials = api_token_request(server).credentials;
        rotate(credentials.clone()).await.unwrap();
        let instance = layer.fallback().unwrap().cached_instance(&key.id).unwrap();
        let shared = instance.backend.shared();
        assert!(shared.session.lock().unwrap().is_some());
        store_test_pair(&shared.config.stable_id);
        credentials
            .fields
            .insert("unknown".into(), SecretValue::Bytes(SecretBytes(vec![1])));
        rotate(credentials).await.expect_err("invalid rotation");
        assert!(shared.session.lock().unwrap().is_none());
        assert!(
            read_pair("nucleus", "nucleus", &shared.config.stable_id)
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn an_instance_metadata_host_is_refused_before_any_session_is_built() {
        let layer =
            fallback_layer(&[("signed_in_fallback_mints_per_minute", ConfigValue::Int(1))]).await;
        for address in [
            "omniverse://169.254.169.254/x",
            "omniverse://METADATA.GOOGLE.INTERNAL./file",
            "omniverse://169.254.43518/file",
        ] {
            let error = stat_at(&layer, address).await.unwrap_err();
            assert_eq!(error.code(), ErrorCode::PermissionDenied, "{address}");
        }
        assert_no_connections(layer.as_ref()).await;
        // Refusals spend no budget. The sole mint is available for a real
        // host, and exhausting it does not mask the metadata refusal.
        auth_required_id(
            stat_at(&layer, "omniverse://metadata-budget.invalid/file")
                .await
                .unwrap_err(),
        );
        let error = stat_at(&layer, "omniverse://169.254.43518/file")
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::PermissionDenied);
    }

    #[tokio::test]
    async fn a_hostless_address_names_no_server() {
        let layer = fallback_layer(&[]).await;
        let error = stat_at(&layer, "omniverse:///k").await.unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        assert!(error.message().contains("names no server"));
        assert_no_connections(layer.as_ref()).await;
    }

    #[tokio::test]
    async fn fallback_userinfo_is_refused_before_mint_or_use_of_a_signed_in_session() {
        let (mock, _) = install_mock_handshake();
        let layer = fallback_layer(&[]).await;
        let refused = || async {
            for address in [
                "omniverse://other@userinfo.invalid/asset",
                "omniverse://:secret@userinfo.invalid/asset",
            ] {
                let error = stat_at(&layer, address).await.unwrap_err();
                assert_eq!(error.code(), ErrorCode::InvalidArgument);
                assert_eq!(
                    error.message(),
                    "a signed-in Nucleus fallback address cannot contain userinfo"
                );
            }
        };
        refused().await;
        assert_no_connections(layer.as_ref()).await;
        let id = auth_required_id(
            stat_at(&layer, "omniverse://userinfo.invalid/asset")
                .await
                .unwrap_err(),
        );
        clear_handshake_override();
        assert!(matches!(
            browser_sign_in(&layer, &id).await,
            AuthEvent::Succeeded { .. }
        ));
        let requests = mock.requests().len();
        refused().await;
        assert_eq!(mock.requests().len(), requests);
    }

    #[tokio::test]
    async fn every_mutating_slot_and_watch_refuse_a_fallback_address_before_any_session_is_built() {
        let layer = fallback_test_layer();
        let address = address::parse(UNCONFIGURED_ADDRESS).unwrap();
        fn refused<T>(result: Result<T>) {
            let error = result.err().expect("operation on the fallback must fail");
            assert_eq!(error.code(), ErrorCode::Unsupported);
            assert!(error.message().contains("signed-in omniverse:// fallback"));
            let action = error
                .next_action()
                .expect("refusal must identify the server");
            assert_eq!(
                action,
                "add a connection for omniverse://unconfigured.invalid/ to modify it"
            );
        }

        let mut carried = address.clone();
        carried.set_query(Some("revision=2"));
        refused(
            layer
                .delete(
                    Request::new(DeleteRequest {
                        address: carried.clone(),
                        options: Default::default(),
                    }),
                    None,
                )
                .await,
        );
        assert_eq!(
            stat_error(&layer, &carried).await.code(),
            ErrorCode::InvalidArgument
        );

        let write = |body| {
            Request::new(WriteRequest {
                address: address.clone(),
                body,
                options: WriteOptions::default(),
            })
        };
        let stream_body = || {
            Body::Stream(BodyStream::from_iter(std::iter::from_fn(|| {
                panic!("fallback polled the write body")
            })))
        };
        refused(layer.write(write(Body::Bytes(vec![1])), None).await);
        refused(layer.write(write(stream_body()), None).await);
        refused(layer.write_stream(write(stream_body()), None).await);
        refused(layer.write_redirect(write(stream_body()), None).await);
        refused(
            layer
                .continue_write(
                    Request::new(ContinueWriteRequest {
                        address: address.clone(),
                        redirects: WriteRedirectBatch {
                            continuation: vec![],
                            redirects: vec![],
                        },
                        results: RedirectResultBatch { results: vec![] },
                    }),
                    None,
                )
                .await,
        );
        refused(
            layer
                .delete(
                    Request::new(DeleteRequest {
                        address: address.clone(),
                        options: Default::default(),
                    }),
                    None,
                )
                .await,
        );
        refused(
            layer
                .create_directory(
                    Request::new(CreateDirectoryRequest {
                        address: address.clone(),
                        options: Default::default(),
                    }),
                    None,
                )
                .await,
        );
        refused(
            layer
                .delete_directory(
                    Request::new(DeleteDirectoryRequest {
                        address: address.clone(),
                        options: Default::default(),
                    }),
                    None,
                )
                .await,
        );
        refused(
            layer
                .update_metadata(
                    Request::new(UpdateMetadataRequest {
                        address: address.clone(),
                        options: Default::default(),
                    }),
                    None,
                )
                .await,
        );
        refused(
            layer
                .watch_directory(
                    Request::new(WatchDirectoryRequest {
                        prefix: address.clone(),
                        options: Default::default(),
                    }),
                    None,
                )
                .await,
        );

        async fn refuse_copy_and_rename(layer: &NucleusLayer, source: &Url, destination: &Url) {
            refused(
                layer
                    .copy(
                        Request::new(CopyRequest {
                            source: source.clone(),
                            destination: destination.clone(),
                            options: Default::default(),
                        }),
                        None,
                    )
                    .await,
            );
            refused(
                layer
                    .rename(
                        Request::new(RenameRequest {
                            source: source.clone(),
                            destination: destination.clone(),
                            options: Default::default(),
                        }),
                        None,
                    )
                    .await,
            );
        }
        let destination = address::parse("omniverse://unconfigured.invalid/Users/b.usd").unwrap();
        refuse_copy_and_rename(&layer, &address, &destination).await;
        assert_no_connections(layer.as_ref()).await;
        assert!(layer.fallback().unwrap().cache_is_empty());

        let handle: LayerHandle = layer.clone();
        let configured = add(&handle, anonymous_request("configured.invalid")).await;
        let explicit = &configured.current_addresses[0];
        refuse_copy_and_rename(&layer, &address, explicit).await;
        refuse_copy_and_rename(&layer, explicit, &address).await;
        assert!(layer.fallback().unwrap().cache_is_empty());
        let (snapshot, _) = layer
            .list_connections(&Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(snapshot.connections, vec![configured]);
    }

    fn enqueue_asset_stat(mock: &MockTransport, path: &str) {
        mock.enqueue(CannedResponse {
            interface: "Connection".into(),
            method: "stat2".into(),
            frames: vec![RawFrame::from_json(&json!({
                "status": "OK",
                "type": "asset",
                "uri": path,
                "etag": "etag-1",
                "size": 7,
                "transaction_id": "tx-1",
            }))],
        });
    }

    /// The verify-time handshake authenticates an api-token add; the session
    /// installs onto the live cell (`on_authenticated` promotes the staged
    /// output) and the data path serves through the Layer slots.
    #[tokio::test]
    async fn add_api_token_connection_authenticates_and_serves() {
        let (mock, handshakes) = install_mock_handshake();
        let layer = empty_layer().await;
        let connection = add(&layer, api_token_request("srv.invalid")).await;
        clear_handshake_override();
        assert!(
            matches!(
                connection.auth_state,
                ConnectionAuthState::Authenticated { .. }
            ),
            "verify-time handshake authenticates, got {:?}",
            connection.auth_state
        );
        assert_eq!(
            connection.current_addresses[0].as_str(),
            "omniverse://srv.invalid/"
        );
        assert_eq!(
            handshakes.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "one verify handshake; on_authenticated promotes the STAGED session"
        );
        layer
            .root_info_for(
                &address::parse("omniverse://srv.invalid/Users/alice/foo.usd").unwrap(),
                &ovstorage_plugin::Extensions::new(),
                None,
            )
            .await
            .expect("config-derived root routes");

        // The Layer stat slot serves the asset through the session installed by the handshake.
        enqueue_asset_stat(&mock, "/Users/alice/foo.usd");
        let info = layer
            .stat(
                Request::new(StatRequest {
                    address: address::parse("omniverse://srv.invalid/Users/alice/foo.usd").unwrap(),
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(info.etag.as_deref(), Some("etag-1"));
    }

    #[tokio::test]
    async fn foreign_watch_delivers_the_establishment_entry_and_releases_the_layer_on_cancel() {
        use std::time::Duration;
        use tokio::time::timeout;

        let (mock, _) = install_mock_handshake();
        let layer = empty_layer().await;
        add(&layer, api_token_request("srv.invalid")).await;
        clear_handshake_override();
        let producer = Arc::downgrade(&layer);
        let foreign = ovstorage_plugin::consume_v2::ForeignVtableLayer::from_handle(
            ovstorage_plugin::export_handle(layer),
            None,
        )
        .unwrap();
        let answer = mock.enqueue_held("Connection", "subscribe_list");
        for (event, path) in [("create", "/first"), ("delete", "/second")] {
            answer
                .send(RawFrame::from_json(&json!({
                    "status": "OK", "event": event, "entry": {"path": path}
                })))
                .await;
        }
        let cancel = CancellationToken::new();
        let wait = Duration::from_secs(3);
        let mut stream = timeout(
            wait,
            foreign.watch_directory(
                Request::new(WatchDirectoryRequest {
                    prefix: address::parse("omniverse://srv.invalid/").unwrap(),
                    options: Default::default(),
                }),
                Some(cancel.clone()),
            ),
        )
        .await
        .expect("watch open timed out")
        .unwrap()
        .into_stream();
        for (path, expected) in [
            ("/first", ChangeKind::Created),
            ("/second", ChangeKind::Deleted),
        ] {
            let event = timeout(wait, stream.next())
                .await
                .expect("missing watch event");
            let ChangeEvent::Object { address, kind, .. } = event.unwrap().unwrap() else {
                panic!("expected object event for {path}");
            };
            assert_eq!((address.path(), kind), (path, expected));
        }
        assert!(
            timeout(Duration::from_millis(30), stream.next())
                .await
                .is_err()
        );
        assert!(mock.try_stops().is_empty());
        cancel.cancel();
        assert_eq!(
            timeout(wait, mock.next_stop()).await.expect("missing stop"),
            answer.subscription_id()
        );
        assert!(
            timeout(wait, stream.next())
                .await
                .expect("missing terminal")
                .is_none()
        );
        drop(foreign);
        // The pull bridge owns the producer Layer until its thread returns.
        timeout(wait, async {
            while producer.strong_count() != 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("watch bridge retained the producer Layer");
    }

    /// A byte cache over `inner`, rooted in a fresh temporary directory.
    async fn byte_cache_over(inner: LayerHandle) -> (LayerHandle, tempfile::TempDir) {
        use ovstorage_plugin_cache::ByteCacheWrapperFactory;

        let cache_root = tempfile::tempdir().unwrap();
        let config = LayerConfig::from([(
            "cache_root".into(),
            ConfigValue::String(cache_root.path().to_string_lossy().into_owned()),
        )]);
        let cache = ByteCacheWrapperFactory::default()
            .create_wrapper("cache", &config, inner, None)
            .await
            .unwrap();
        (cache, cache_root)
    }

    /// Queue one successful stat2 response for the file spelling of `path` per round.
    fn enqueue_asset_stats(
        mock: &MockTransport,
        path: &str,
        etag: &str,
        size: usize,
        rounds: usize,
    ) {
        for _ in 0..rounds {
            mock.enqueue_for_path(
                CannedResponse {
                    interface: "Connection".into(),
                    method: "stat2".into(),
                    frames: vec![RawFrame::from_json(&json!({
                        "status": "OK",
                        "type": "asset",
                        "uri": path,
                        "etag": etag,
                        "size": size,
                        "transaction_id": "tx-1",
                    }))],
                },
                path,
            );
        }
    }

    /// The bytes and the description of a read result that carries them.
    async fn collect_read(result: ReadResult) -> (Vec<u8>, ObjectInfo) {
        match result {
            ReadResult::Bytes { bytes, info } => (bytes, info),
            ReadResult::Stream { mut stream, info } => {
                let mut bytes = Vec::new();
                // The cache's tee commits its fill before the stream ends.
                while let Some(chunk) = stream.next().await {
                    bytes.extend_from_slice(&chunk.expect("read stream chunk"));
                }
                (bytes, info)
            }
            ReadResult::LocalDelegate(local) => {
                (tokio::fs::read(&local.path).await.unwrap(), local.info)
            }
            other => panic!("expected bytes, got {other:?}"),
        }
    }

    fn read_requests(mock: &MockTransport) -> Vec<crate::test_support::RecordedRequest> {
        mock.requests()
            .into_iter()
            .filter(|request| request.method == "read_asset_version")
            .collect()
    }

    /// A Nucleus route fills the byte cache, and the next read of the same
    /// asset is served from it without reaching the server. The plugin reports
    /// the server's etag as a strong validator on `stat` and on `read`, which
    /// is what the cache keys content on. The reads are pinned to the stat's
    /// etag, as a caller that pins every read to a strong etag does; the pin
    /// is checked on the server's answer and never travels as the RPC's
    /// history cursor, which would leave an answer with no content.
    #[tokio::test]
    async fn byte_cache_fills_from_a_nucleus_read_and_serves_the_next_one() {
        let (mock, _) = install_mock_handshake();
        let layer = empty_layer().await;
        add(&layer, api_token_request("srv.invalid")).await;
        clear_handshake_override();
        let (cache, _cache_root) = byte_cache_over(layer).await;

        let path = "/Users/alice/texture.png";
        let address = address::parse("omniverse://srv.invalid/Users/alice/texture.png").unwrap();
        let body = b"texture bytes".to_vec();
        enqueue_asset_stats(&mock, path, "7", body.len(), 4);
        mock.enqueue_read_answer(RawFrame::from_json_with_blob(
            &json!({"status": "OK", "etag": "7", "size": body.len()}),
            body.clone(),
        ));
        let read = |pin: &str| {
            cache.read(
                Request::new(ReadRequest {
                    address: address.clone(),
                    options: ReadOptions {
                        if_match: Some(pin.into()),
                        ..ReadOptions::default()
                    },
                }),
                None,
            )
        };

        let (bytes, info) = collect_read(read("7").await.unwrap()).await;
        assert_eq!(bytes, body);
        assert_eq!(info.etag.as_deref(), Some("7"));
        assert_eq!(info.etag_strength, EtagStrength::Strong);

        let second = read("7").await.unwrap();
        let ReadResult::LocalDelegate(local) = second else {
            panic!("the second read must be a cache hit, got {second:?}");
        };
        assert_eq!(local.info.etag.as_deref(), Some("7"));
        assert_eq!(local.info.etag_strength, EtagStrength::Strong);
        assert_eq!(tokio::fs::read(&local.path).await.unwrap(), body);

        let reads = read_requests(&mock);
        assert_eq!(reads.len(), 1, "the hit must not reach the server");
        assert_eq!(reads[0].params.get("etag"), None);
    }

    /// The same for an asset the server hands to LFT. The redirect declares
    /// the etag of the frame that carried it as a strong validator, the
    /// redirect follower streams the LFT bytes under that etag (the LFT server
    /// sends none of its own), and the byte cache stores them and serves the
    /// next read without the server or the LFT server.
    #[tokio::test]
    async fn byte_cache_fills_from_a_nucleus_lft_read_and_serves_the_next_one() {
        use ovstorage_plugin_http::RedirectFollowerWrapperFactory;
        use ovstorage_plugin_test::scripted_http::{CannedHttpResponse, ScriptedHttpServer};

        let body = "texture bytes behind an LFT redirect";
        let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", body));
        let lft = Arc::new(
            crate::net::lft_client(
                "http://lft.invalid".into(),
                0,
                "conn-id".into(),
                None,
                Some("tok".into()),
                None,
                None,
                5 * 1024 * 1024,
            )
            .unwrap(),
        );
        let (mock, _) = install_mock_handshake_with_session(synthetic_session(), Some(lft));
        let layer = empty_layer().await;
        add(&layer, api_token_request("srv.invalid")).await;
        clear_handshake_override();
        let follower = RedirectFollowerWrapperFactory
            .create_wrapper("follower", &LayerConfig::new(), layer, None)
            .await
            .unwrap();
        let (cache, _cache_root) = byte_cache_over(follower).await;

        let path = "/Users/alice/large.png";
        let address = address::parse("omniverse://srv.invalid/Users/alice/large.png").unwrap();
        enqueue_asset_stats(&mock, path, "8", body.len(), 4);
        mock.enqueue_read_answer(RawFrame::from_json(&json!({
            "status": "OK",
            "etag": "8",
            "size": body.len(),
            "uri_redirection": format!("{}/content/1234", origin.endpoint()),
        })));
        let read = |pin: &str| {
            cache.read(
                Request::new(ReadRequest {
                    address: address.clone(),
                    options: ReadOptions {
                        if_match: Some(pin.into()),
                        ..ReadOptions::default()
                    },
                }),
                None,
            )
        };

        let (bytes, info) = collect_read(read("8").await.unwrap()).await;
        assert_eq!(bytes, body.as_bytes());
        assert_eq!(info.etag.as_deref(), Some("8"));
        assert_eq!(info.etag_strength, EtagStrength::Strong);

        let second = read("8").await.unwrap();
        let ReadResult::LocalDelegate(local) = second else {
            panic!("the second read must be a cache hit, got {second:?}");
        };
        assert_eq!(local.info.etag.as_deref(), Some("8"));
        assert_eq!(tokio::fs::read(&local.path).await.unwrap(), body.as_bytes());

        assert_eq!(origin.hits(), 1, "the hit must not reach the LFT server");
        let reads = read_requests(&mock);
        assert_eq!(reads.len(), 1, "the hit must not reach the server");
        assert_eq!(reads[0].params.get("etag"), None);
    }

    /// A byte cache placed directly over the Nucleus layer does not serve a
    /// fallback server during its sign-in backoff. The cache holds the asset
    /// from the session's earlier sign-in, and it serves the last content it
    /// proved when a stat fails with an outage code. The backoff answers
    /// `CredentialUnavailable`, an authentication answer the cache passes
    /// through, so the read fails without reaching the server, starting a
    /// sign-in or refreshing a credential.
    #[tokio::test]
    async fn byte_cache_does_not_serve_a_fallback_server_during_its_sign_in_backoff() {
        let layer = fallback_test_layer();
        let path = "/Users/alice/texture.png";
        let url =
            address::parse("omniverse://backoff-cache.invalid/Users/alice/texture.png").unwrap();
        let (mock, _) = install_mock_handshake();
        let key = touch_parked_fallback(&layer, &url).await;
        clear_handshake_override();
        let instance = layer.fallback().unwrap().cached_instance(&key.id).unwrap();
        let layer: LayerHandle = layer;
        assert!(matches!(
            browser_sign_in(&layer, &key.id).await,
            AuthEvent::Succeeded { .. }
        ));
        let (cache, _cache_root) = byte_cache_over(layer.clone()).await;

        let body = b"texture bytes".to_vec();
        enqueue_asset_stats(&mock, path, "7", body.len(), 4);
        mock.enqueue_read_answer(RawFrame::from_json_with_blob(
            &json!({"status": "OK", "etag": "7", "size": body.len()}),
            body.clone(),
        ));
        let read = || {
            cache.read(
                Request::new(ReadRequest {
                    address: url.clone(),
                    options: ReadOptions::default(),
                }),
                None,
            )
        };
        let (bytes, info) = collect_read(read().await.unwrap()).await;
        assert_eq!(bytes, body);
        assert_eq!(info.etag.as_deref(), Some("7"));
        let hit = read().await.unwrap();
        assert!(
            matches!(hit, ReadResult::LocalDelegate(_)),
            "the cache must hold the asset, got {hit:?}"
        );
        assert_eq!(read_requests(&mock).len(), 1);

        let attempts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&attempts);
        *instance.backend.shared().handshake_override.lock().unwrap() = Some(Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            Err(Error::new(
                ErrorCode::AuthRequired,
                "Nucleus sign-in denied",
            ))
        }));
        let AuthEvent::Failed { error } = browser_sign_in(&layer, &key.id).await else {
            panic!("expected the refused sign-in");
        };
        assert_eq!(error.code(), ErrorCode::AuthRequired);
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        let refreshes = Arc::new(AtomicUsize::new(0));
        let refreshed = Arc::clone(&refreshes);
        *instance.backend.shared().refresh_override.lock().unwrap() = Some(Arc::new(move || {
            refreshed.fetch_add(1, Ordering::SeqCst);
            Err(Error::new(
                ErrorCode::AuthRequired,
                "refresh refused by the test",
            ))
        }));

        let requests = mock.requests().len();
        let error = read()
            .await
            .expect_err("a server in its sign-in backoff is not served from the cache");
        assert_eq!(error.code(), ErrorCode::CredentialUnavailable);
        assert!(
            error
                .message()
                .contains("the sign-in for omniverse://backoff-cache.invalid/"),
            "{}",
            error.message()
        );
        assert_eq!(
            mock.requests().len(),
            requests,
            "the backoff does not reach the server"
        );
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "the read starts no sign-in"
        );
        assert_eq!(
            refreshes.load(Ordering::SeqCst),
            0,
            "the read refreshes no credential"
        );
    }

    /// Pins the documented limitation of a `metadata_cache` between the byte
    /// cache and the Nucleus layer: during a fallback server's sign-in backoff,
    /// the stat row it kept while signed in answers the byte cache's stat, and
    /// the byte cache serves the body it holds while the Nucleus layer answers
    /// `CredentialUnavailable`. These assertions change when cache rows stop
    /// outliving sign-in state.
    #[tokio::test]
    async fn metadata_cache_rows_let_byte_cache_serve_a_fallback_server_during_its_sign_in_backoff()
    {
        use ovstorage_plugin_cache::MetadataCacheWrapperFactory;

        let layer = fallback_test_layer();
        let path = "/Users/alice/texture.png";
        let url =
            address::parse("omniverse://backoff-metadata.invalid/Users/alice/texture.png").unwrap();
        let (mock, _) = install_mock_handshake();
        let key = touch_parked_fallback(&layer, &url).await;
        clear_handshake_override();
        let instance = layer.fallback().unwrap().cached_instance(&key.id).unwrap();
        let layer: LayerHandle = layer;
        assert!(matches!(
            browser_sign_in(&layer, &key.id).await,
            AuthEvent::Succeeded { .. }
        ));
        let metadata = MetadataCacheWrapperFactory::default()
            .create_wrapper(
                "metadata",
                &LayerConfig::from([("ttl_seconds".into(), ConfigValue::Int(3600))]),
                layer.clone(),
                None,
            )
            .await
            .unwrap();
        let (cache, _cache_root) = byte_cache_over(metadata.clone()).await;

        let body = b"texture bytes".to_vec();
        enqueue_asset_stats(&mock, path, "7", body.len(), 6);
        mock.enqueue_read_answer(RawFrame::from_json_with_blob(
            &json!({"status": "OK", "etag": "7", "size": body.len()}),
            body.clone(),
        ));
        let read = || {
            cache.read(
                Request::new(ReadRequest {
                    address: url.clone(),
                    options: ReadOptions::default(),
                }),
                None,
            )
        };
        let (bytes, _) = collect_read(read().await.unwrap()).await;
        assert_eq!(bytes, body);
        let hit = read().await.unwrap();
        assert!(
            matches!(hit, ReadResult::LocalDelegate(_)),
            "the byte cache must hold the asset, got {hit:?}"
        );

        *instance.backend.shared().handshake_override.lock().unwrap() = Some(Arc::new(|| {
            Err(Error::new(
                ErrorCode::AuthRequired,
                "Nucleus sign-in denied",
            ))
        }));
        let AuthEvent::Failed { error } = browser_sign_in(&layer, &key.id).await else {
            panic!("expected the refused sign-in");
        };
        assert_eq!(error.code(), ErrorCode::AuthRequired);
        assert_eq!(
            stat_at(&layer, url.as_str()).await.unwrap_err().code(),
            ErrorCode::CredentialUnavailable
        );

        let requests = mock.requests().len();
        let row = metadata
            .stat(
                Request::new(StatRequest {
                    address: url.clone(),
                    options: Default::default(),
                }),
                None,
            )
            .await
            .expect("the metadata row answers the stat during the backoff");
        assert_eq!(row.etag.as_deref(), Some("7"));
        let served = read()
            .await
            .expect("the byte cache serves its body during the backoff");
        let ReadResult::LocalDelegate(local) = served else {
            panic!("expected the cached body, got {served:?}");
        };
        assert_eq!(local.info.etag.as_deref(), Some("7"));
        assert_eq!(tokio::fs::read(&local.path).await.unwrap(), body);
        assert_eq!(mock.requests().len(), requests);
    }

    #[tokio::test]
    async fn checkpoints_changed_reaches_a_metadata_cache_watch_and_drops_the_row() {
        use ovstorage_plugin_cache::MetadataCacheWrapperFactory;

        // The server emits checkpoints_changed only at subscribe_list level 1 or higher.
        assert!(crate::handshake::client_capabilities()["subscribe_list"] >= 1);

        let (mock, _) = install_mock_handshake();
        let layer = empty_layer().await;
        add(&layer, api_token_request("srv.invalid")).await;
        clear_handshake_override();
        let metadata = MetadataCacheWrapperFactory::default()
            .create_wrapper(
                "metadata",
                &LayerConfig::from([("ttl_seconds".into(), ConfigValue::Int(3600))]),
                layer.clone(),
                None,
            )
            .await
            .unwrap();

        let prefix = address::parse("omniverse://srv.invalid/Users/alice/").unwrap();
        let foo = prefix.join("foo.usd").unwrap();
        let bar = prefix.join("bar.usd").unwrap();
        enqueue_asset_stats(&mock, foo.path(), "7", 32, 1);
        enqueue_asset_stats(&mock, foo.path(), "8", 32, 1);
        enqueue_asset_stats(&mock, bar.path(), "3", 64, 2);
        let stat_requests = || {
            mock.requests()
                .iter()
                .filter(|request| request.method == "stat2")
                .count()
        };
        mock.enqueue(CannedResponse {
            interface: "Connection".into(),
            method: "subscribe_list".into(),
            frames: vec![RawFrame::from_json(&json!({
                "status": "OK",
                "event": "checkpoints_changed",
                "entry": {"path": foo.path(), "etag": "8"},
            }))],
        });
        let mut watch = metadata
            .watch_directory(
                Request::new(WatchDirectoryRequest {
                    prefix,
                    options: WatchDirectoryOptions {
                        recursive: false,
                        include_metadata_changes: true,
                        ..Default::default()
                    },
                }),
                None,
            )
            .await
            .unwrap();

        // Opening the watch sweeps both rows. Warm them before polling the
        // checkpoint event so the sibling hit checks the event's scope.
        let initial_requests = stat_requests();
        for _ in 0..2 {
            for (url, etag) in [(&foo, "7"), (&bar, "3")] {
                let row = stat_at(&metadata, url.as_str()).await.unwrap();
                assert_eq!(row.etag.as_deref(), Some(etag));
            }
            assert_eq!(stat_requests(), initial_requests + 2);
        }

        loop {
            match watch.next().expect("checkpoint change").unwrap() {
                ChangeEvent::Opened => continue,
                ChangeEvent::Object { address, kind, .. } => {
                    assert_eq!(address, foo);
                    assert_eq!(kind, ChangeKind::MetadataChanged);
                    break;
                }
                other => panic!("expected a checkpoint change, got {other:?}"),
            }
        }

        // Pulling Lapsed after the mock's last frame would sweep both rows.
        let before_refetch = stat_requests();
        let row = stat_at(&metadata, foo.as_str()).await.unwrap();
        assert_eq!(row.etag.as_deref(), Some("8"));
        assert_eq!(stat_requests(), before_refetch + 1);
        let sibling = stat_at(&metadata, bar.as_str()).await.unwrap();
        assert_eq!(sibling.etag.as_deref(), Some("3"));
        assert_eq!(stat_requests(), before_refetch + 1);
    }

    /// A denied verify handshake PARKS the connection (`AwaitingAuth`)
    /// instead of failing the add: the connection registers and its
    /// config-derived root still routes.
    #[tokio::test]
    async fn denied_verify_handshake_parks_connection_instead_of_failing_add() {
        install_failing_handshake(ErrorCode::PermissionDenied);
        let layer = empty_layer().await;
        let connection = add(&layer, api_token_request("srv.invalid")).await;
        clear_handshake_override();
        assert!(
            matches!(
                connection.auth_state,
                ConnectionAuthState::AwaitingAuth { .. }
            ),
            "a denied handshake parks, got {:?}",
            connection.auth_state
        );
        let (snapshot, _) = layer
            .list_connections(&ovstorage_plugin::Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(snapshot.connections.len(), 1);
        layer
            .root_info_for(
                &address::parse("omniverse://srv.invalid/x").unwrap(),
                &ovstorage_plugin::Extensions::new(),
                None,
            )
            .await
            .expect("parked connection still publishes its config-derived root");
    }

    /// Credential-less adds park awaiting sign-in (nucleus has no anonymous
    /// data path) — and object I/O against the parked connection surfaces
    /// `AuthRequired`.
    #[tokio::test]
    async fn missing_credentials_park_and_object_io_requires_auth() {
        let layer = empty_layer().await;
        let connection = add(&layer, anonymous_request("srv.invalid")).await;
        assert!(matches!(
            connection.auth_state,
            ConnectionAuthState::AwaitingAuth { .. }
        ));
        let err = layer
            .stat(
                Request::new(StatRequest {
                    address: address::parse("omniverse://srv.invalid/Users/alice/foo.usd").unwrap(),
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::AuthRequired);
    }

    #[tokio::test]
    async fn sso_against_unreachable_server_parks_backend_unreachable() {
        use ovstorage_plugin_test::scripted_http::{CannedHttpResponse, ScriptedHttpServer};

        clear_handshake_override();
        // The loopback discovery fixture refuses the real websocket upgrade.
        let discovery =
            ScriptedHttpServer::spawn(CannedHttpResponse::new("503 Service Unavailable", ""));
        let endpoint = discovery.endpoint().replacen("http://", "ws://", 1);
        let mut request = anonymous_request("nucleus.invalid");
        request.config.insert(
            "endpoint".into(),
            ConfigValue::String(format!("{endpoint}/omni/discovery")),
        );
        let layer = empty_layer().await;
        let connection = add(&layer, request).await;
        let id = connection.id;
        let stream = layer
            .authenticate_connection(
                Request::new(AuthenticateRequest {
                    key: ConnectionKey {
                        target: "nucleus".into(),
                        id: id.clone(),
                    },
                    capability: InteractiveAuthCapability::Browser,
                    auto_open_browser: false,
                }),
                None,
            )
            .await
            .unwrap();
        let events = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(discovery.hits(), 1);
        assert!(
            matches!(
                events.last(),
                Some(AuthEvent::Failed { error })
                    if error.code() == ErrorCode::Transient
                        && error.message().contains("Nucleus discovery connect failed")
            ),
            "expected a discovery connection failure, got {events:?}"
        );

        let (snapshot, _) = layer
            .list_connections(&ovstorage_plugin::Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(snapshot.connections.len(), 1);
        let connection = &snapshot.connections[0];
        assert_eq!(connection.id, id);
        assert!(
            matches!(
                connection.auth_state,
                ConnectionAuthState::AwaitingAuth {
                    reason: AuthReason::BackendUnreachable,
                    last_attempt: Some(_),
                }
            ),
            "discovery failure must park as backend unreachable, got {:?}",
            connection.auth_state
        );
    }

    /// Config-SHAPE errors are the arm that still fails outright: nothing
    /// registers and nothing routes.
    #[tokio::test]
    async fn invalid_config_fails_add_outright_without_registration() {
        let layer = empty_layer().await;
        let err = layer
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "nucleus".into(),
                    connection: ConnectionRequest {
                        backend_kind: "nucleus".into(),
                        config: HashMap::new(), // `server` is required
                        credentials: SecretBundle::default(),
                        persist: false,
                        display_name: None,
                    },
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        let (snapshot, _) = layer
            .list_connections(&ovstorage_plugin::Extensions::new(), None)
            .await
            .unwrap();
        assert!(snapshot.connections.is_empty());
        assert!(
            layer
                .root_info_for(
                    &address::parse("omniverse://srv.invalid/x").unwrap(),
                    &ovstorage_plugin::Extensions::new(),
                    None,
                )
                .await
                .is_err()
        );
    }

    /// Probe drives the verify handshake without registering anything, and a
    /// pre-cancelled probe returns `Cancelled` before any validation.
    #[tokio::test]
    async fn probe_validates_without_registering() {
        let (_mock, handshakes) = install_mock_handshake();
        let layer = empty_layer().await;
        let probed = layer
            .probe(
                Request::new(LayerConnectionRequest {
                    target: "nucleus".into(),
                    connection: api_token_request("srv.invalid"),
                }),
                None,
            )
            .await
            .unwrap();
        clear_handshake_override();
        assert!(matches!(
            probed.auth_state,
            ConnectionAuthState::Authenticated { .. }
        ));
        assert!(probed.last_probed.is_some());
        assert_eq!(
            probed.current_addresses[0].as_str(),
            "omniverse://srv.invalid/"
        );
        assert_eq!(handshakes.load(std::sync::atomic::Ordering::SeqCst), 1);
        let (snapshot, _) = layer
            .list_connections(&ovstorage_plugin::Extensions::new(), None)
            .await
            .unwrap();
        assert!(
            snapshot.connections.is_empty(),
            "probe must not register a connection"
        );

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let err = layer
            .probe(
                Request::new(LayerConnectionRequest {
                    target: "nucleus".into(),
                    connection: api_token_request("srv.invalid"),
                }),
                Some(cancelled),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Cancelled);
    }

    /// A credential-less probe reports `AwaitingAuth` (needs interactive) —
    /// no handshake is driven, nothing consumed.
    #[tokio::test]
    async fn probe_without_credentials_reports_needs_interactive() {
        let layer = empty_layer().await;
        let probed = layer
            .probe(
                Request::new(LayerConnectionRequest {
                    target: "nucleus".into(),
                    connection: anonymous_request("srv.invalid"),
                }),
                None,
            )
            .await
            .unwrap();
        assert!(matches!(
            probed.auth_state,
            ConnectionAuthState::AwaitingAuth { .. }
        ));
    }

    /// Credential rotation re-runs obtain → verify (a fresh handshake) →
    /// on_authenticated (installs the fresh session): nucleus supports
    /// rotation through the generic `ConnectionSet` path.
    #[tokio::test]
    async fn credential_rotation_reruns_handshake() {
        let (_mock, handshakes) = install_mock_handshake();
        let layer = empty_layer().await;
        let connection = add(&layer, api_token_request("srv.invalid")).await;
        assert_eq!(handshakes.load(std::sync::atomic::Ordering::SeqCst), 1);

        let mut rotated = SecretBundle::default();
        rotated.fields.insert(
            "api_token".into(),
            SecretValue::Bytes(SecretBytes(b"tok-2".to_vec())),
        );
        let updated = layer
            .update_connection_credentials(
                Request::new(UpdateConnectionCredentialsRequest {
                    key: ConnectionKey {
                        target: "nucleus".into(),
                        id: connection.id.clone(),
                    },
                    credentials: rotated,
                }),
                None,
            )
            .await
            .unwrap();
        clear_handshake_override();
        assert!(matches!(
            updated.auth_state,
            ConnectionAuthState::Authenticated { .. }
        ));
        assert_eq!(
            handshakes.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "rotation drives one fresh verify handshake"
        );
    }

    /// A FAILED rotation must not leave the OLD identity's live session
    /// serving: data dispatch gates on session presence, not
    /// `ConnectionAuthState`, so the layer clears the session cell when the
    /// set's rotation errs. (Parallel to
    /// `interactive_failed_re_auth_clears_installed_session`.)
    #[tokio::test]
    async fn failed_rotation_clears_live_session() {
        // The per-cell handshake override is captured at connection creation,
        // so a single callback with a flip-switch drives both phases: the add
        // succeeds, the rotation's verify handshake is DENIED.
        let deny = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mock = Arc::new(MockTransport::new());
        let (deny_for_cb, mock_for_cb) = (Arc::clone(&deny), Arc::clone(&mock));
        let callback: HandshakeOverride = Arc::new(move || {
            if deny_for_cb.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(Error::new(
                    ErrorCode::PermissionDenied,
                    "handshake denied by test",
                ));
            }
            let ops: Arc<dyn NucleusOps> = Arc::new(RuntimeOps::new(MockTransportHandle::new(
                Arc::clone(&mock_for_cb),
            )));
            Ok(HandshakeOutput {
                ops,
                lft: None,
                session: synthetic_session(),
            })
        });
        TEST_HANDSHAKE_OVERRIDE.with(|slot| *slot.borrow_mut() = Some(callback));
        let layer = empty_layer().await;
        let connection = add(&layer, api_token_request("srv.invalid")).await;
        deny.store(true, std::sync::atomic::Ordering::SeqCst);
        let mut rotated = SecretBundle::default();
        rotated.fields.insert(
            "api_token".into(),
            SecretValue::Bytes(SecretBytes(b"tok-revoked".to_vec())),
        );
        layer
            .update_connection_credentials(
                Request::new(UpdateConnectionCredentialsRequest {
                    key: ConnectionKey {
                        target: "nucleus".into(),
                        id: connection.id.clone(),
                    },
                    credentials: rotated,
                }),
                None,
            )
            .await
            .expect_err("a denied rotation surfaces");
        clear_handshake_override();
        // The previous identity's session is gone: the data path refuses
        // with AuthRequired instead of serving as the old identity.
        let err = layer
            .stat(
                Request::new(StatRequest {
                    address: address::parse("omniverse://srv.invalid/Users/alice/foo.usd").unwrap(),
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::AuthRequired,
            "old session must not keep serving after a failed rotation"
        );
    }

    /// A CANCELLED rotation is the exception on BOTH teardown halves:
    /// nothing was proven or disproven, so the live session keeps serving
    /// (and, untestably here — `oauth_secret_store` is a host-callback no-op in
    /// plugin tests — the durable warm-continuation token also survives).
    #[tokio::test]
    async fn cancelled_rotation_preserves_live_session() {
        let (mock, _handshakes) = install_mock_handshake();
        let layer = empty_layer().await;
        let connection = add(&layer, api_token_request("srv.invalid")).await;

        let cancelled = ovstorage_plugin::CancellationToken::new();
        cancelled.cancel();
        let mut rotated = SecretBundle::default();
        rotated.fields.insert(
            "api_token".into(),
            SecretValue::Bytes(SecretBytes(b"tok-2".to_vec())),
        );
        let err = layer
            .update_connection_credentials(
                Request::new(UpdateConnectionCredentialsRequest {
                    key: ConnectionKey {
                        target: "nucleus".into(),
                        id: connection.id.clone(),
                    },
                    credentials: rotated,
                }),
                Some(cancelled),
            )
            .await
            .unwrap_err();
        clear_handshake_override();
        assert_eq!(err.code(), ErrorCode::Cancelled);

        // The working session still serves the data path.
        mock.enqueue(CannedResponse {
            interface: "Connection".into(),
            method: "stat2".into(),
            frames: vec![RawFrame::from_json(&json!({
                "status": "OK",
                "type": "asset",
                "uri": "/Users/alice/foo.usd",
                "etag": "etag-1",
                "size": 7,
                "transaction_id": "tx-1",
            }))],
        });
        layer
            .stat(
                Request::new(StatRequest {
                    address: address::parse("omniverse://srv.invalid/Users/alice/foo.usd").unwrap(),
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .expect("cancelled rotation must leave the working session serving");
    }

    /// Attribute patches fail CLOSED on restriction fields the layer cannot
    /// store/enforce (`access_mode`, `visible`) — a mixed patch is rejected
    /// whole — while a supported display-name patch still lands.
    #[tokio::test]
    async fn attribute_patch_restriction_fields_fail_closed() {
        let layer = empty_layer().await;
        let connection = add(&layer, anonymous_request("srv.invalid")).await;
        let key = || ConnectionKey {
            target: "nucleus".into(),
            id: connection.id.clone(),
        };

        for patch in [
            AttributePatch {
                display_name: Some("renamed".into()),
                access_mode: Some("read-only".into()),
                ..AttributePatch::default()
            },
            AttributePatch {
                display_name: Some("renamed".into()),
                visible: Some(false),
                ..AttributePatch::default()
            },
        ] {
            let err = layer
                .update_connection_attributes(
                    Request::new(UpdateConnectionAttributesRequest { key: key(), patch }),
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::Unsupported);
            let (snapshot, _) = layer
                .list_connections(&ovstorage_plugin::Extensions::new(), None)
                .await
                .unwrap();
            assert_ne!(
                snapshot.connections[0].display_name, "renamed",
                "a rejected mixed patch must not be partially applied"
            );
        }

        let updated = layer
            .update_connection_attributes(
                Request::new(UpdateConnectionAttributesRequest {
                    key: key(),
                    patch: AttributePatch {
                        display_name: Some("renamed".into()),
                        ..AttributePatch::default()
                    },
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(updated.display_name, "renamed");
    }

    /// A `prefix` spelling that canonicalization moves is refused at
    /// connection creation, because accepting it produces a live connection
    /// that answers nothing.
    ///
    /// The prefix is stored as a bare path and compared against the decoded
    /// path of an address `address::parse` has canonicalized, so
    /// `prefix = "/team//docs"` can never match: every request beneath it
    /// resolves to `/team/docs/…`. On 0.2.0 the collapse did not happen and the
    /// spelling worked, which is what makes silent acceptance the wrong
    /// migration behaviour — the operator sees `NoRoute` for the whole
    /// connection with nothing to read.
    ///
    /// The good input is asserted beside each refusal, and it is the half that
    /// matters here: the comparison is against the DECODED path, so a space or
    /// a literal `%` in a Nucleus folder name still loads. A serialization
    /// comparison would have refused both.
    #[tokio::test]
    async fn a_prefix_no_request_can_reach_is_refused_at_creation() {
        for (prefix, resolved) in [
            ("/team//docs", "/team/docs"),
            ("/team/../docs", "/docs"),
            ("/team/./docs", "/team/docs"),
        ] {
            let layer = empty_layer().await;
            let mut request = anonymous_request("srv.invalid");
            request
                .config
                .insert("prefix".into(), ConfigValue::String(prefix.into()));
            let err = layer
                .add_connection(
                    Request::new(LayerConnectionRequest {
                        target: "nucleus".into(),
                        connection: request,
                    }),
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{prefix}");
            assert!(
                err.message().contains(resolved),
                "{prefix}: the refusal must name the scope it resolves to, got {}",
                err.message()
            );
        }

        for prefix in [
            "/Projects",
            "/Projects/",
            "Projects",
            "/my docs",
            "/100%",
            // The `%HH` rows are the point of encoding the prefix before it
            // becomes a URL: these name folders whose literal bytes include a
            // `%`, and a raw splice would read them as escapes, refuse them,
            // and recommend `/aAb` and `/100%` — different folders that would
            // then be accepted, silently rescoping the connection.
            "/a%41b",
            "/100%25",
            "/team%2Fsub",
            "/a-b_c.d",
            "/",
        ] {
            let layer = empty_layer().await;
            let mut request = anonymous_request("srv.invalid");
            request
                .config
                .insert("prefix".into(), ConfigValue::String(prefix.into()));
            add(&layer, request).await;
            let (snapshot, _) = layer
                .list_connections(&ovstorage_plugin::Extensions::new(), None)
                .await
                .unwrap();
            assert_eq!(snapshot.connections.len(), 1, "{prefix} must load");
        }
    }

    /// A second connection for the SAME server is a `RouteConflict` (the
    /// root ignores `prefix`, so it would otherwise be FIFO-shadowed):
    /// nothing new registers, nothing new routes, and the first connection
    /// keeps serving.
    #[tokio::test]
    async fn same_server_second_add_is_route_conflict() {
        let layer = empty_layer().await;
        add(&layer, anonymous_request("srv.invalid")).await;

        // Same server, different prefix: still the same root.
        let mut second = anonymous_request("srv.invalid");
        second
            .config
            .insert("prefix".into(), ConfigValue::String("/Projects".into()));
        let err = layer
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "nucleus".into(),
                    connection: second,
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::RouteConflict);
        let (snapshot, _) = layer
            .list_connections(&ovstorage_plugin::Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(
            snapshot.connections.len(),
            1,
            "the conflicting add must not register"
        );
        layer
            .root_info_for(
                &address::parse("omniverse://srv.invalid/x").unwrap(),
                &ovstorage_plugin::Extensions::new(),
                None,
            )
            .await
            .expect("the first connection keeps serving its root");

        // A DIFFERENT server routes independently alongside the first.
        add(&layer, anonymous_request("other")).await;
        layer
            .root_info_for(
                &address::parse("omniverse://other/x").unwrap(),
                &ovstorage_plugin::Extensions::new(),
                None,
            )
            .await
            .expect("second server routes");
        layer
            .root_info_for(
                &address::parse("omniverse://srv.invalid/x").unwrap(),
                &ovstorage_plugin::Extensions::new(),
                None,
            )
            .await
            .expect("first server still routes");
    }

    /// A removed root becomes addable again (the reservation dies with the
    /// instance, not permanently).
    #[tokio::test]
    async fn removed_root_is_addable_again() {
        let layer = empty_layer().await;
        let first = add(&layer, anonymous_request("srv.invalid")).await;
        layer
            .remove_connection(
                Request::new(ConnectionKey {
                    target: "nucleus".into(),
                    id: first.id.clone(),
                }),
                None,
            )
            .await
            .unwrap();
        add(&layer, anonymous_request("srv.invalid")).await;
        layer
            .root_info_for(
                &address::parse("omniverse://srv.invalid/x").unwrap(),
                &ovstorage_plugin::Extensions::new(),
                None,
            )
            .await
            .expect("re-added root routes");
    }

    fn enqueue_three_entry_listing(mock: &MockTransport) {
        mock.enqueue(CannedResponse {
            interface: "Connection".into(),
            method: "list2".into(),
            frames: vec![RawFrame::from_json(&json!({
                "status": "DONE",
                "entries": [
                    {"path": "/Users/alice/a.usd", "path_type": "asset", "size": 1, "etag": "e1"},
                    {"path": "/Users/alice/b.usd", "path_type": "asset", "size": 2, "etag": "e2"},
                    {"path": "/Users/alice/c.usd", "path_type": "asset", "size": 3, "etag": "e3"},
                ],
            }))],
        });
    }

    #[tokio::test]
    async fn list_stream_yields_complete_fetch_and_cancels_between_entries() {
        let (mock, _handshakes) = install_mock_handshake();
        let layer = empty_layer().await;
        add(&layer, api_token_request("srv.invalid")).await;
        clear_handshake_override();

        enqueue_three_entry_listing(&mock);
        let stream = layer
            .list_stream(
                Request::new(ListRequest {
                    prefix: address::parse("omniverse://srv.invalid/Users/alice/").unwrap(),
                    options: ListOptions::default(),
                }),
                None,
            )
            .await
            .expect("the complete one-level fetch opens a stream");
        let addresses: Vec<_> = stream
            .map(|item| item.expect("streamed entry succeeds").address)
            .collect()
            .await;
        assert_eq!(
            addresses.iter().map(Url::as_str).collect::<Vec<_>>(),
            vec![
                "omniverse://srv.invalid/Users/alice/a.usd",
                "omniverse://srv.invalid/Users/alice/b.usd",
                "omniverse://srv.invalid/Users/alice/c.usd",
            ]
        );

        enqueue_three_entry_listing(&mock);
        let cancel = CancellationToken::new();
        let mut stream = layer
            .list_stream(
                Request::new(ListRequest {
                    prefix: address::parse("omniverse://srv.invalid/Users/alice/").unwrap(),
                    options: ListOptions::default(),
                }),
                Some(cancel.clone()),
            )
            .await
            .expect("the complete one-level fetch opens a stream");

        let first = stream
            .next()
            .await
            .expect("the listing has a first entry")
            .expect("the first entry succeeds");
        assert_eq!(
            first.address.as_str(),
            "omniverse://srv.invalid/Users/alice/a.usd"
        );

        cancel.cancel();
        let error = stream
            .next()
            .await
            .expect("cancellation is observable")
            .expect_err("a fired token stops before the next entry");
        assert_eq!(error.code(), ErrorCode::Cancelled);
        assert!(stream.next().await.is_none(), "cancellation is terminal");
    }

    #[tokio::test]
    async fn list_stream_preserves_recursive_refusal() {
        let layer = empty_layer().await;
        let (_mock, _handshakes) = install_mock_handshake();
        add(&layer, api_token_request("srv.invalid")).await;
        clear_handshake_override();
        let error = match layer
            .list_stream(
                Request::new(ListRequest {
                    prefix: address::parse("omniverse://srv.invalid/Users/alice/").unwrap(),
                    options: ListOptions {
                        recursive: true,
                        ..ListOptions::default()
                    },
                }),
                None,
            )
            .await
        {
            Ok(_) => panic!("recursive Nucleus list_stream must be refused"),
            Err(error) => error,
        };
        assert_eq!(error.code(), ErrorCode::Unsupported);
    }

    /// `continue_write`'s finalization is replayable (keyed by content_id):
    /// a `TOKEN_EXPIRED` at finalize time refreshes once and retries instead
    /// of stranding fully-uploaded multipart content.
    #[tokio::test]
    async fn continue_write_finalize_recovers_after_token_expired() {
        use crate::backend::spi::{NucleusContinuation, encode_nucleus_continuation};
        use std::time::Duration;

        let (mock, _handshakes) = install_mock_handshake();
        let refreshes = install_mock_refresh(&mock);
        let layer = empty_layer().await;
        add(&layer, api_token_request("srv.invalid")).await;
        clear_handshake_override();

        // The finalize ensures the parent folder first; the recovered re-run
        // finds it in the connection's set, so one frame serves both passes.
        mock.enqueue(CannedResponse {
            interface: "Connection".into(),
            method: "create_directory".into(),
            frames: vec![RawFrame::from_json(&json!({"status": "OK", "ts": {}}))],
        });
        mock.enqueue(CannedResponse {
            interface: "Connection".into(),
            method: "create_asset".into(),
            frames: vec![RawFrame::from_json(&json!({"status": "TOKEN_EXPIRED"}))],
        });
        mock.enqueue(CannedResponse {
            interface: "Connection".into(),
            method: "create_asset".into(),
            frames: vec![RawFrame::from_json(&json!({
                "status": "OK",
                "etag": "lft-etag",
                "transaction_id": 7,
            }))],
        });

        let cont = NucleusContinuation {
            path: "/Users/alice/big.bin".into(),
            branch: None,
            content_id: 4242,
            if_match_etag: None,
            no_overwrite: false,
            message: None,
        };
        let expires = SystemTime::now() + Duration::from_secs(60);
        let redirects = WriteRedirectBatch {
            continuation: encode_nucleus_continuation(&cont),
            redirects: vec![WriteRedirect {
                request: HttpRequest {
                    method: "PUT".into(),
                    url: "http://lft.invalid/content/".into(),
                    headers: Vec::new(),
                },
                body_source: RedirectBodySource::UserBytes { offset: 0, len: 0 },
                result_capture: ResultCapture::default(),
                expires_at: expires,
                scope: RedirectScope {
                    physical_url_prefix: "http://lft.invalid/content/".into(),
                    operations: AccessOps {
                        write: true,
                        ..AccessOps::default()
                    },
                    expires_at: expires,
                    credential: RedirectCredential::None,
                },
                audit_id: "test-audit".into(),
                policy_epoch: 0,
            }],
        };
        let results = RedirectResultBatch {
            results: vec![RedirectResult {
                status_code: 200,
                captured_headers: Vec::new(),
                captured_body: Vec::new(),
            }],
        };

        let step = layer
            .continue_write(
                Request::new(ContinueWriteRequest {
                    address: address::parse("omniverse://srv.invalid/Users/alice/big.bin").unwrap(),
                    redirects,
                    results,
                }),
                None,
            )
            .await
            .unwrap();
        clear_handshake_override();
        match step {
            WriteStep::Done(result) => {
                assert_eq!(result.info.etag.as_deref(), Some("lft-etag"));
            }
            other => panic!("expected Done after the one-shot retry, got {other:?}"),
        }
        assert_eq!(
            refreshes.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "exactly one refresh between the TOKEN_EXPIRED and the retry"
        );
    }

    /// The advertised range strategy matches the read path: nucleus rejects
    /// every populated byte range, so the root must not claim `Native`.
    #[tokio::test]
    async fn range_strategy_unsupported_matches_ranged_read_refusal() {
        let layer = empty_layer().await;
        add(&layer, anonymous_request("srv.invalid")).await;
        let root = layer
            .root_info_for(
                &address::parse("omniverse://srv.invalid/x").unwrap(),
                &ovstorage_plugin::Extensions::new(),
                None,
            )
            .await
            .unwrap();
        assert_eq!(root.range_read_strategy, RangeReadStrategy::Unsupported);

        let err = layer
            .read(
                Request::new(ReadRequest {
                    address: address::parse("omniverse://srv.invalid/Users/alice/foo.usd").unwrap(),
                    options: ReadOptions {
                        range: Some(ByteRange {
                            start: 0,
                            end_inclusive: Some(9),
                        }),
                        ..ReadOptions::default()
                    },
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::Unsupported,
            "the refusal the strategy advertises"
        );
    }

    #[tokio::test]
    async fn fallback_hits_honor_sign_in_and_lru_eviction_preserves_the_stored_credential() {
        use crate::config::SignedInFallbackPolicy;
        use crate::fallback::NucleusFallback;
        use futures::FutureExt as _;
        use ovstorage_plugin::oauth_secret_store::read_pair;

        let layer = concrete_test_layer();
        let set = &layer.connection_set;
        let fallback = NucleusFallback::new(
            SignedInFallbackPolicy {
                max_sessions: 1,
                mints_per_minute: 2,
            },
            "nucleus",
            None,
            Arc::clone(set),
        )
        .unwrap();
        let layer_ref = &layer;
        let mint = |server: String, _claim| async move {
            let instance = layer_ref
                .instantiate_connection(
                    api_token_request(&server),
                    ConnectionSource::Runtime { persisted: false },
                    None,
                )
                .await?;
            Ok(Arc::into_inner(instance).expect("fresh instance is exclusively owned"))
        };
        install_mock_handshake();
        let server = "fallback-signed-in.invalid";
        let url = address::parse(&format!("omniverse://{server}/file")).unwrap();
        let first = fallback.instance_for(&url, None, mint).await.unwrap();
        let id = &first.connection_id;
        assert!(matches!(
            set.auth_state(id),
            Some(ConnectionAuthState::Authenticated { .. })
        ));
        fallback.finish_sign_in(id, false);
        let hit = fallback
            .instance_for(&url, None, |_, _| async { panic!("cache hit minted") })
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&first, &hit));
        assert!(Arc::ptr_eq(&first, &fallback.cached_instance(id).unwrap()));
        set.announce_connection(id);

        let stable = &first.backend.shared().config.stable_id;
        let before = store_test_pair(stable);

        let mut events = set.subscribe();
        let other = address::parse("omniverse://fallback-other.invalid/file").unwrap();
        let second = fallback.instance_for(&other, None, mint).await.unwrap();
        clear_handshake_override();
        assert_eq!(fallback.cache_len(), 1);
        assert!(fallback.server_for(id).is_none());
        assert!(fallback.evict_connection(id).is_none());
        assert!(set.connection(id).is_none());
        assert_eq!(
            events.next().now_or_never().unwrap().unwrap().unwrap(),
            ConnectionChange::Removed { id: id.clone() }
        );
        assert_eq!(
            read_pair("nucleus", "nucleus", stable).unwrap(),
            Some(before)
        );

        let evicted = fallback.evict_server("fallback-other.invalid").unwrap();
        assert!(Arc::ptr_eq(&evicted, &second));
        assert!(fallback.server_for(&second.connection_id).is_none());
        assert!(fallback.cache_is_empty());
        assert!(set.connection(&second.connection_id).is_some());
        set.unregister_connection(&second.connection_id)
            .await
            .unwrap();
    }

    /// A concurrent removal before route publication leaves no orphan route.
    #[tokio::test]
    async fn lost_add_remove_race_rolls_the_route_back() {
        let layer = concrete_test_layer();
        let instance = layer
            .instantiate_connection(
                anonymous_request("srv.invalid"),
                ConnectionSource::Runtime { persisted: false },
                None,
            )
            .await
            .unwrap();
        let id = instance.connection_id.clone();
        // The racer: the set entry vanishes between registration and install.
        layer.connection_set.remove_connection(&id).await.unwrap();
        // The production add tail must detect the loss before publishing.
        let outcome = layer.commit_installed(instance);
        assert!(outcome.is_err());
        assert!(
            layer
                .root_info_for(
                    &address::parse("omniverse://srv.invalid/x").unwrap(),
                    &ovstorage_plugin::Extensions::new(),
                    None,
                )
                .await
                .is_err(),
            "no orphan route survives the lost race"
        );
    }

    /// Teardown: removal drops the route.
    #[tokio::test]
    async fn remove_connection_tears_down_route() {
        let layer = empty_layer().await;
        let connection = add(&layer, anonymous_request("srv.invalid")).await;
        layer
            .remove_connection(
                Request::new(ConnectionKey {
                    target: "nucleus".into(),
                    id: connection.id.clone(),
                }),
                None,
            )
            .await
            .unwrap();
        let err = layer
            .root_info_for(
                &address::parse("omniverse://srv.invalid/x").unwrap(),
                &ovstorage_plugin::Extensions::new(),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::NoRoute);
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
    /// has no metadata facet and rejects a non-empty `user_metadata` with `Unsupported`.
    #[test]
    fn nucleus_declares_its_user_metadata_support() {
        let descriptor = kind_descriptor();
        assert_eq!(descriptor.kind, "nucleus");
        assert!(
            !descriptor.supports_user_metadata,
            "nucleus's user-metadata declaration changed; a host composes its \
             attribution layer from it"
        );
    }
}
