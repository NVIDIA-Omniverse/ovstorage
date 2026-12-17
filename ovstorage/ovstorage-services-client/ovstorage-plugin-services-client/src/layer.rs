// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Native ABI-v2 `Layer` for the Omniverse Storage Service backend.
//!
//! A single [`Layer`] owns its connections and routes addresses to the right
//! backend instance by longest prefix. Connection *lifecycle* (the
//! `ConnectionAuthState` machine, single-flight bring-up, cooldown,
//! background-refresh scheduling, cross-process coalescing, and the
//! data-path recovery loop) is delegated to a generic
//! [`ConnectionSet<OmniverseStorageDriver>`] (RFC-0066); the
//! layer keeps only the `id → instance` routing handle. Address-root discovery
//! stays here (the backend publishes them); credential/auth ownership lives in
//! the `ConnectionSet` via the [`OmniverseStorageDriver`]. The two meet in the
//! driver's `on_authenticated` hook: a connection that completes an
//! authenticated transition with no advertised roots has them discovered and
//! installed by `OmniverseStorageLayer::on_connection_authenticated` before
//! the transition is reported, so a `Succeeded` event or a completed
//! credential update carries a routable connection or a failure.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::SystemTime;

use async_trait::async_trait;
use futures::{StreamExt as _, TryStreamExt as _};
use ovstorage_plugin::connection::{ConnectionSet, ProbeOutcome};
use ovstorage_plugin::*;
use parking_lot::RwLock;
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;

use crate::auth::DiscoveryState;
use crate::backend::OmniverseStorageBackend;
use crate::config;
use crate::driver::OmniverseStorageDriver;
use crate::factory::{OmniverseStorageFactory, discover_address_space};
use crate::overload;
use crate::root_services::RootServices;
use crate::transport::OmniverseStorageTransport;

/// `BackendFactory` the `ovstorage_layer_plugin!` macro instantiates. Holds the
/// static kind descriptor computed once; every built layer owns its own
/// `ConnectionSet` + longest-prefix route table.
pub struct OmniverseStorageLayerFactory {
    descriptor: StorageBackendKindDescriptor,
}

impl Default for OmniverseStorageLayerFactory {
    fn default() -> Self {
        Self {
            descriptor: OmniverseStorageFactory.descriptor(),
        }
    }
}

#[async_trait]
impl BackendFactory for OmniverseStorageLayerFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        descriptor_to_layer_kind(&self.descriptor)
    }

    async fn create_backend(
        &self,
        name: &str,
        config: &LayerConfig,
        cancel: Option<CancellationToken>,
    ) -> Result<LayerHandle> {
        let (root_change_tx, _) = broadcast::channel(16);
        // The host's product identity is stack metadata, not a connection to
        // seed; it comes off the table before the seed check reads it and is
        // retained for every connection this layer builds.
        let mut config = config.clone();
        let product_identity =
            ovstorage_plugin::product_identity::ProductIdentity::take(&mut config)?;
        let connection_set = Arc::new(ConnectionSet::with_defaults());
        connection_set.bind_token_target(name);
        let layer = Arc::new_cyclic(|weak| OmniverseStorageLayer {
            name: name.to_string(),
            descriptor: self.descriptor.clone(),
            product_identity,
            connection_set,
            instances: RwLock::new(Vec::new()),
            route_table: RwLock::new(RouteTable::empty()),
            root_change_tx,
            cancel: CancellationToken::new(),
            weak_self: weak.clone(),
        });
        let mut seeded_id = None;
        if !config.is_empty() {
            let request = ConnectionRequest {
                backend_kind: self.descriptor.kind.clone(),
                config,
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
            seeded_id = Some(instance.connection_id.clone());
            layer.instances.write().push(instance.clone());
            layer.start_root_watcher(&instance);
        }
        layer.rebuild_routes();
        // Route table built → announce the seeded connection's deferred `Added`.
        if let Some(id) = seeded_id {
            layer.connection_set.announce_connection(&id);
        }
        Ok(layer)
    }
}

pub(crate) struct OmniverseStorageLayer {
    name: String,
    descriptor: StorageBackendKindDescriptor,
    /// The stack-wide product identity the host declared. Its sanitized token
    /// is the `User-Agent` of every HTTP request a connection makes (discovery,
    /// auth-config, OIDC grants), leads the `user-agent` of every gRPC channel,
    /// and leads every redirect the backend hands the host to follow. Applied
    /// to seeded, runtime and probed connections alike, with precedence over
    /// reserved keys a caller placed in a connection's own config.
    product_identity: ovstorage_plugin::product_identity::ProductIdentity,
    /// Owns connection identity + auth lifecycle (RFC-0066). The layer
    /// keeps `instances` only for longest-prefix routing + `with_recovery`.
    connection_set: Arc<ConnectionSet<OmniverseStorageDriver>>,
    instances: RwLock<Vec<Arc<OmniverseStorageInstance>>>,
    /// Precomputed longest-prefix route table, rebuilt on every instance/root
    /// mutation so per-request routing is a cheap lookup.
    route_table: RwLock<RouteTable<Arc<OmniverseStorageInstance>>>,
    root_change_tx: broadcast::Sender<RootInfoChange>,
    /// Parent token for every per-instance root watcher; cancelled on `Drop`.
    cancel: CancellationToken,
    weak_self: Weak<OmniverseStorageLayer>,
}

impl Drop for OmniverseStorageLayer {
    fn drop(&mut self) {
        // Each instance watcher holds a child of this token, so this stops them
        // all deterministically rather than relying on stream end.
        self.cancel.cancel();
    }
}

/// One backend instance serving one connection. Routing/dispatch state only —
/// connection identity + auth live in the layer's [`ConnectionSet`], keyed by
/// [`Self::connection_id`].
struct OmniverseStorageInstance {
    connection_id: ConnectionId,
    /// Provenance of the owning connection (for root `RouteSource`).
    source: ConnectionSource,
    backend_id: BackendId,
    backend: Arc<OmniverseStorageBackend>,
    /// Mutable so a background `watch_address_roots` task can apply
    /// backend-emitted Snapshot/Added/Removed deltas.
    roots: RwLock<Vec<RootInfo>>,
    /// Bumped on every successful layer-side root discovery for this instance
    /// (bring-up and `OmniverseStorageLayer::discover_and_install_roots`), so
    /// a caller that wraps a `ConnectionSet` transition can tell whether the
    /// `on_authenticated` hook already re-listed roots during it. Zero, before
    /// any discovery, refuses every root-watcher change.
    discovery_epoch: AtomicU64,
    /// The transport's identity generation the current roots were discovered
    /// under. The roots a server publishes belong to the identity that asked,
    /// so the `on_authenticated` hook re-discovers when the live identity has
    /// moved past this (an interactive sign-in replaced the credentials) and
    /// keeps the roots when it has not (a same-identity token refresh).
    roots_identity_gen: AtomicU64,
    /// Serializes [`OmniverseStorageLayer::discover_and_install_roots`] for
    /// this instance. The `ConnectionSet`'s single-flight lock covers only the
    /// credential commit, not the root discovery that follows it, so two
    /// discoveries for one connection can otherwise run concurrently and the
    /// slower one — carrying an older identity's roots — would install last.
    discovery_lock: tokio::sync::Mutex<()>,
    /// Child of the layer token; cancelled when this instance is removed.
    cancel: CancellationToken,
}

/// Per-connection scaffold built from a [`ConnectionRequest`]: the transport +
/// backend + driver + initial `Connection` view, before any validation. Shared
/// by `instantiate_connection` (registers + discovers roots) and `probe`
/// (validates only). Construction performs no network I/O and no
/// `ConnectionSet` mutation.
struct ConnectionScaffold {
    connection_id: ConnectionId,
    backend_id: BackendId,
    connection: Connection,
    driver: Arc<OmniverseStorageDriver>,
    backend: Arc<OmniverseStorageBackend>,
}

impl OmniverseStorageLayer {
    /// Assemble the per-connection transport, backend, driver, and the initial
    /// (parked) `Connection` view from `request`. No I/O; no lifecycle effects.
    fn build_scaffold(
        &self,
        request: &ConnectionRequest,
        source: &ConnectionSource,
    ) -> Result<ConnectionScaffold> {
        if request.backend_kind != self.descriptor.kind {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "connection backend_kind '{}' does not match layer kind '{}'",
                    request.backend_kind, self.descriptor.kind
                ),
            ));
        }
        let location = config::service_location(&request.config)?;
        let locator = location.locator().to_string();
        let client_name = config::oidc_client_name(&request.config);
        let persistence_id = config::persistence_id(&request.config)?;
        let display_name = request
            .display_name
            .clone()
            .unwrap_or_else(|| format!("{}:{locator}", config::KIND));

        // The callers applied the stack declaration to `request.config`
        // already, so the reserved keys here are what every request carries.
        let product_token = ovstorage_plugin::product_identity::product_token(&request.config);
        // The shared token cell the transport interceptor reads and the driver's
        // grants install into. The transport owns the one HTTP client this
        // connection makes requests with, built HTTP/1.1-only with the product
        // token as its `User-Agent`; the driver's grants share it.
        let state = DiscoveryState::new(client_name);
        let discovery_url = location.discovery_url().map(str::to_string);
        // A connection reached through discovery signs in to that service's
        // realm; a direct endpoint names none.
        let realm = discovery_url
            .as_deref()
            .and_then(|url| ovstorage_plugin::normalize_realm(&format!("discovery:{url}")).ok());
        // Watch requires discovery or an explicitly configured notification endpoint.
        let has_notification_endpoint = location.has_notification_endpoint();
        let transport = OmniverseStorageTransport::new(location, state.clone(), product_token)?;
        let http = transport.http_client().clone();
        let backend = Arc::new(OmniverseStorageBackend::new(
            locator.clone(),
            crate::factory::connection_capabilities(has_notification_endpoint),
            transport.clone(),
        ));
        // Bound to this layer so the driver's `on_authenticated` hook can
        // install the connection's roots inside the authenticated transition.
        let driver = Arc::new(
            OmniverseStorageDriver::new(
                discovery_url,
                state,
                transport,
                http,
                &persistence_id,
                config::allow_plaintext_credentials(&request.config),
            )?
            .with_layer(self.weak_self.clone()),
        );

        let connection_id = ConnectionId(fresh_id(&self.descriptor.kind));
        let backend_id = BackendId(format!("{}:{locator}", config::KIND));
        let connection = Connection {
            id: connection_id.clone(),
            backend_kind: self.descriptor.kind.clone(),
            display_name,
            source: source.clone(),
            capabilities: Capabilities::empty(),
            current_addresses: Vec::new(),
            auth_state: ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::NeverAuthenticated,
                last_attempt: None,
            },
            last_probed: None,
            user_metadata: UserMetadata::new(),
            // This layer answers connection ops keyed on its own name, so that
            // name is what reaches this row -- stamped whether or not
            // `owned_targets` currently publishes it. Those two answer different
            // questions: `owned_targets` is gated on `supports_runtime_add` and
            // says which targets the graph will route to, while this says which
            // target addresses this row. A row naming a target the Router does
            // not route is a diagnosable condition, not a reason to report no
            // owner at all.
            owning_target: Some(self.name.clone()),
            access_mode: None,
            visible: None,
            realm,
        };
        Ok(ConnectionScaffold {
            connection_id,
            backend_id,
            connection,
            driver,
            backend,
        })
    }

    /// Build a connection: construct the per-connection backend + transport +
    /// [`OmniverseStorageDriver`], hand the driver to the `ConnectionSet` (which
    /// validates + owns the lifecycle), then discover address roots and publish
    /// them via `set_addresses`. Returns the routing instance.
    async fn instantiate_connection(
        &self,
        mut request: ConnectionRequest,
        source: ConnectionSource,
        cancel: Option<CancellationToken>,
    ) -> Result<Arc<OmniverseStorageInstance>> {
        // The stack declaration takes precedence over reserved keys in the
        // connection's own config, and the request that is recorded,
        // persisted and viewed carries the same keys the transport sends.
        self.product_identity.apply(&mut request.config);
        let ConnectionScaffold {
            connection_id,
            backend_id,
            connection,
            driver,
            backend,
        } = self.build_scaffold(&request, &source)?;
        // `ConnectionSet` validates (via the driver), records auth state, and
        // spawns background refresh. `Added` is DEFERRED: the caller installs the
        // route and calls `announce_connection`. Root discovery below runs
        // pre-announce, so its `set_addresses` is folded into the pending `Added`.
        // The validation line reports how validation ended: a parked
        // connection is `Ok`, so its state names the outcome.
        let validation = crate::setup::PhaseTimer::start("validation", connection_id.0.to_string());
        let auth_state = self
            .connection_set
            .add_connection_deferred(connection, driver, request.credentials, cancel.clone())
            .await;
        validation.finish_as(match &auth_state {
            Ok(ConnectionAuthState::Authenticated { .. } | ConnectionAuthState::Anonymous) => "ok",
            Ok(ConnectionAuthState::AwaitingAuth { .. }) => "awaiting_auth",
            Ok(ConnectionAuthState::AuthFailed { .. }) => "auth_failed",
            Err(error) => crate::setup::PhaseTimer::outcome_of(error),
        });
        let auth_state = auth_state?;

        // Discover address roots once authenticated (the backend publishes them);
        // parked connections advertise nothing until sign-in.
        let mut root_infos = Vec::new();
        let mut discovery_epoch = 0;
        // Read BEFORE discovery: an identity change landing mid-discovery must
        // read as newer than these roots, never as the identity that asked.
        let roots_identity_gen = backend.transport().auth_state().identity_generation();
        // Validation listed the address space to prove the bearer; claim that
        // listing AFTER the generation read above, so a credential change
        // racing the claim reads as newer than these roots. It is handed out only
        // for the bearer the connection now presents (the service answers a
        // listing by the bearer it receives) and only while it is fresh, and
        // the claim closes the slot whether or not discovery runs, so a later
        // sign-in or rotation lists afresh.
        let listed = backend.transport().take_seeded_discovery();
        if matches!(
            auth_state,
            ConnectionAuthState::Authenticated { .. } | ConnectionAuthState::Anonymous
        ) {
            // Root discovery runs AFTER `add_connection` registered the
            // connection. All post-validation network work is covered by
            // `race_cancel` so a cancellation arriving here promptly returns
            // `Cancelled` instead of blocking in backend I/O and registering a
            // connection after cancellation. On failure / empty / cancellation,
            // roll the registration back — but WITHOUT purging the durable
            // secret (`unregister_connection`): the grant `add_connection` just
            // drove may have rotated the refresh token, and a transient
            // discovery blip must not erase the only live successor.
            root_infos = match self
                .discover_roots(&backend, &connection_id, &source, listed, cancel.as_ref())
                .await
            {
                Ok(roots) => roots,
                Err(error) => {
                    let _ = self
                        .connection_set
                        .unregister_connection(&connection_id)
                        .await;
                    return Err(error);
                }
            };
            discovery_epoch = 1;
            let (addresses, caps) = addresses_and_capabilities(&root_infos);
            // Publish the discovered roots onto the ConnectionSet's `Connection` view.
            self.connection_set
                .set_addresses(&connection_id, addresses, caps);
        }

        Ok(Arc::new(OmniverseStorageInstance {
            connection_id,
            source,
            backend_id,
            backend,
            roots: RwLock::new(root_infos),
            discovery_epoch: AtomicU64::new(discovery_epoch),
            roots_identity_gen: AtomicU64::new(roots_identity_gen),
            discovery_lock: tokio::sync::Mutex::new(()),
            cancel: self.cancel.child_token(),
        }))
    }

    /// Discover the server's visible and hidden roots over `backend`'s transport and
    /// probe each root's capabilities, returning the `RootInfo`s to install.
    /// Bring-up and rediscovery both come here, so both probe roots
    /// concurrently under per-call setup deadlines
    /// ([`OmniverseStorageBackend::discover_root_capabilities`]).
    /// `listed` is an address space the caller already holds for the
    /// connection's current bearer; bring-up passes the listing its own
    /// credential validation made, so an add lists the address space once.
    /// Every network step is covered by `race_cancel`. An empty listing is an
    /// error: a connection with no root can route nothing, so reporting it as
    /// a success would be a success nothing can use.
    async fn discover_roots(
        &self,
        backend: &OmniverseStorageBackend,
        connection_id: &ConnectionId,
        source: &ConnectionSource,
        listed: Option<Vec<(Url, AddressVisibility)>>,
        cancel: Option<&CancellationToken>,
    ) -> Result<Vec<RootInfo>> {
        let discovered = race_cancel(cancel, async {
            match backend.discover_root_capabilities(listed).await {
                Ok(discovered) if !discovered.is_empty() => Ok(discovered),
                Ok(_) => Err(Error::new(
                    ErrorCode::NotConfigured,
                    "omniverse-storage-service: server published no top-level addresses or literal-prefix routes",
                )),
                Err(error) => Err(error),
            }
        })
        .await?;
        // Listing the roots ran services discovery, so the services are known.
        let services = backend.transport().root_services();
        let root_infos = discovered
            .into_iter()
            .map(|(address, visibility, capabilities)| {
                self.root_info(
                    address,
                    visibility,
                    connection_id,
                    source,
                    capabilities,
                    &services,
                )
            })
            .collect();
        Ok(root_infos)
    }

    /// Discover roots under the per-instance lock, then publish them while
    /// holding the auth state's publication lock. Identity-changing credential
    /// writes take that same publication lock, so the generation check and all
    /// routing writes are one critical section with respect to replacement.
    /// A superseded discovery installs nothing and fails: another transition's
    /// discovery may still be pending and cannot establish this call's readiness.
    async fn discover_and_install_roots(
        &self,
        instance: &Arc<OmniverseStorageInstance>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let _serialized = race_cancel(cancel.as_ref(), async {
            Ok(instance.discovery_lock.lock().await)
        })
        .await?;
        // Read BEFORE discovery (see `roots_identity_gen`): an identity change
        // landing mid-discovery leaves these roots attributed to the identity
        // that asked, so the next authenticated transition discovers again.
        let identity_gen = instance
            .backend
            .transport()
            .auth_state()
            .identity_generation();
        let root_infos = self
            .discover_roots(
                &instance.backend,
                &instance.connection_id,
                &instance.source,
                None,
                cancel.as_ref(),
            )
            .await?;
        self.install_discovered_roots(instance, identity_gen, root_infos)
    }

    /// Publish a discovery only while its identity is still current. No I/O or
    /// await runs under the publication lock, and no credential lock is needed.
    fn install_discovered_roots(
        &self,
        instance: &Arc<OmniverseStorageInstance>,
        identity_gen: u64,
        root_infos: Vec<RootInfo>,
    ) -> Result<()> {
        let state = instance.backend.transport().auth_state();
        let _publishing = state
            .publication_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.identity_generation() != identity_gen {
            return Err(Error::new(
                ErrorCode::Transient,
                "omniverse-storage-service: root discovery was superseded by a newer identity",
            ));
        }
        let (addresses, caps) = addresses_and_capabilities(&root_infos);
        *instance.roots.write() = root_infos;
        self.connection_set
            .set_addresses(&instance.connection_id, addresses, caps);
        self.rebuild_and_notify();
        instance
            .roots_identity_gen
            .store(identity_gen, Ordering::SeqCst);
        instance.discovery_epoch.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    /// The driver's `on_authenticated` hook, run by the `ConnectionSet` inside
    /// every authenticated transition — before an interactive `Succeeded` is
    /// forwarded and before `update_credentials` returns.
    ///
    /// A connection that reaches here advertising no addresses parked
    /// `AwaitingAuth` at bring-up, so its root discovery never ran; discover
    /// and install its roots now so the transition it completes carries a
    /// routable connection, and fail the transition when that cannot be done.
    /// The gate reads `connection` — the set's view of the connection at the
    /// commit — rather than the instance's roots. A watcher spawned for the
    /// parked connection captured discovery epoch zero and publishes nothing,
    /// so the first publication of a connection that parked at bring-up is a
    /// layer discovery, never a watcher's snapshot.
    ///
    /// A connection that already routes is discovered again only when the
    /// live identity has moved past the one its roots were discovered under.
    /// An interactive sign-in or explicit discovery-connection credential
    /// update bumps the transport's identity generation. The roots a server publishes
    /// belong to the account that asked: a second sign-in as another account
    /// must install that account's roots, and fail when it has none, rather
    /// than report `Succeeded` over the previous account's routes. A
    /// same-identity token refresh leaves the generation where it was, so it
    /// keeps the roots and performs no discovery I/O.
    ///
    /// One caller is a no-op by design: at bring-up the hook runs before
    /// `instantiate_connection` has registered the routing instance, and that
    /// path performs its own discovery with its own rollback.
    pub(crate) async fn on_connection_authenticated(
        &self,
        connection: &Connection,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let Some(instance) = self.instance_for_id(&connection.id) else {
            return Ok(());
        };
        let identity_unchanged = instance
            .backend
            .transport()
            .auth_state()
            .identity_generation()
            == instance.roots_identity_gen.load(Ordering::SeqCst);
        // Only a completed layer discovery establishes the readiness epoch
        // used by updates; nothing publishes before it.
        if !connection.current_addresses.is_empty()
            && identity_unchanged
            && instance.discovery_epoch.load(Ordering::SeqCst) != 0
        {
            return Ok(());
        }
        let outcome = self.discover_and_install_roots(&instance, cancel).await;
        if outcome.is_err() {
            // Re-check the live identity during cleanup: it may have changed
            // while discovery was in flight or waiting for the lock. If the
            // installed roots belong to the previous identity, the transport
            // now signs every request with the new one. Keeping them would send that bearer to roots its account
            // never authorised, so they are withdrawn: the connection is parked
            // by the set for this failure and routes nothing until a discovery
            // under the new identity succeeds. A same-identity failure keeps
            // its roots — they are still this account's.
            self.withdraw_roots_of_a_superseded_identity(&instance);
        }
        outcome
    }

    /// Clear `instance`'s roots when they were discovered under an identity
    /// the transport has moved past. The publication lock coordinates this
    /// check and withdrawal with both credential replacement and root install.
    /// It does not wait for network discovery, so a cancelled hook can finish
    /// even while another discovery holds the per-instance lock.
    fn withdraw_roots_of_a_superseded_identity(&self, instance: &Arc<OmniverseStorageInstance>) {
        let state = instance.backend.transport().auth_state();
        let _publishing = state
            .publication_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let current = state.identity_generation();
        if instance.roots_identity_gen.load(Ordering::SeqCst) == current {
            return;
        }
        if instance.roots.read().is_empty() {
            return;
        }
        instance.roots.write().clear();
        self.connection_set.set_addresses(
            &instance.connection_id,
            Vec::new(),
            Capabilities::empty(),
        );
        self.rebuild_and_notify();
    }

    /// Every root of one connection carries that connection's `services`.
    fn root_info(
        &self,
        address: Url,
        visibility: AddressVisibility,
        connection_id: &ConnectionId,
        source: &ConnectionSource,
        capabilities: Capabilities,
        services: &RootServices,
    ) -> RootInfo {
        // Provenance follows the connection source: static config stays `Static`
        // even though it now carries a connection id.
        let route_source = match source {
            ConnectionSource::Static { layer } => RouteSource::Static { layer: *layer },
            _ => RouteSource::ConnectionContributed {
                connection_id: connection_id.clone(),
            },
        };
        RootInfo {
            services: services.entries.clone(),
            services_refreshed_at_unix_nanos: services.refreshed_at_unix_nanos,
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
            visible: visibility == AddressVisibility::Visible,
            visibility,
            alias_state: None,
            icon: self.descriptor.icon.clone(),
            user_metadata: UserMetadata::new(),
        }
    }

    /// Subscribe to the backend's dynamic-root feed (if any) for `instance`.
    /// Static-roots backends return `Unsupported` and the watcher exits quietly.
    fn start_root_watcher(&self, instance: &Arc<OmniverseStorageInstance>) {
        let _watcher = spawn_root_watcher(
            self.weak_self.clone(),
            Arc::downgrade(instance),
            instance.backend.clone(),
            instance.connection_id.clone(),
            instance.cancel.clone(),
        );
    }

    /// Apply a backend-emitted root change to `instance`, refresh the
    /// connection's advertised addresses, and republish the layer's roots.
    ///
    /// The publication lock serializes this with credential replacement,
    /// discovery installs and root withdrawal, so a newer discovery wins even
    /// within one identity. A change is applied only under the identity and
    /// discovery epoch the watcher captured, and never at epoch zero. A
    /// watcher spawned for a connection that parked at bring-up captured that
    /// epoch before any layer discovery completed. In direct mode it listed
    /// with whatever the live cell held, which for a refused bearer is nothing.
    /// A parked connection advertises nothing until a layer discovery completes,
    /// whatever a server answers an unauthenticated listing, so only that
    /// discovery may be the connection's first publication.
    fn apply_backend_roots_change(
        &self,
        instance: &Arc<OmniverseStorageInstance>,
        connection_id: &ConnectionId,
        generation: crate::transport::AddressSpaceGeneration,
        discovery_epoch: u64,
        change: AddressRootsChange,
    ) {
        let state = instance.backend.transport().auth_state();
        let _publishing = state
            .publication_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Epoch zero never publishes; routine refreshes preserve snapshots,
        // but explicit identity replacements and opaque direct bearer swaps do not.
        if discovery_epoch == 0
            || instance.backend.transport().address_space_generation() != generation
            || instance.discovery_epoch.load(Ordering::SeqCst) != discovery_epoch
        {
            return;
        }
        let source = instance.source.clone();
        let services = instance.backend.transport().root_services();
        let (new_addresses, caps) = {
            let mut roots = instance.roots.write();
            match change {
                AddressRootsChange::Snapshot(snapshot) => {
                    *roots = snapshot
                        .into_iter()
                        .map(|root| {
                            self.root_info(
                                root.address,
                                root.visibility,
                                connection_id,
                                &source,
                                root.capabilities,
                                &services,
                            )
                        })
                        .collect();
                }
                AddressRootsChange::Added(added) => {
                    for root in added {
                        // Node-aware, not `==`. A snapshot carrying
                        // `omniverse://h/team/` followed by
                        // `Removed(omniverse://h/team)` left the root installed,
                        // and the inverse order installed a duplicate of a root
                        // the router already resolves as one.
                        if roots
                            .iter()
                            .any(|existing| address::same_node(&existing.root, &root.address))
                        {
                            continue;
                        }
                        roots.push(self.root_info(
                            root.address,
                            root.visibility,
                            connection_id,
                            &source,
                            root.capabilities,
                            &services,
                        ));
                    }
                }
                AddressRootsChange::Removed(removed) => {
                    roots.retain(|existing| {
                        !removed
                            .iter()
                            .any(|root| address::same_node(&root.address, &existing.root))
                    });
                }
            }
            let caps = roots
                .first()
                .map(|root| root.capabilities.clone())
                .unwrap_or_else(Capabilities::empty);
            (
                roots
                    .iter()
                    .map(|root| root.root.clone())
                    .collect::<Vec<_>>(),
                caps,
            )
        };
        self.connection_set
            .set_addresses(connection_id, new_addresses, caps);
        self.rebuild_and_notify();
        instance
            .roots_identity_gen
            .store(generation.identity, Ordering::SeqCst);
        // Only a successful layer discovery advances discovery_epoch: a
        // watcher snapshot can be empty and cannot complete a credential update.
    }

    /// Rebuild the precomputed route table from the current instances + roots.
    fn rebuild_routes(&self) {
        let items: Vec<(RootInfo, Arc<OmniverseStorageInstance>)> = self
            .instances
            .read()
            .iter()
            .flat_map(|instance| {
                instance
                    .roots
                    .read()
                    .iter()
                    .cloned()
                    .map(|root| (root, instance.clone()))
                    .collect::<Vec<_>>()
            })
            .collect();
        *self.route_table.write() = RouteTable::build(items);
    }

    fn rebuild_and_notify(&self) {
        self.rebuild_routes();
        let _ = self
            .root_change_tx
            .send(RootInfoChange::Snapshot(self.current_roots()));
    }

    fn route_instance(&self, url: &Url) -> Result<Arc<OmniverseStorageInstance>> {
        let hit = self
            .route_table
            .read()
            .lookup(url)
            .map(|(_, instance)| instance.clone());
        hit.ok_or_else(|| self.no_route_error())
    }

    /// Summarize parked auth states without identifying connections or exposing
    /// their errors: before root discovery, an address cannot identify its owner.
    fn no_route_error(&self) -> Error {
        let mut clauses = Vec::new();
        for instance in self.instances.read().iter() {
            if !instance.roots.read().is_empty() {
                continue;
            }
            let Some(connection) = self.connection_set.connection(&instance.connection_id) else {
                continue;
            };
            if let Some(clause) = parked_auth_clause(&connection.auth_state)
                && !clauses.contains(&clause)
            {
                clauses.push(clause);
            }
        }
        if clauses.is_empty() {
            Error::new(ErrorCode::NoRoute, "no route matches address")
        } else {
            Error::new(
                ErrorCode::NoRoute,
                format!("no route matches address; {}", clauses.join("; ")),
            )
        }
    }

    fn target(&self, url: &Url) -> Result<(Arc<OmniverseStorageInstance>, ResolvedTarget)> {
        let instance = self.route_instance(url)?;
        self.connection_set
            .ensure_credential_dispatch_allowed(&instance.connection_id)?;
        let target = ResolvedTarget {
            backend_id: instance.backend_id.clone(),
            // `resolved_address` is serialized into every RPC this backend
            // sends, so it is a wire address and not the caller's spelling.
            // Routing reads no userinfo, so a caller may spell a credential on
            // an address whose published root has none; without the strip this
            // process forwards that credential to the Storage Service.
            resolved_address: address::wire_address(url),
        };
        Ok((instance, target))
    }

    /// Route `url` to its instance and run `op` under the connection's
    /// data-path recovery: a driver-classified credential error invalidates the
    /// cached creds, refreshes, and retries `op` **once** before surfacing.
    /// Mutations with replayable inputs use this directly so a transient error
    /// never replays the mutation.
    async fn recover<T, F, Fut>(&self, url: &Url, op: F) -> Result<T>
    where
        F: Fn(Arc<OmniverseStorageInstance>, ResolvedTarget) -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        let (instance, target) = self.target(url)?;
        let id = instance.connection_id.clone();
        self.connection_set
            .with_recovery(&id, || op(instance.clone(), target.clone()))
            .await
    }

    /// Retry operations that change nothing on the service. A present
    /// `RETRY_OWNED` rider means the host retry layer owns the budget and
    /// backoff, so the plugin makes one attempt with credential recovery.
    async fn recover_read<T, F, Fut>(
        &self,
        url: &Url,
        extensions: &Extensions,
        cancel: Option<&CancellationToken>,
        op: F,
    ) -> Result<T>
    where
        F: Fn(Arc<OmniverseStorageInstance>, ResolvedTarget) -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        if extensions.get(ovstorage_plugin::ext::RETRY_OWNED).is_some() {
            return self.recover(url, op).await;
        }
        overload::retry_read(&overload::READ_RETRY, cancel, || self.recover(url, &op)).await
    }

    /// Open eagerly and establish the first entry on demand. A failed first
    /// pull can reopen the listing using the attempts left after opening.
    async fn recover_listing<F, Fut>(
        &self,
        url: Url,
        extensions: &Extensions,
        cancel: Option<CancellationToken>,
        op: F,
    ) -> Result<ListStream>
    where
        F: Fn(Arc<OmniverseStorageInstance>, ResolvedTarget) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Result<ListStream>> + Send + 'static,
    {
        if extensions.get(ovstorage_plugin::ext::RETRY_OWNED).is_some() {
            return self.recover(&url, op).await;
        }
        let mut opens = 0;
        // Only time spent opening and polling counts. The consumer can leave
        // the stream idle before requesting its first entry.
        let (initial, open_duration) =
            overload::retry_read(&overload::READ_RETRY, cancel.as_ref(), || {
                opens += 1;
                let started = tokio::time::Instant::now();
                let open = self.recover(&url, &op);
                async move { Ok((open.await?, started.elapsed())) }
            })
            .await?;
        let layer = self.weak_self.upgrade().expect("the layer is alive");
        let establish = async move {
            let mut initial = Some(initial);
            let reopen = || layer.recover(&url, &op);
            overload::retry_read_after(
                &overload::READ_RETRY,
                opens - 1,
                open_duration,
                cancel.as_ref(),
                || {
                    let stream = initial.take();
                    let reopen = &reopen;
                    async move {
                        let mut stream = match stream {
                            Some(stream) => stream,
                            None => reopen().await?,
                        };
                        match stream.try_next().await? {
                            Some(first) => Ok(Box::pin(
                                futures::stream::once(async move { Ok(first) }).chain(stream),
                            ) as ListStream),
                            None => Ok(Box::pin(futures::stream::empty()) as ListStream),
                        }
                    }
                },
            )
            .await
        };
        Ok(Box::pin(futures::stream::once(establish).try_flatten()))
    }

    /// Resolve a `ConnectionKey` to its id, enforcing the target-plus-id routing
    /// contract: a request addressed to another target must not mutate /
    /// authenticate / patch this layer's connection even if the id collides.
    /// Returns `NotFound` on a target mismatch (mirrors `probe`/`add`/`remove`).
    fn checked_key_id(&self, key: &ConnectionKey) -> Result<ConnectionId> {
        if key.target != self.name {
            return Err(Error::new(ErrorCode::NotFound, "target layer not found"));
        }
        Ok(key.id.clone())
    }

    /// Instance owning connection `id` (for `remove_connection`).
    fn instance_for_id(&self, id: &ConnectionId) -> Option<Arc<OmniverseStorageInstance>> {
        self.instances
            .read()
            .iter()
            .find(|instance| &instance.connection_id == id)
            .cloned()
    }

    fn current_roots(&self) -> Vec<RootInfo> {
        let mut roots: Vec<RootInfo> = self.route_table.read().roots().cloned().collect();
        roots.sort_by(|left, right| left.root.as_str().cmp(right.root.as_str()));
        roots
    }
}

fn parked_auth_clause(state: &ConnectionAuthState) -> Option<String> {
    let error = match state {
        ConnectionAuthState::AwaitingAuth { last_attempt, .. } => last_attempt
            .as_ref()
            .and_then(|attempt| attempt.error.as_ref()),
        ConnectionAuthState::AuthFailed { error, .. } => Some(error),
        _ => None,
    };
    if error.is_some_and(|error| error.code() == ErrorCode::PermissionDenied) {
        return Some("a connection with no roots has permission denied".into());
    }
    match state {
        ConnectionAuthState::AwaitingAuth { reason, .. } => Some(format!(
            "a connection with no roots is awaiting authentication ({})",
            auth_reason_label(reason)
        )),
        ConnectionAuthState::AuthFailed { .. } => {
            Some("a connection with no roots failed authentication".into())
        }
        ConnectionAuthState::Authenticated { .. } | ConnectionAuthState::Anonymous => None,
    }
}

fn auth_reason_label(reason: &AuthReason) -> &'static str {
    match reason {
        AuthReason::NeverAuthenticated => "never authenticated",
        AuthReason::RefreshTokenExpired => "refresh token expired",
        AuthReason::RefreshTokenRevoked => "refresh token revoked",
        AuthReason::CredentialsRotated => "credentials rotated",
        AuthReason::ManuallyRequested => "manually requested",
        AuthReason::BackendUnreachable => "backend unreachable",
        AuthReason::Unknown { .. } => "unknown",
    }
}

/// The addresses to publish on a connection view for `roots`, plus the
/// connection-level capabilities (those of the first root; every root of one
/// connection is served by the same backend instance).
fn addresses_and_capabilities(roots: &[RootInfo]) -> (Vec<Url>, Capabilities) {
    let caps = roots
        .first()
        .map(|root| root.capabilities.clone())
        .unwrap_or_else(Capabilities::empty);
    (roots.iter().map(|root| root.root.clone()).collect(), caps)
}

/// Whether opening the root watcher ended in an expected non-watching state.
///
/// [`ErrorCode::Unsupported`] means a static-roots backend has no delta feed.
/// [`ErrorCode::Cancelled`] is expected only when the instance's child token
/// fired because the layer is being dropped or the connection was removed. A
/// cancellation returned by the service while the token is live is an open
/// failure.
fn watch_open_exit_is_expected(code: ErrorCode, cancel: &CancellationToken) -> bool {
    match code {
        ErrorCode::Unsupported => true,
        ErrorCode::Cancelled => cancel.is_cancelled(),
        _ => false,
    }
}

fn spawn_root_watcher(
    layer: Weak<OmniverseStorageLayer>,
    instance: Weak<OmniverseStorageInstance>,
    backend: Arc<OmniverseStorageBackend>,
    connection_id: ConnectionId,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Some(discovery_epoch) = instance
            .upgrade()
            .map(|instance| instance.discovery_epoch.load(Ordering::SeqCst))
        else {
            return;
        };
        let (generation, mut stream) = match backend
            .watch_address_roots_with_identity(Some(cancel.clone()))
            .await
        {
            Ok(stream) => stream,
            Err(error) => {
                if watch_open_exit_is_expected(error.code(), &cancel) {
                    tracing::debug!(error = %error, "watch_address_roots closed without opening");
                } else {
                    tracing::warn!(error = %error, "watch_address_roots failed to open");
                }
                return;
            }
        };
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                next = stream.next() => match next {
                    Some(Ok(change)) => {
                        let (Some(layer), Some(instance)) = (layer.upgrade(), instance.upgrade())
                        else {
                            break;
                        };
                        layer.apply_backend_roots_change(
                            &instance, &connection_id, generation, discovery_epoch, change,
                        );
                    }
                    Some(Err(_)) | None => break,
                },
            }
        }
    })
}

#[async_trait]
impl Layer for OmniverseStorageLayer {
    fn name(&self) -> &str {
        &self.name
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        descriptor_to_layer_kind(&self.descriptor)
    }

    fn owned_targets(&self) -> Vec<String> {
        if self.descriptor.supports_runtime_add {
            vec![self.name.clone()]
        } else {
            Vec::new()
        }
    }

    fn root_info_for_cached(&self, url: &Url, _cx: &Extensions) -> Option<Result<RootInfo>> {
        let table = self.route_table.try_read()?;
        let (root, _) = table.lookup_quiet(url)?;
        Some(Ok(attributed_root(
            root,
            &self.owned_targets(),
            self.name(),
        )))
    }

    async fn root_info_for(
        &self,
        url: &Url,
        _cx: &Extensions,
        _cancel: Option<CancellationToken>,
    ) -> Result<RootInfo> {
        let hit = self
            .route_table
            .read()
            .lookup(url)
            .map(|(root, _)| attributed_root(root, &self.owned_targets(), self.name()));
        hit.ok_or_else(|| self.no_route_error())
    }

    fn list_kinds(&self, _cx: &Extensions) -> Result<Vec<LayerKindDescriptor>> {
        Ok(vec![self.descriptor()])
    }

    async fn list_address_roots(
        &self,
        _cx: &Extensions,
        _cancel: Option<CancellationToken>,
    ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
        let stream: RootInfoUpdateStream = Box::pin(
            BroadcastStream::new(self.root_change_tx.subscribe())
                .map(|r| r.map_err(|e| Error::new(ErrorCode::Internal, e.to_string()))),
        );
        let roots = self.current_roots();
        Ok((
            RootInfoSnapshot {
                roots,
                updates: true,
            },
            Some(stream),
        ))
    }

    async fn stat(
        &self,
        request: Request<StatRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let options = request.input.options;
        let retry_cancel = cancel.clone();
        self.recover_read(
            &request.input.address,
            &request.extensions,
            retry_cancel.as_ref(),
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
        let options = request.input.options;
        let retry_cancel = cancel.clone();
        self.recover_read(
            &request.input.address,
            &request.extensions,
            retry_cancel.as_ref(),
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
        // Writes consume their body / span multiple rounds, so they are not run
        // under the retry-once recovery loop; the credential error surfaces to
        // the caller.
        let (instance, target) = self.target(&request.input.address)?;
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
        let (instance, target) = self.target(&request.input.address)?;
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
        let (instance, target) = self.target(&request.input.address)?;
        // The commit stashes metadata that travelled out through the caller
        // inside the continuation, so a host attribution layer's value is taken
        // from the request instead. Read before the input is moved.
        let attested = ovstorage_plugin::attested_modified_by(&request.extensions);
        instance
            .backend
            .continue_write(
                target,
                request.input.redirects,
                request.input.results,
                attested.as_deref(),
                cancel,
            )
            .await
    }

    async fn delete(
        &self,
        request: Request<DeleteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let options = request.input.options;
        self.recover(&request.input.address, move |instance, target| {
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
        let options = request.input.options;
        self.recover_listing(
            request.input.prefix,
            &request.extensions,
            cancel.clone(),
            move |instance, target| {
                let options = options.clone();
                let cancel = cancel.clone();
                async move { instance.backend.list_stream(target, options, cancel).await }
            },
        )
        .await
    }

    async fn list_versions(
        &self,
        request: Request<ListVersionsRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        let options = request.input.options;
        self.recover_listing(
            request.input.address,
            &request.extensions,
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
        .await
    }

    async fn get_latest_version(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let retry_cancel = cancel.clone();
        self.recover_read(
            &request.input.address,
            &request.extensions,
            retry_cancel.as_ref(),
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
        // Establish the auth-gated subscription through `recover` so an
        // `UNAUTHENTICATED` during stream ESTABLISHMENT (replayable) triggers the
        // silent refresh-and-retry-once, like the other replayable ops.
        // Only establishment is retried; mid-stream errors still surface via the
        // mapped stream below.
        let options = request.input.options;
        let stream = self
            .recover(&request.input.prefix, move |instance, target| {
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
        // A push stream: the plugin boundary drives it as a task, so a watch
        // costs no thread there either.
        Ok(ChangeStream::from_stream(
            stream
                .into_stream()
                .map(|event| event.and_then(backend_change_to_change)),
        ))
    }

    async fn create_directory(
        &self,
        request: Request<CreateDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        let options = request.input.options;
        self.recover(&request.input.address, move |instance, target| {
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
        self.recover(&request.input.address, move |instance, target| {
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
        let (source_instance, source) = self.target(&request.input.source)?;
        let (dest_instance, destination) = self.target(&request.input.destination)?;
        if !Arc::ptr_eq(&source_instance, &dest_instance) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "omniverse-storage-service does not support cross-connection copy",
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
        let (source_instance, source) = self.target(&request.input.source)?;
        let (dest_instance, destination) = self.target(&request.input.destination)?;
        if !Arc::ptr_eq(&source_instance, &dest_instance) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "omniverse-storage-service does not support cross-connection rename",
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
        let options = request.input.options;
        self.recover(&request.input.address, move |instance, target| {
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
        let retry_cancel = cancel.clone();
        self.recover_read(
            &request.input.address,
            &request.extensions,
            retry_cancel.as_ref(),
            move |instance, target| {
                let operations = operations.clone();
                let cancel = cancel.clone();
                async move {
                    instance
                        .backend
                        .check_access(target, operations, cancel)
                        .await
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
        if !self.descriptor.supports_runtime_add {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "omniverse-storage-service does not support runtime connections",
            ));
        }
        if request.input.target != self.name {
            return Err(Error::new(ErrorCode::NotFound, "target layer not found"));
        }
        // A probe is transient and MUST be side-effect-free: it validates the
        // prospective credentials but never registers the connection, persists a
        // secret, spawns refresh, or emits connection-change events. `persist` is
        // therefore ignored here — the probe never persists.
        let mut req = request.input.connection;
        self.product_identity.apply(&mut req.config);
        let source = ConnectionSource::Runtime { persisted: false };
        let ConnectionScaffold {
            connection,
            driver,
            backend,
            ..
        } = self.build_scaffold(&req, &source)?;
        // `probe_connection` now returns a `ProbeOutcome` verdict (obtain →
        // verify on driver-private staging state — never the live cell); map it
        // onto the parked scaffold `Connection` the SPI `probe` returns.
        let now = SystemTime::now();
        let mut view = connection;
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
            // A soft backend/IdP rejection is a delivered "not authenticated"
            // verdict, not a hard error — surface it as `AwaitingAuth` carrying
            // the rejection (matching the pre-reshape probe behavior), never
            // mutating any durable state.
            ProbeOutcome::Rejected { error } => {
                view.auth_state = ConnectionAuthState::AwaitingAuth {
                    reason: AuthReason::NeverAuthenticated,
                    last_attempt: Some(AuthAttempt {
                        at: now,
                        error: Some(error),
                    }),
                };
            }
            // The bundle could only be tested by consuming a one-time refresh
            // token; a probe never does. Tell the caller to register instead.
            ProbeOutcome::Unverifiable => {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    "probing this credential shape would consume a one-time refresh token; \
                     add the connection instead",
                ));
            }
        }
        view.last_probed = Some(now);
        // Read-only root discovery so the probe result advertises the addresses
        // it *would* route. This mutates nothing on the `ConnectionSet` (the
        // transient connection was never registered). Mirror the add-path
        // verdict so probe and add agree: `add_connection` treats a discovery
        // error / empty root list as a hard `NotConfigured` failure, so a probe
        // that authenticates but discovers no roots must NOT report a healthy
        // `Authenticated` with no addresses — surface `NotConfigured` too.
        //
        // LATENT (probe address-fill on an empty live cell; no product callers
        // today): `probe_connection` is side-effect-free — `obtain` grants on
        // driver-private staging and `verify` probes over an EPHEMERAL transport —
        // so the driver's LIVE `self.state` token cell stays EMPTY. This
        // `discover_address_space(backend.transport())` fill then runs over the
        // scaffold transport, whose interceptor reads that empty cell and sends an
        // empty bearer, so on an auth-gated backend the fill would fail. It is
        // unreached because the SPI `probe` verb has no product callers (all
        // routing goes through the internal add/bring-up delegations); if `probe`
        // is ever wired to a host, this discovery must run over an ephemeral
        // transport seeded with the proven bearer (as `verify` does), not the live
        // cell.
        if matches!(
            view.auth_state,
            ConnectionAuthState::Authenticated { .. } | ConnectionAuthState::Anonymous
        ) {
            match discover_address_space(backend.transport()).await {
                Ok(roots) if !roots.is_empty() => {
                    view.current_addresses = roots.into_iter().map(|(url, _)| url).collect()
                }
                Ok(_) => {
                    return Err(Error::new(
                        ErrorCode::NotConfigured,
                        "omniverse-storage-service: server published no top-level addresses or literal-prefix routes",
                    ));
                }
                Err(error) => return Err(error),
            }
        }
        Ok(view)
    }

    async fn add_connection(
        &self,
        request: Request<LayerConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        if !self.descriptor.supports_runtime_add {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "omniverse-storage-service does not support runtime connections",
            ));
        }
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
        self.instances.write().push(instance.clone());
        self.start_root_watcher(&instance);
        self.rebuild_and_notify();
        // Snapshot the (not-yet-announced) view BEFORE announcing so a
        // remove-on-`Added` subscriber cannot null it out between the announce
        // and this read; then announce now that the route is installed.
        let connection = self.connection_set.connection(&id).ok_or_else(|| {
            // Defensive rollback (mirrors `remove_connection`'s teardown): an
            // empty lookup would otherwise strand the just-installed route and
            // its root watcher. Unreachable now that `list_connections` hides
            // deferred connections, but kept as a decaying-invariant guard.
            let removed = {
                let mut instances = self.instances.write();
                instances
                    .iter()
                    .position(|instance| instance.connection_id == id)
                    .map(|index| instances.remove(index))
            };
            if let Some(removed) = removed {
                removed.cancel.cancel();
            }
            self.rebuild_and_notify();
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
        _cancel: Option<CancellationToken>,
    ) -> Result<(ConnectionSnapshot, Option<ConnectionUpdateStream>)> {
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
        if key.input.target != self.name {
            return Err(Error::new(ErrorCode::NotFound, "target layer not found"));
        }
        self.connection_set.remove_connection(&key.input.id).await?;
        // Take the write guard ONCE: an `if let Some(_) =
        // self.instances.write()...` that held the guard across the block (Rust
        // 2024 if-let temporary scoping) would let the inner
        // `self.instances.write()` re-acquire the same non-reentrant lock and
        // deadlock every removal.
        let removed = {
            let mut instances = self.instances.write();
            instances
                .iter()
                .position(|instance| instance.connection_id == key.input.id)
                .map(|index| instances.remove(index))
        };
        if let Some(removed) = removed {
            removed.cancel.cancel();
        }
        self.rebuild_and_notify();
        Ok(())
    }

    async fn current_access_token(
        &self,
        key: Request<ConnectionKey>,
        _cancel: Option<CancellationToken>,
    ) -> Result<AccessToken> {
        if key.input.target != self.name {
            return Err(Error::new(ErrorCode::NotFound, "target layer not found"));
        }
        self.connection_set
            .current_access_token(&key.input.id)
            .await
    }

    async fn update_connection_credentials(
        &self,
        request: Request<UpdateConnectionCredentialsRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        let id = self.checked_key_id(&request.input.key)?;
        let instance = self.instance_for_id(&id);
        let epoch_before = instance
            .as_ref()
            .map(|instance| instance.discovery_epoch.load(Ordering::SeqCst));
        self.connection_set
            .update_credentials(&id, request.input.credentials, cancel.clone())
            .await?;
        // A completed update carries a routable connection or fails. An
        // `Authenticated` outcome on a connection that advertised no addresses
        // already discovered its roots inside the transition (the driver's
        // `on_authenticated` hook), or failed there and returned above. Every
        // other successful outcome — a rotation on a connection that already
        // routes, or the `Anonymous` outcome the set commits without running
        // the hook — re-lists here, and a discovery error or an empty result
        // is the call's error rather than a silent no-op.
        //
        // On this explicit path the credential change is already committed by
        // the time the re-list runs: the set has verified and installed the
        // new bearer (or cleared it) and recorded the NEW auth state, which
        // need not be the pre-call one — a removal turns `Authenticated` into
        // `Anonymous`. The layer has no park primitive, so a failed re-list
        // returns the error while that newly committed credential and auth
        // state stand; only the routes are retained from before the call, and
        // a retry of the same call re-lists them. The hook path parks through
        // the `ConnectionSet`.
        if let Some(instance) = instance
            && Some(instance.discovery_epoch.load(Ordering::SeqCst)) == epoch_before
        {
            self.discover_and_install_roots(&instance, cancel).await?;
        }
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
        // Reject unsupported restrictions before delegating display_name /
        // user_metadata to the ConnectionSet, so mixed patches cannot partially apply.
        if patch.access_mode.is_some() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                format!(
                    "the {} backend does not support updating 'access_mode'",
                    config::KIND
                ),
            ));
        }
        if patch.visible.is_some() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                format!(
                    "the {} backend does not support updating 'visible'",
                    config::KIND
                ),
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
#[path = "discover_once_tests.rs"]
mod discover_once_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;

    pub(super) fn test_layer() -> Arc<OmniverseStorageLayer> {
        let descriptor = OmniverseStorageFactory.descriptor();
        let (root_change_tx, _) = broadcast::channel(16);
        Arc::new_cyclic(|weak| OmniverseStorageLayer {
            name: "svc".to_string(),
            descriptor,
            product_identity: Default::default(),
            connection_set: Arc::new(ConnectionSet::with_defaults()),
            instances: RwLock::new(Vec::new()),
            route_table: RwLock::new(RouteTable::empty()),
            root_change_tx,
            cancel: CancellationToken::new(),
            weak_self: weak.clone(),
        })
    }

    /// Registration validates through network RPCs, so this test uses an
    /// unregistered id. Restricted patches return Unsupported while a supported
    /// patch returns NotFound, proving rejection precedes lookup or mutation.
    #[tokio::test]
    async fn attribute_patch_restriction_fields_fail_closed() {
        let layer = test_layer();
        let key = ConnectionKey {
            target: "svc".into(),
            id: ConnectionId("unregistered".into()),
        };
        for (field, patch) in [
            (
                "access_mode",
                AttributePatch {
                    display_name: Some("renamed".into()),
                    access_mode: Some("read-only".into()),
                    ..AttributePatch::default()
                },
            ),
            (
                "visible",
                AttributePatch {
                    display_name: Some("renamed".into()),
                    visible: Some(false),
                    ..AttributePatch::default()
                },
            ),
        ] {
            let err = layer
                .update_connection_attributes(
                    Request::new(UpdateConnectionAttributesRequest {
                        key: key.clone(),
                        patch,
                    }),
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::Unsupported);
            assert_eq!(
                err.message(),
                format!(
                    "the {} backend does not support updating '{field}'",
                    config::KIND
                )
            );
        }

        let err = layer
            .update_connection_attributes(
                Request::new(UpdateConnectionAttributesRequest {
                    key,
                    patch: AttributePatch {
                        display_name: Some("renamed".into()),
                        ..AttributePatch::default()
                    },
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotFound);
    }

    /// A backend whose transport points at an unconnectable endpoint. The
    /// routing/introspection paths under test never dispatch an RPC.
    fn detached_backend() -> Arc<OmniverseStorageBackend> {
        use tonic::transport::{Channel, Endpoint};
        let endpoint = Endpoint::try_from("http://[::1]:1").unwrap();
        let channel = Channel::balance_list(std::iter::once(endpoint));
        let transport =
            OmniverseStorageTransport::with_channel(channel, DiscoveryState::new("default"));
        Arc::new(OmniverseStorageBackend::new(
            "http://test".into(),
            Capabilities::empty(),
            transport,
        ))
    }

    #[test]
    fn watch_open_expected_exit_codes_are_classified() {
        let token = CancellationToken::new();
        let unavailable = crate::convert::map_status(tonic::Status::unavailable("unavailable"));
        assert!(watch_open_exit_is_expected(ErrorCode::Unsupported, &token));
        assert!(!watch_open_exit_is_expected(ErrorCode::Cancelled, &token));
        assert!(!watch_open_exit_is_expected(ErrorCode::Internal, &token));
        assert_eq!(unavailable.code(), ErrorCode::Transient);
        assert!(!watch_open_exit_is_expected(unavailable.code(), &token));
        assert!(!watch_open_exit_is_expected(ErrorCode::NotFound, &token));

        token.cancel();
        assert!(watch_open_exit_is_expected(ErrorCode::Cancelled, &token));
    }

    #[tokio::test]
    async fn watch_open_with_pre_cancelled_token_is_expected() {
        let backend = detached_backend();
        let token = CancellationToken::new();
        token.cancel();

        let error = match backend.watch_address_roots(Some(token.clone())).await {
            Ok(_) => panic!("pre-cancelled watch open must fail"),
            Err(error) => error,
        };

        assert_eq!(error.code(), ErrorCode::Cancelled);
        assert!(watch_open_exit_is_expected(error.code(), &token));
    }

    /// Routine refreshes preserve snapshots; explicit credential replacements
    /// and opaque direct bearer swaps invalidate them before discovery completes.
    #[tokio::test]
    async fn watcher_snapshot_fences_replacements_but_allows_discovery_refreshes() {
        use ovstorage_plugin::connection::ConnectionAuthDriver;

        for (direct, replacing) in [(false, false), (true, false), (false, true)] {
            let layer = test_layer();
            let backend = if direct {
                Arc::new(OmniverseStorageBackend::new(
                    "grpc://127.0.0.1:1".into(),
                    Capabilities::empty(),
                    OmniverseStorageTransport::new(
                        config::service_location(&std::collections::HashMap::from([(
                            "address".into(),
                            ovstorage_plugin::ConfigValue::String("grpc://127.0.0.1:1".into()),
                        )]))
                        .unwrap(),
                        DiscoveryState::new("default"),
                        None,
                    )
                    .unwrap(),
                ))
            } else {
                detached_backend()
            };
            let instance = seed_rootless_with(&layer, "bearer-race", backend);
            // Only snapshots captured after a layer discovery may publish.
            instance.discovery_epoch.store(1, Ordering::SeqCst);
            let epoch = instance.discovery_epoch.load(Ordering::SeqCst);
            let transport = instance.backend.transport();
            let state = transport.auth_state();
            state.install_tokens("old-bearer".into(), None, None).await;
            let generation = transport.address_space_generation();
            if replacing {
                let driver = OmniverseStorageDriver::new(
                    Some("https://discovery.example".into()),
                    state.clone(),
                    transport.clone(),
                    reqwest::Client::new(),
                    "",
                    false,
                )
                .unwrap();
                assert!(
                    driver
                        .activate_replacing(
                            &ovstorage_plugin::oauth_secret_store::oauth_bundle(
                                "new-bearer",
                                None,
                                None
                            ),
                            generation.identity,
                        )
                        .await
                        .unwrap()
                );
                assert_ne!(state.identity_generation(), generation.identity);
            } else {
                state.install_tokens("new-bearer".into(), None, None).await;
                assert_eq!(state.identity_generation(), generation.identity);
            }
            let root = AddressRoot {
                address: Url::parse("https://storage.example/").unwrap(),
                case_insensitive: false,
                display_name: None,
                backend_kind: config::KIND.into(),
                connection_id: Some(instance.connection_id.clone()),
                capabilities: Capabilities::empty(),
                source: RouteSource::ConnectionContributed {
                    connection_id: instance.connection_id.clone(),
                },
                visibility: AddressVisibility::Hidden,
                user_metadata: UserMetadata::new(),
                services: Vec::new(),
                services_refreshed_at_unix_nanos: 0,
            };
            layer.apply_backend_roots_change(
                &instance,
                &instance.connection_id,
                generation,
                epoch,
                AddressRootsChange::Snapshot(vec![root]),
            );
            assert_eq!(instance.roots.read().is_empty(), direct || replacing);
            assert_eq!(layer.current_roots().is_empty(), direct || replacing);
        }
    }

    /// Push a routing instance serving `root`, and rebuild the route table.
    /// (Routing state only; connection identity is exercised separately since
    /// it requires the network-backed `ConnectionSet::add_connection`.)
    fn seed(layer: &Arc<OmniverseStorageLayer>, root: &str, backend_id: &str) {
        let root_url = Url::parse(root).unwrap();
        let connection_id = ConnectionId(backend_id.into());
        let info = layer.root_info(
            root_url,
            AddressVisibility::Visible,
            &connection_id,
            &ConnectionSource::Static {
                layer: ConfigLayer::Programmatic,
            },
            Capabilities::empty(),
            &RootServices::default(),
        );
        let instance = Arc::new(OmniverseStorageInstance {
            connection_id,
            source: ConnectionSource::Static {
                layer: ConfigLayer::Programmatic,
            },
            backend_id: BackendId(backend_id.into()),
            backend: detached_backend(),
            roots: RwLock::new(vec![info]),
            discovery_epoch: AtomicU64::new(1),
            // The roots belong to the identity the detached backend holds now.
            roots_identity_gen: AtomicU64::new(0),
            discovery_lock: tokio::sync::Mutex::new(()),
            cancel: layer.cancel.child_token(),
        });
        layer.instances.write().push(instance);
        layer.rebuild_routes();
    }

    /// Roots the dynamic-roots watcher applies, by `Snapshot` and by
    /// `Added`, carry the services the connection's discovery published.
    #[tokio::test]
    async fn roots_from_the_watcher_carry_the_discovered_services() {
        use crate::discovery::{ServiceEndpoint, ServicesDocument};
        const LIVE: &str = "nvidia.omniverse.live.v1alpha.LiveService";

        let layer = test_layer();
        seed_rootless(&layer, "watched");
        let instance = layer.instances.read()[0].clone();
        // A watcher publishes only once a layer discovery has completed.
        instance.discovery_epoch.store(1, Ordering::SeqCst);
        instance
            .backend
            .transport()
            .install_discovered(ServicesDocument {
                schema_version: 2,
                endpoints: vec![ServiceEndpoint {
                    name: "live-edit-service".into(),
                    grpc: "grpcs://live.example:443".into(),
                    grpc_services: vec![LIVE.into()],
                    ..ServiceEndpoint::default()
                }],
                fetched_at_unix_nanos: 42,
            });
        let expected = instance.backend.transport().root_services();
        assert_eq!(expected.entries.len(), 1);
        assert_eq!(expected.entries[0].kind, LIVE);

        // The watcher's roots carry no services of their own: the layer
        // stamps the connection's.
        let address_root = |root: &str| AddressRoot {
            address: Url::parse(root).unwrap(),
            case_insensitive: false,
            display_name: None,
            backend_kind: config::KIND.into(),
            connection_id: Some(instance.connection_id.clone()),
            capabilities: Capabilities::empty(),
            source: RouteSource::ConnectionContributed {
                connection_id: instance.connection_id.clone(),
            },
            visibility: AddressVisibility::Hidden,
            user_metadata: UserMetadata::new(),
            services: Vec::new(),
            services_refreshed_at_unix_nanos: 0,
        };
        let epoch = instance.discovery_epoch.load(Ordering::SeqCst);
        let connection_id = instance.connection_id.clone();
        layer.apply_backend_roots_change(
            &instance,
            &connection_id,
            instance.backend.transport().address_space_generation(),
            epoch,
            AddressRootsChange::Snapshot(vec![address_root("omniverse://host/a/")]),
        );
        layer.apply_backend_roots_change(
            &instance,
            &connection_id,
            instance.backend.transport().address_space_generation(),
            epoch,
            AddressRootsChange::Added(vec![address_root("omniverse://host/b/")]),
        );

        let roots = instance.roots.read();
        let published: Vec<&str> = roots.iter().map(|info| info.root.as_str()).collect();
        assert_eq!(published, ["omniverse://host/a/", "omniverse://host/b/"]);
        for info in roots.iter() {
            assert_eq!(info.visibility, AddressVisibility::Hidden);
            assert!(!info.visible);
            assert_eq!(info.services, expected.entries, "{}", info.root);
            assert_eq!(info.services_refreshed_at_unix_nanos, 42, "{}", info.root);
        }
    }

    /// Push a routing instance for `backend_id` that serves NO root yet — the
    /// shape of a connection that parked `AwaitingAuth` at bring-up.
    fn seed_rootless(layer: &Arc<OmniverseStorageLayer>, backend_id: &str) {
        let instance = Arc::new(OmniverseStorageInstance {
            connection_id: ConnectionId(backend_id.into()),
            source: ConnectionSource::Runtime { persisted: false },
            backend_id: BackendId(backend_id.into()),
            backend: detached_backend(),
            roots: RwLock::new(Vec::new()),
            discovery_epoch: AtomicU64::new(0),
            roots_identity_gen: AtomicU64::new(0),
            discovery_lock: tokio::sync::Mutex::new(()),
            cancel: layer.cancel.child_token(),
        });
        layer.instances.write().push(instance);
        layer.rebuild_routes();
    }

    /// The connection view the `ConnectionSet` hands the hook: `id` with
    /// exactly `addresses` advertised.
    pub(super) fn authenticated_view(id: &str, addresses: Vec<Url>) -> Connection {
        Connection {
            id: ConnectionId(id.into()),
            backend_kind: config::KIND.into(),
            display_name: id.into(),
            source: ConnectionSource::Runtime { persisted: false },
            capabilities: Capabilities::empty(),
            current_addresses: addresses,
            auth_state: ConnectionAuthState::Authenticated {
                last_authenticated_at: SystemTime::now(),
                expires_at: None,
            },
            last_probed: None,
            user_metadata: UserMetadata::new(),
            owning_target: Some("svc".into()),
            access_mode: None,
            visible: None,
            realm: None,
        }
    }

    /// Bring-up: `add_connection_deferred` runs the hook before the routing
    /// instance exists, and that path owns its own discovery + rollback.
    #[tokio::test]
    async fn authenticated_hook_is_a_noop_before_the_instance_is_registered() {
        let layer = test_layer();
        layer
            .on_connection_authenticated(&authenticated_view("absent", Vec::new()), None)
            .await
            .expect("no instance to populate is not a failure");
        assert!(layer.current_roots().is_empty());
    }

    /// A connection that already routes keeps its roots across a same-identity
    /// refresh. The detached backend refuses every RPC, so an `Ok` here proves
    /// no discovery was attempted.
    #[tokio::test]
    async fn authenticated_hook_leaves_a_routing_connection_alone() {
        let layer = test_layer();
        seed(&layer, "omniverse://host/team/", "routing");
        let root = Url::parse("omniverse://host/team/").unwrap();
        let instance = layer
            .instance_for_id(&ConnectionId("routing".into()))
            .unwrap();
        // A refresh-shaped install: same identity, so `identity_gen` stays.
        let state = instance.backend.transport().auth_state();
        let gen_before = state.identity_generation();
        assert!(
            state
                .install_tokens_if_identity_unchanged(
                    "refreshed-access".into(),
                    None,
                    None,
                    gen_before,
                )
                .await
        );
        assert_eq!(state.identity_generation(), gen_before);
        layer
            .on_connection_authenticated(&authenticated_view("routing", vec![root.clone()]), None)
            .await
            .expect("an already-routing connection needs no discovery on a same-identity refresh");
        let roots = layer.current_roots();
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].root, root);
        assert_eq!(instance.discovery_epoch.load(Ordering::SeqCst), 1);
    }

    /// An interactive sign-in replaces the credentials (bumping the identity
    /// generation), so a connection that already routes is discovered AGAIN:
    /// the roots belong to the account that asked. The detached backend
    /// refuses the RPC, which is how the attempt is observed; because the
    /// previous roots belong to another account and the transport now signs
    /// with the new one, they are withdrawn rather than kept.
    #[tokio::test]
    async fn authenticated_hook_discovers_again_when_the_identity_changed() {
        let layer = test_layer();
        seed(&layer, "omniverse://host/team/", "re-signed");
        let root = Url::parse("omniverse://host/team/").unwrap();
        let instance = layer
            .instance_for_id(&ConnectionId("re-signed".into()))
            .unwrap();
        // The install an interactive sign-in performs.
        let state = instance.backend.transport().auth_state();
        let gen_before = state.identity_generation();
        state
            .replace_tokens("other-account-access".into(), Some("other-rt".into()), None)
            .await;
        assert_ne!(state.identity_generation(), gen_before);

        let error = layer
            .on_connection_authenticated(&authenticated_view("re-signed", vec![root.clone()]), None)
            .await
            .expect_err("a changed identity re-discovers, and the detached backend refuses");
        assert_ne!(error.code(), ErrorCode::NoRoute, "{error}");
        assert!(
            instance.roots.read().is_empty(),
            "the previous account's roots are withdrawn"
        );
        assert_eq!(instance.discovery_epoch.load(Ordering::SeqCst), 1);
        assert!(layer.current_roots().is_empty());
        let miss = layer
            .route_instance(&root)
            .err()
            .expect("the withdrawn root no longer routes");
        assert_eq!(miss.code(), ErrorCode::NoRoute);
    }

    /// A connection with no advertised addresses has its roots discovered, and
    /// a failed discovery fails the transition while leaving the routing view
    /// untouched (no half-published route table).
    #[tokio::test]
    async fn authenticated_hook_discovers_roots_for_a_connection_with_no_addresses() {
        let layer = test_layer();
        seed_rootless(&layer, "parked");
        let error = layer
            .on_connection_authenticated(&authenticated_view("parked", Vec::new()), None)
            .await
            .expect_err("the detached backend refuses the discovery RPC");
        assert_ne!(
            error.code(),
            ErrorCode::NoRoute,
            "the failure is the discovery's, not a routing miss: {error}"
        );
        let instance = layer
            .instance_for_id(&ConnectionId("parked".into()))
            .unwrap();
        assert!(instance.roots.read().is_empty());
        assert_eq!(instance.discovery_epoch.load(Ordering::SeqCst), 0);
        let (snapshot, _) = layer
            .list_address_roots(&ovstorage_plugin::Extensions::new(), None)
            .await
            .unwrap();
        assert!(snapshot.roots.is_empty());
    }

    /// An in-process `CapabilitiesService` whose FIRST `ListTopLevelAddresses`
    /// call blocks until released, so a test can hold one discovery in flight
    /// while something else happens to the connection. Call `n` answers the
    /// `n`-th root of `roots`, so a test can tell which discovery installed;
    /// an empty string produces an empty listing.
    struct GatedRootsState {
        calls: usize,
        gate_first_call: Option<Arc<tokio::sync::Notify>>,
        roots: Vec<&'static str>,
    }

    #[derive(Clone)]
    struct GatedRoots {
        state: Arc<std::sync::Mutex<GatedRootsState>>,
    }

    use ovstorage_services_protos::nvidia::omniverse::storage::capabilities::v1alpha as cap;

    #[tonic::async_trait]
    impl cap::capabilities_service_server::CapabilitiesService for GatedRoots {
        async fn list_top_level_addresses(
            &self,
            _req: tonic::Request<cap::ListTopLevelAddressesRequest>,
        ) -> std::result::Result<tonic::Response<cap::ListTopLevelAddressesResponse>, tonic::Status>
        {
            let (gate, root) = {
                let mut st = self.state.lock().unwrap();
                st.calls += 1;
                let root = st.roots[(st.calls - 1).min(st.roots.len() - 1)];
                (st.gate_first_call.take(), root)
            };
            if let Some(gate) = gate {
                gate.notified().await;
            }
            Ok(tonic::Response::new(cap::ListTopLevelAddressesResponse {
                items: if root.is_empty() {
                    Vec::new()
                } else {
                    vec![cap::TopLevelAddressEntry {
                        top_level_address: root.into(),
                    }]
                },
            }))
        }

        async fn list_routes(
            &self,
            _req: tonic::Request<cap::ListRoutesRequest>,
        ) -> std::result::Result<tonic::Response<cap::ListRoutesResponse>, tonic::Status> {
            Ok(tonic::Response::new(cap::ListRoutesResponse::default()))
        }

        async fn list_services(
            &self,
            _req: tonic::Request<cap::ListServicesRequest>,
        ) -> std::result::Result<tonic::Response<cap::ListServicesResponse>, tonic::Status>
        {
            Ok(tonic::Response::new(cap::ListServicesResponse::default()))
        }
    }

    /// Serve [`GatedRoots`] over an in-memory duplex stream and return a backend
    /// dialing it, the first-call gate, and the service's observation state.
    async fn gated_backend(
        roots: Vec<&'static str>,
    ) -> (
        Arc<OmniverseStorageBackend>,
        Arc<tokio::sync::Notify>,
        Arc<std::sync::Mutex<GatedRootsState>>,
    ) {
        let gate = Arc::new(tokio::sync::Notify::new());
        let state = Arc::new(std::sync::Mutex::new(GatedRootsState {
            calls: 0,
            gate_first_call: Some(gate.clone()),
            roots,
        }));
        let service = GatedRoots {
            state: state.clone(),
        };
        let (client, server) = tokio::io::duplex(64 * 1024);
        let mut server_io = Some(server);
        tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(
                    cap::capabilities_service_server::CapabilitiesServiceServer::new(service),
                )
                .serve_with_incoming(tokio_stream::once(Ok::<_, std::io::Error>(
                    server_io.take().unwrap(),
                )))
                .await
                .ok();
        });
        let mut client_io = Some(client);
        let channel = tonic::transport::Endpoint::try_from("http://[::]:50051")
            .unwrap()
            .connect_with_connector(tower::service_fn(move |_| {
                let io = client_io.take().expect("connector called twice");
                async move { Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(io)) }
            }))
            .await
            .expect("duplex connect");
        let transport =
            OmniverseStorageTransport::with_channel(channel, DiscoveryState::new("default"));
        let backend = Arc::new(OmniverseStorageBackend::new(
            "http://gated".into(),
            Capabilities::empty(),
            transport,
        ));
        (backend, gate, state)
    }

    /// Push a rootless routing instance served by `backend` and return it.
    fn seed_rootless_with(
        layer: &Arc<OmniverseStorageLayer>,
        backend_id: &str,
        backend: Arc<OmniverseStorageBackend>,
    ) -> Arc<OmniverseStorageInstance> {
        let instance = Arc::new(OmniverseStorageInstance {
            connection_id: ConnectionId(backend_id.into()),
            source: ConnectionSource::Runtime { persisted: false },
            backend_id: BackendId(backend_id.into()),
            backend,
            roots: RwLock::new(Vec::new()),
            discovery_epoch: AtomicU64::new(0),
            roots_identity_gen: AtomicU64::new(0),
            discovery_lock: tokio::sync::Mutex::new(()),
            cancel: layer.cancel.child_token(),
        });
        layer.instances.write().push(instance.clone());
        layer.rebuild_routes();
        instance
    }

    /// Wait, bounded, until the gated service has seen `n` discovery calls.
    async fn wait_for_calls(state: &Arc<std::sync::Mutex<GatedRootsState>>, n: usize) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while state.lock().unwrap().calls < n {
            assert!(
                std::time::Instant::now() < deadline,
                "the gated service never saw {n} discovery call(s)"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// A discovery whose identity is replaced while its round trip is in
    /// flight fails and installs nothing: another transition's discovery is
    /// not proof that roots are ready for this caller. The next discovery, run
    /// under the new identity, installs that identity's roots.
    #[tokio::test]
    async fn a_discovery_superseded_by_a_newer_identity_installs_nothing() {
        let layer = test_layer();
        let (backend, gate, state) =
            gated_backend(vec!["omniverse://host/first/", "omniverse://host/second/"]).await;
        let instance = seed_rootless_with(&layer, "raced", backend);
        // The hook's rootless view can lag roots already installed on the instance.
        instance.roots.write().push(layer.root_info(
            Url::parse("omniverse://host/previous/").unwrap(),
            AddressVisibility::Visible,
            &instance.connection_id,
            &instance.source,
            Capabilities::empty(),
            &RootServices::default(),
        ));
        layer.rebuild_routes();

        let in_flight = {
            let (layer, instance) = (layer.clone(), instance.clone());
            tokio::spawn(async move {
                layer
                    .on_connection_authenticated(
                        &authenticated_view(&instance.connection_id.0, Vec::new()),
                        None,
                    )
                    .await
            })
        };
        wait_for_calls(&state, 1).await;
        // A sign-in as another account lands while the first discovery waits
        // on the server.
        let auth_state = instance.backend.transport().auth_state();
        let gen_before = auth_state.identity_generation();
        auth_state
            .replace_tokens("second-account".into(), None, None)
            .await;
        let gen_after = auth_state.identity_generation();
        assert_ne!(gen_after, gen_before);
        gate.notify_one();

        let error = in_flight
            .await
            .unwrap()
            .expect_err("a superseded discovery cannot report readiness");
        assert_eq!(error.code(), ErrorCode::Transient);
        assert!(
            instance.roots.read().is_empty(),
            "the superseded identity's roots must not be installed"
        );
        assert_eq!(instance.discovery_epoch.load(Ordering::SeqCst), 0);
        assert_eq!(
            instance.roots_identity_gen.load(Ordering::SeqCst),
            gen_before,
            "the recorded identity must not move"
        );
        assert!(layer.current_roots().is_empty());

        layer
            .discover_and_install_roots(&instance, None)
            .await
            .expect("the new identity's discovery installs");
        assert_eq!(state.lock().unwrap().calls, 2);
        let roots = layer.current_roots();
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].root.as_str(), "omniverse://host/second/");
        assert_eq!(
            instance.roots_identity_gen.load(Ordering::SeqCst),
            gen_after
        );
        assert_eq!(instance.discovery_epoch.load(Ordering::SeqCst), 1);
    }

    /// A connection that parked at bring-up has completed no discovery, and
    /// the watcher spawned for it captured that epoch. Whatever the server
    /// answers that watcher once a bearer lets it list is not the
    /// connection's first publication: a parked connection advertises nothing
    /// until a layer discovery completes. Once one has, a watcher spawned at
    /// that epoch publishes as before.
    ///
    /// Mutation control, run: dropping the epoch-zero refusal from
    /// `apply_backend_roots_change` reddens this test at its first assertion
    /// on the instance's roots.
    #[tokio::test]
    async fn a_watcher_spawned_before_the_first_discovery_publishes_nothing() {
        let layer = test_layer();
        let (backend, gate, calls) = gated_backend(vec![
            "omniverse://host/early/",
            "omniverse://host/first/",
            "omniverse://host/second/",
        ])
        .await;
        let instance = seed_rootless_with(&layer, "parked-watcher", backend);
        assert_eq!(instance.discovery_epoch.load(Ordering::SeqCst), 0);
        // A sign-in supplies a bearer; the watcher lists under it at epoch zero.
        instance
            .backend
            .transport()
            .auth_state()
            .replace_tokens("accepted-later".into(), None, None)
            .await;
        let early = Url::parse("omniverse://host/early/").unwrap();

        let watcher = spawn_root_watcher(
            Arc::downgrade(&layer),
            Arc::downgrade(&instance),
            instance.backend.clone(),
            instance.connection_id.clone(),
            instance.cancel.clone(),
        );
        wait_for_calls(&calls, 1).await;
        gate.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(5), watcher)
            .await
            .expect("the released one-shot watcher finishes")
            .unwrap();
        assert_eq!(calls.lock().unwrap().calls, 1, "the watcher listed once");
        assert!(
            instance.roots.read().is_empty(),
            "a snapshot captured before any discovery is not the first publication"
        );
        assert!(layer.current_roots().is_empty());
        assert_eq!(
            layer.route_instance(&early).err().unwrap().code(),
            ErrorCode::NoRoute
        );
        assert_eq!(instance.discovery_epoch.load(Ordering::SeqCst), 0);

        // The first publication is a layer discovery; a watcher spawned after
        // it publishes at that epoch.
        layer
            .discover_and_install_roots(&instance, None)
            .await
            .expect("the first discovery installs");
        assert_eq!(
            layer.current_roots()[0].root.as_str(),
            "omniverse://host/first/"
        );
        assert_eq!(instance.discovery_epoch.load(Ordering::SeqCst), 1);
        let watcher = spawn_root_watcher(
            Arc::downgrade(&layer),
            Arc::downgrade(&instance),
            instance.backend.clone(),
            instance.connection_id.clone(),
            instance.cancel.clone(),
        );
        tokio::time::timeout(std::time::Duration::from_secs(5), watcher)
            .await
            .expect("the one-shot watcher finishes")
            .unwrap();
        assert_eq!(calls.lock().unwrap().calls, 3);
        assert_eq!(
            layer.current_roots()[0].root.as_str(),
            "omniverse://host/second/"
        );
    }

    /// A delayed watcher cannot overwrite a completed discovery, or restore
    /// roots withdrawn after the replacement account's discovery failed.
    #[tokio::test]
    async fn a_stale_watcher_cannot_overwrite_newer_roots() {
        for (replace_identity, no_roots) in [(true, false), (true, true), (false, false)] {
            let layer = test_layer();
            let next = if no_roots {
                ""
            } else {
                "omniverse://host/second/"
            };
            let (backend, gate, calls) = gated_backend(vec!["omniverse://host/first/", next]).await;
            let instance = seed_rootless_with(&layer, "watcher-race", backend);
            let state = instance.backend.transport().auth_state();
            state
                .replace_tokens("first-account".into(), None, None)
                .await;
            let first_root = Url::parse("omniverse://host/first/").unwrap();
            layer
                .install_discovered_roots(
                    &instance,
                    state.identity_generation(),
                    vec![layer.root_info(
                        first_root.clone(),
                        AddressVisibility::Visible,
                        &instance.connection_id,
                        &instance.source,
                        Capabilities::empty(),
                        &RootServices::default(),
                    )],
                )
                .unwrap();
            let watcher = spawn_root_watcher(
                Arc::downgrade(&layer),
                Arc::downgrade(&instance),
                instance.backend.clone(),
                instance.connection_id.clone(),
                instance.cancel.clone(),
            );
            wait_for_calls(&calls, 1).await;
            let result = if replace_identity {
                state
                    .replace_tokens("second-account".into(), None, None)
                    .await;
                layer
                    .on_connection_authenticated(
                        &authenticated_view("watcher-race", vec![first_root.clone()]),
                        None,
                    )
                    .await
            } else {
                layer.discover_and_install_roots(&instance, None).await
            };
            if no_roots {
                assert_eq!(result.unwrap_err().code(), ErrorCode::NotConfigured);
                assert!(layer.current_roots().is_empty());
            } else {
                result.unwrap();
                assert_eq!(layer.current_roots()[0].root.as_str(), next);
            }
            let epoch = instance.discovery_epoch.load(Ordering::SeqCst);
            let identity_gen = instance.roots_identity_gen.load(Ordering::SeqCst);
            gate.notify_one();
            tokio::time::timeout(std::time::Duration::from_secs(5), watcher)
                .await
                .expect("the released one-shot watcher finishes")
                .unwrap();
            assert_eq!(instance.discovery_epoch.load(Ordering::SeqCst), epoch);
            assert_eq!(
                instance.roots_identity_gen.load(Ordering::SeqCst),
                identity_gen
            );
            assert_eq!(
                layer.route_instance(&first_root).err().unwrap().code(),
                ErrorCode::NoRoute
            );
            if no_roots {
                assert!(instance.roots.read().is_empty());
                assert!(layer.current_roots().is_empty());
            } else {
                assert_eq!(layer.current_roots()[0].root.as_str(), next);
            }
        }
    }

    /// Two discoveries for one instance never interleave: the second does not
    /// reach the server until the first has installed, so the later one's
    /// roots are the ones left published.
    #[tokio::test]
    async fn concurrent_discoveries_for_one_instance_are_serialized() {
        let layer = test_layer();
        let (backend, gate, state) =
            gated_backend(vec!["omniverse://host/first/", "omniverse://host/second/"]).await;
        let instance = seed_rootless_with(&layer, "serialized", backend);

        let first = {
            let (layer, instance) = (layer.clone(), instance.clone());
            tokio::spawn(async move { layer.discover_and_install_roots(&instance, None).await })
        };
        wait_for_calls(&state, 1).await;
        let second = {
            let (layer, instance) = (layer.clone(), instance.clone());
            tokio::spawn(async move { layer.discover_and_install_roots(&instance, None).await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(
            state.lock().unwrap().calls,
            1,
            "the second discovery must wait for the first, not run beside it"
        );
        assert!(!second.is_finished());

        gate.notify_one();
        first.await.unwrap().expect("the first discovery installs");
        second
            .await
            .unwrap()
            .expect("the second discovery installs after it");
        assert_eq!(state.lock().unwrap().calls, 2);
        let roots = layer.current_roots();
        assert_eq!(roots.len(), 1);
        assert_eq!(
            roots[0].root.as_str(),
            "omniverse://host/second/",
            "the later discovery's roots are the ones published"
        );
        assert_eq!(instance.discovery_epoch.load(Ordering::SeqCst), 2);
    }

    /// A queued discovery must finish cancellation without waiting for the
    /// first RPC, including the hook's stale-root cleanup on an identity change.
    #[tokio::test]
    async fn queued_discovery_cancellation_does_not_wait_for_the_first_rpc() {
        for through_hook in [false, true] {
            let layer = test_layer();
            let (backend, gate, state) = gated_backend(vec!["omniverse://host/team/"]).await;
            let instance = seed_rootless_with(&layer, "cancelled", backend);
            let root = Url::parse("omniverse://host/team/").unwrap();
            *instance.roots.write() = vec![layer.root_info(
                root.clone(),
                AddressVisibility::Visible,
                &instance.connection_id,
                &instance.source,
                Capabilities::empty(),
                &RootServices::default(),
            )];
            layer.rebuild_routes();
            let first = {
                let (layer, instance) = (layer.clone(), instance.clone());
                tokio::spawn(async move { layer.discover_and_install_roots(&instance, None).await })
            };
            wait_for_calls(&state, 1).await;
            instance
                .backend
                .transport()
                .auth_state()
                .replace_tokens("replacement".into(), None, None)
                .await;

            let cancel = CancellationToken::new();
            let queued = async {
                if through_hook {
                    layer
                        .on_connection_authenticated(
                            &authenticated_view("cancelled", vec![root]),
                            Some(cancel.clone()),
                        )
                        .await
                } else {
                    layer
                        .discover_and_install_roots(&instance, Some(cancel.clone()))
                        .await
                }
            };
            tokio::pin!(queued);
            assert!(futures::poll!(queued.as_mut()).is_pending());
            cancel.cancel();
            let error = tokio::time::timeout(std::time::Duration::from_secs(1), queued)
                .await
                .expect("cancellation must finish while the first RPC is gated")
                .expect_err("the queued discovery is cancelled");
            assert_eq!(error.code(), ErrorCode::Cancelled);
            assert!(!first.is_finished());
            assert_eq!(state.lock().unwrap().calls, 1);
            if through_hook {
                assert!(
                    layer.current_roots().is_empty(),
                    "stale roots are withdrawn"
                );
            }
            gate.notify_one();
            assert_eq!(
                first.await.unwrap().unwrap_err().code(),
                ErrorCode::Transient
            );
        }
    }

    /// Stop publication at the roots write, after the generation comparison,
    /// and attempt a credential replacement on another OS thread. Replacement
    /// must remain blocked until the roots and their generation are published.
    #[tokio::test]
    async fn root_publication_excludes_identity_replacement() {
        let layer = test_layer();
        seed_rootless(&layer, "publishing");
        let instance = layer
            .instance_for_id(&ConnectionId("publishing".into()))
            .unwrap();
        let state = instance.backend.transport().auth_state().clone();
        let generation = state.identity_generation();
        let info = layer.root_info(
            Url::parse("omniverse://host/first/").unwrap(),
            AddressVisibility::Visible,
            &instance.connection_id,
            &instance.source,
            Capabilities::empty(),
            &RootServices::default(),
        );
        let roots_guard = instance.roots.write();
        let publisher = {
            let (layer, instance) = (layer.clone(), instance.clone());
            std::thread::spawn(move || {
                layer.install_discovered_roots(&instance, generation, vec![info])
            })
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while state.publication_lock().try_lock().is_ok() {
            assert!(
                std::time::Instant::now() < deadline,
                "root publication must hold the identity publication lock"
            );
            std::thread::yield_now();
        }
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let replacement = {
            let state = state.clone();
            std::thread::spawn(move || {
                started_tx.send(()).unwrap();
                futures::executor::block_on(state.replace_tokens("replacement".into(), None, None));
                done_tx.send(()).unwrap();
            })
        };
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        assert!(matches!(
            done_rx.recv_timeout(std::time::Duration::from_millis(50)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
        assert_eq!(state.identity_generation(), generation);
        drop(roots_guard);
        publisher
            .join()
            .unwrap()
            .expect("the current identity's roots publish");
        done_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        replacement.join().unwrap();
        assert_ne!(state.identity_generation(), generation);
        assert_eq!(
            instance.roots_identity_gen.load(Ordering::SeqCst),
            generation
        );
        assert_eq!(instance.discovery_epoch.load(Ordering::SeqCst), 1);
        assert_eq!(
            layer.current_roots()[0].root.as_str(),
            "omniverse://host/first/"
        );
    }

    #[test]
    fn descriptor_maps_to_backend_layer_kind() {
        let factory = OmniverseStorageLayerFactory::default();
        let descriptor = BackendFactory::descriptor(&factory);
        assert_eq!(descriptor.kind, config::KIND);
        assert!(matches!(descriptor.layer_type, LayerType::Backend));
        // `supports_runtime_add` → `accepts_connections` on the layer kind.
        assert!(descriptor.accepts_connections);
    }

    #[test]
    fn parked_auth_clause_omits_private_error_and_reason_details() {
        let error = Error::new(
            ErrorCode::AuthRequired,
            "private-last-attempt at https://internal.services.example/api/v1/services",
        );
        let awaiting = ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::Unknown {
                details: "private-auth-reason".into(),
            },
            last_attempt: Some(AuthAttempt {
                at: SystemTime::now(),
                error: Some(error.clone()),
            }),
        };
        assert_eq!(
            parked_auth_clause(&awaiting).as_deref(),
            Some("a connection with no roots is awaiting authentication (unknown)")
        );
        let failed = ConnectionAuthState::AuthFailed {
            error,
            attempts: 123,
        };
        assert_eq!(
            parked_auth_clause(&failed).as_deref(),
            Some("a connection with no roots failed authentication")
        );
        let denied = ConnectionAuthState::AuthFailed {
            error: Error::new(ErrorCode::PermissionDenied, "private-permission-details"),
            attempts: 123,
        };
        assert_eq!(
            parked_auth_clause(&denied).as_deref(),
            Some("a connection with no roots has permission denied")
        );
    }

    #[tokio::test]
    async fn noroute_for_an_unknown_root_keeps_the_plain_message() {
        let layer = test_layer();
        seed(&layer, "omniverse://host/team/", "routing");
        let url = Url::parse("omniverse://other/team/file.usd").unwrap();
        let route_error = layer.route_instance(&url).err().unwrap();
        let root_error = layer
            .root_info_for(&url, &Extensions::new(), None)
            .await
            .unwrap_err();
        for error in [route_error, root_error] {
            assert_eq!(error.code(), ErrorCode::NoRoute);
            assert_eq!(error.message(), "no route matches address");
        }
    }

    #[tokio::test]
    async fn noroute_ignores_a_rootless_instance_the_set_does_not_know() {
        let layer = test_layer();
        seed_rootless(&layer, "parked");
        assert!(
            layer
                .connection_set
                .connection(&ConnectionId("parked".into()))
                .is_none()
        );
        let url = Url::parse("omniverse://host/team/file.usd").unwrap();
        let route_error = layer.route_instance(&url).err().unwrap();
        let root_error = layer
            .root_info_for(&url, &Extensions::new(), None)
            .await
            .unwrap_err();
        for error in [route_error, root_error] {
            assert_eq!(error.code(), ErrorCode::NoRoute);
            assert_eq!(error.message(), "no route matches address");
        }
    }

    #[tokio::test]
    async fn root_info_for_cached_answers_a_served_address_and_declines_a_miss() {
        let layer = test_layer();
        seed(&layer, "omniverse://host/team/", "upstream");
        let cx = Extensions::new();
        let url = Url::parse("omniverse://host/team/file.usd").unwrap();
        let root = layer.root_info_for_cached(&url, &cx).unwrap().unwrap();
        assert_eq!(root, layer.root_info_for(&url, &cx, None).await.unwrap());
        assert_eq!(root.connection_id, Some(ConnectionId("upstream".into())));
        assert_eq!(root.owning_target.as_deref(), Some("svc"));

        let miss = Url::parse("omniverse://host/outside/file.usd").unwrap();
        assert!(layer.root_info_for_cached(&miss, &cx).is_none());

        let _writer = layer.route_table.write();
        assert!(layer.root_info_for_cached(&url, &cx).is_none());
    }

    #[tokio::test]
    async fn empty_layer_routes_nothing() {
        let layer = test_layer();
        let url = Url::parse("omniverse://host/a").unwrap();
        assert_eq!(
            layer
                .root_info_for(&url, &ovstorage_plugin::Extensions::new(), None)
                .await
                .unwrap_err()
                .code(),
            ErrorCode::NoRoute
        );
        let (snapshot, updates) = layer
            .list_address_roots(&ovstorage_plugin::Extensions::new(), None)
            .await
            .unwrap();
        assert!(snapshot.roots.is_empty());
        assert!(updates.is_some(), "layer advertises a root-update stream");
        assert_eq!(
            layer
                .list_kinds(&ovstorage_plugin::Extensions::new())
                .unwrap()
                .len(),
            1
        );
        let stat = layer
            .stat(
                Request::new(StatRequest {
                    address: url,
                    options: StatOptions::default(),
                }),
                None,
            )
            .await;
        assert_eq!(stat.unwrap_err().code(), ErrorCode::NoRoute);
    }

    /// A credential the CALLER spelled does not reach the wire.
    ///
    /// Routing compares scheme, host, port and node path and reads no
    /// userinfo, so `omniverse://alice:password@host/team/file.usd` matches a
    /// connection published as `omniverse://host/team/`. `resolved_address` is
    /// serialized into the gRPC `resource_address` of every RPC this backend
    /// sends, so without the strip this process forwards the caller's
    /// credential to the remote Storage Service.
    ///
    /// The request itself is still honoured — userinfo is not part of what an
    /// address names, so it is dropped rather than refused.
    #[tokio::test]
    async fn a_callers_credential_does_not_reach_the_wire() {
        let layer = test_layer();
        seed(&layer, "omniverse://host/team/", "b");

        let (_, target) = layer
            .target(&Url::parse("omniverse://alice:password@host/team/file.usd").unwrap())
            .expect("routing reads no userinfo, so this matches");
        assert_eq!(
            target.resolved_address.as_str(),
            "omniverse://host/team/file.usd",
            "the caller's credential must not be serialized into the RPC"
        );

        // The honest address is untouched, including its query.
        let (_, honest) = layer
            .target(&Url::parse("omniverse://host/team/file.usd?versionId=7").unwrap())
            .unwrap();
        assert_eq!(
            honest.resolved_address.as_str(),
            "omniverse://host/team/file.usd?versionId=7"
        );
    }

    #[tokio::test]
    async fn longest_prefix_routing_selects_instance() {
        let layer = test_layer();
        seed(&layer, "omniverse://host/team/", "b-shallow");
        seed(&layer, "omniverse://host/team/project/", "b-deep");

        let (_, shallow) = layer
            .target(&Url::parse("omniverse://host/team/file.usd").unwrap())
            .unwrap();
        assert_eq!(shallow.backend_id, BackendId("b-shallow".into()));

        let (_, deep) = layer
            .target(&Url::parse("omniverse://host/team/project/file.usd").unwrap())
            .unwrap();
        assert_eq!(deep.backend_id, BackendId("b-deep".into()));

        let miss = layer
            .route_instance(&Url::parse("s3://other/x").unwrap())
            .err()
            .expect("unmatched address has no route");
        assert_eq!(miss.code(), ErrorCode::NoRoute);

        // Both seeded roots surface through introspection.
        let roots = layer
            .list_address_roots(&ovstorage_plugin::Extensions::new(), None)
            .await
            .unwrap()
            .0
            .roots;
        assert_eq!(roots.len(), 2);
    }
}
