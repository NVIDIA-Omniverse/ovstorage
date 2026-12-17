// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! ABI-v2 `Layer` surface over the test backend.
//!
//! [`TestLayerFactory`] / [`TestLayer`] wrap the same [`TestFactory`] /
//! [`TestBackend`] bodies, sharing one store, recorder, and knob set per
//! root. The layer self-routes across its connections by longest prefix and
//! self-gates optional slots on the connection's capabilities.

use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use async_trait::async_trait;
use futures::channel::mpsc;

use ovstorage_plugin::*;

use crate::config::TestConfig;
use crate::recorder::ObservedCall;
use crate::{BACKEND_KIND, Recorder, TestBackend, TestFactory, TestInstance, token_matches};

fn cancellable_list_items(items: Vec<ObjectInfo>, cancel: Option<CancellationToken>) -> ListStream {
    Box::pin(futures::stream::unfold(
        (items.into_iter(), cancel, false),
        |(mut items, cancel, terminal)| async move {
            if terminal {
                return None;
            }
            if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
                return Some((
                    Err(Error::new(
                        ErrorCode::Cancelled,
                        "test-plugin: list_stream cancelled",
                    )),
                    (items, cancel, true),
                ));
            }
            items.next().map(|item| (Ok(item), (items, cancel, false)))
        },
    ))
}

/// Recovery hint the test layer attaches to its `root_info_for` `NoRoute`
/// error.
///
/// Exported so the cross-`.so` test can assert the exact string arrives at
/// the host: `next_action` has to travel inside the `Error` struct, and a
/// host-side check against a locally-known constant is the only way to tell
/// "the plugin's hint crossed" from "the host invented one".
pub const TEST_LAYER_NO_ROUTE_NEXT_ACTION: &str = "Add a connection whose root prefixes this URL.";

/// `BackendFactory` the `ovstorage_layer_plugin!` macro instantiates.
///
/// Holds the shared per-root instance map (via [`TestFactory`]) so store
/// bytes, counters, and recorders survive Stack rebuilds: the host re-runs
/// `create_backend` while retaining the factory.
pub struct TestLayerFactory {
    shared: Arc<TestFactory>,
}

impl Default for TestLayerFactory {
    fn default() -> Self {
        Self {
            shared: Arc::new(TestFactory::new()),
        }
    }
}

impl TestLayerFactory {
    /// Clone the [`Recorder`] for `root`, or `None` if no connection has
    /// minted an instance for it yet.
    pub fn recorder_for(&self, root: &Url) -> Option<Recorder> {
        self.shared.recorder_for(root)
    }
}

#[async_trait]
impl BackendFactory for TestLayerFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        descriptor_to_layer_kind(&self.shared.descriptor())
    }

    async fn create_backend(
        &self,
        name: &str,
        config: &LayerConfig,
        cancel: Option<CancellationToken>,
    ) -> Result<LayerHandle> {
        let _ = &cancel; // conformance plugin op: no async work to cancel.
        let owned_targets: Vec<String> = match config.get("test_owned_targets") {
            Some(ConfigValue::String(value)) if !value.is_empty() => value
                .split(',')
                .map(|entry| entry.trim().to_string())
                .collect(),
            _ => Vec::new(),
        };
        let attribute_to = match config.get("test_attribute_to") {
            Some(ConfigValue::String(value)) => Some(value.clone()),
            // A leaf attributes its own rows, as every in-tree backend does. A
            // composite that names none reports nothing, which is the
            // unattributable case the host cannot resolve for it.
            _ if owned_targets.is_empty() => Some(name.to_string()),
            _ => None,
        };
        let layer = Arc::new(TestLayer {
            name: name.to_string(),
            shared: self.shared.clone(),
            state: Mutex::new(LayerState::default()),
            owned_targets,
            attribute_to,
        });
        // The host's product identity is stack metadata, not a connection to
        // seed; it comes off the table before the seed check reads it.
        let mut config = config.clone();
        ovstorage_plugin::product_identity::ProductIdentity::take(&mut config)?;
        // Non-empty layer config is a static connection; a host may instead
        // build with empty config and add roots through `add_connection`.
        if !config.is_empty() {
            let request = ConnectionRequest {
                backend_kind: BACKEND_KIND.into(),
                config,
                credentials: SecretBundle::default(),
                persist: false,
                display_name: None,
            };
            layer.install_connection(
                request,
                ConnectionSource::Static {
                    layer: ConfigLayer::Programmatic,
                },
            )?;
        }
        Ok(layer)
    }
}

/// One served root: the connection that contributed it and the shared
/// per-root instance the operational slots dispatch to.
struct RootEntry {
    root: Url,
    instance: Arc<TestInstance>,
    connection_id: ConnectionId,
    source: ConnectionSource,
}

/// Roots, connections, **and the update-stream subscribers**, under one guard.
///
/// The subscriber lists live in here, rather than beside `TestLayer`, so that
/// this struct is the only handle on the senders: the *only* way to reach
/// [`announce_roots`](Self::announce_roots) /
/// [`announce_connection`](Self::announce_connection) is to be holding the
/// `state` guard. An announcement written outside the critical section that
/// commits the change it describes does not compile. Announcing is a capability
/// the commit hands out, which is the property
/// `ovstorage_layer::ordered::Ordered` offers production layers; see
/// [`TestLayer::install_connection`] for why `Ordered` itself does not fit here.
///
/// A runtime assertion at the emission site cannot express this. It is a
/// separate statement, so it certifies "the lock is held at this line" rather
/// than "these sends happen under the lock", and it stays silent for the
/// likeliest regression: extracting an `emit_changes()` helper and calling it
/// after the block leaves the assertion behind.
///
/// The guarantee is against code *motion*, which is the regression shape: the
/// senders are unreachable from `&self`, so an announcement cannot be relocated
/// out of its critical section, and neither `state.` nor `self.state.` compiles
/// from outside one. It does not stop someone deliberately taking a second lock
/// to announce in a fresh critical section — that is a rewrite, not a slip, and
/// no type can prevent it.
#[derive(Default)]
struct LayerState {
    roots: Vec<RootEntry>,
    connections: Vec<Connection>,
    /// Live subscribers to the `list_address_roots` update stream;
    /// registered before the snapshot is read so a root added in that
    /// window arrives on the stream rather than being lost.
    root_subs: Vec<mpsc::UnboundedSender<Result<RootInfoChange>>>,
    /// Live subscribers to the `list_connections` update stream.
    conn_subs: Vec<mpsc::UnboundedSender<Result<ConnectionChange>>>,
}

impl LayerState {
    /// Announce a root change to every live subscriber, dropping those whose
    /// receiver has gone. Reachable only through the `state` guard.
    fn announce_roots(&mut self, change: RootInfoChange) {
        self.root_subs
            .retain(|tx| tx.unbounded_send(Ok(change.clone())).is_ok());
    }

    /// Announce a connection change to every live subscriber. Reachable only
    /// through the `state` guard.
    fn announce_connection(&mut self, change: ConnectionChange) {
        self.conn_subs
            .retain(|tx| tx.unbounded_send(Ok(change.clone())).is_ok());
    }
}

/// ABI-v2 `Layer` over the shared test-backend instances.
pub struct TestLayer {
    name: String,
    shared: Arc<TestFactory>,
    state: Mutex<LayerState>,
    /// The internal connection-owning targets this layer declares, from the
    /// layer config's `test_owned_targets` (a comma-separated list). Empty
    /// takes the trait default of `[name]`.
    ///
    /// Declaring SEVERAL makes this a **composite** — a plugin the host cannot
    /// attribute rows for, because nothing outside it says which of its
    /// internal targets holds a given row. That shape is what lets a test prove
    /// the ABI carries an attributed value: with one owned target the host's
    /// own back-fill supplies the identical string, so a marshalling that
    /// dropped the field would go unnoticed.
    owned_targets: Vec<String>,
    /// The target this layer stamps on the rows it builds, from
    /// `test_attribute_to`. `None` leaves them unattributed, which is what
    /// exercises the host's back-fill.
    attribute_to: Option<String>,
}

impl TestLayer {
    /// The instance `test_management_events_root` names. A root that names no
    /// connected instance is refused rather than logging nowhere, so a test
    /// waiting on the log fails at the call instead of timing out.
    fn management_events_log(&self, root: Option<&Url>) -> Result<Option<Arc<TestInstance>>> {
        let Some(root) = root else {
            return Ok(None);
        };
        self.shared.lookup_instance(root).map(Some).ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "test-plugin: test_management_events_root {} names no connected instance",
                    root.as_str()
                ),
            )
        })
    }

    fn install_connection(
        &self,
        request: ConnectionRequest,
        source: ConnectionSource,
    ) -> Result<Connection> {
        let mut state = self.state.lock().expect("test-layer state");
        self.install_connection_locked(&mut state, request, source)
    }

    fn validate_connection(request: &ConnectionRequest) -> Result<TestConfig> {
        if request.backend_kind != BACKEND_KIND {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "connection backend_kind '{}' does not match layer kind '{BACKEND_KIND}'",
                    request.backend_kind
                ),
            ));
        }
        let cfg = TestConfig::from_request(request)?;
        // Add-time gate BEFORE any state mutation (`shared_instance`
        // replaces the instance cfg, so it counts): a rejected add — in
        // particular a fallback re-add with a bad token — must leave no
        // ghost RootEntry/Connection and notify no subscriber.
        if cfg.reject_bad_token_at_add && !crate::token_matches(&cfg, &request.credentials) {
            return Err(Error::new(
                ErrorCode::AuthRequired,
                "test-plugin: test_reject_bad_token_at_add: connection credentials do not \
                 carry the required 'token'",
            ));
        }
        Ok(cfg)
    }

    fn install_connection_locked(
        &self,
        state: &mut LayerState,
        request: ConnectionRequest,
        source: ConnectionSource,
    ) -> Result<Connection> {
        let cfg = Self::validate_connection(&request)?;
        let display_name = request.display_name;
        let instance = self.shared.shared_instance(cfg.clone());
        // The connection's live bundle — unconditionally overwritten so a
        // re-add cannot inherit a stale bundle from the instance that
        // survives `remove_connection`.
        *instance.credentials.lock().expect("instance credentials") = request.credentials;
        let connection_id = ConnectionId(fresh_id(BACKEND_KIND));
        let capabilities = cfg.capabilities.clone();
        let connection = Connection {
            id: connection_id.clone(),
            backend_kind: BACKEND_KIND.to_string(),
            display_name: display_name.unwrap_or_else(|| "Test backend".to_string()),
            source: source.clone(),
            capabilities,
            current_addresses: vec![cfg.root.clone()],
            auth_state: ConnectionAuthState::Anonymous,
            last_probed: Some(SystemTime::now()),
            user_metadata: UserMetadata::new(),
            owning_target: self.attribute_to.clone(),
            access_mode: None,
            visible: None,
            realm: cfg.realm.clone(),
        };
        let entry = RootEntry {
            root: cfg.root,
            instance,
            connection_id,
            source,
        };
        let root_info = self.root_info(&entry);
        // The mutation and BOTH announcements happen under one guard.
        // Announcing after the guard closes lets a concurrent
        // `remove_connection` commit its own mutation and announce
        // `Removed` in the window, delivering it to a subscriber ahead of
        // this `Added` — an order no host can reconcile. `announce_*` are
        // methods on the guarded state, so they cannot be moved out of this
        // critical section without a compile error. Holding the guard
        // across the sends is safe because these are unbounded channels:
        // `unbounded_send` never blocks.
        //
        // That "announce under the lock, on a non-blocking sender"
        // discipline is what `ovstorage_layer::ordered::Ordered` packages
        // for production layers. It is deliberately not used here:
        // `Ordered` carries exactly one sender and these fixtures announce
        // on two from the same critical section, and its `Emitter` trait is
        // sealed to the tokio channel types, whereas the update streams
        // here are `futures::channel::mpsc` and lossless — migrating would
        // mean bounded-lossy delivery with `Lagged` handling in a
        // conformance harness whose subscribers rely on losslessness.
        // Most-recent cfg wins (matches `shared_instance`): a repeat
        // connection for the same root replaces the prior entry.
        state.roots.retain(|existing| existing.root != entry.root);
        state.roots.push(entry);
        state.connections.push(connection.clone());
        state.announce_roots(RootInfoChange::Added(vec![root_info]));
        state.announce_connection(ConnectionChange::Added(connection.clone()));
        Ok(connection)
    }

    fn root_info(&self, entry: &RootEntry) -> RootInfo {
        // Provenance follows the connection source: static config stays
        // `Static` even though it carries a connection id.
        let route_source = match &entry.source {
            ConnectionSource::Static { layer } => RouteSource::Static { layer: *layer },
            _ => RouteSource::ConnectionContributed {
                connection_id: entry.connection_id.clone(),
            },
        };
        let capabilities = entry
            .instance
            .cfg
            .lock()
            .expect("instance cfg")
            .capabilities
            .clone();
        RootInfo {
            services: Vec::new(),
            services_refreshed_at_unix_nanos: 0,
            reads_in_place: false,
            case_insensitive: false,
            root: entry.root.clone(),
            display_name: None,
            layer_kind: BACKEND_KIND.to_string(),
            connection_id: Some(entry.connection_id.clone()),
            owning_target: None,
            capabilities,
            range_read_strategy: RangeReadStrategy::Native,
            source: route_source,
            visible: true,
            visibility: AddressVisibility::Visible,
            alias_state: None,
            icon: None,
            user_metadata: UserMetadata::new(),
        }
    }

    /// Longest-prefix route for `url`: the backend handle plus the
    /// route's live capabilities (most-recent cfg wins).
    fn route(&self, url: &Url) -> Result<(TestBackend, Capabilities)> {
        let state = self.state.lock().expect("test-layer state");
        let entry = state
            .roots
            .iter()
            .filter(|entry| ovstorage_plugin::address::is_ancestor_or_self(&entry.root, url))
            .max_by_key(|entry| ovstorage_plugin::address::node_rank(&entry.root))
            .ok_or_else(|| {
                // The hint is load-bearing for the cross-`.so` test that
                // pins `next_action` surviving the plugin ABI.
                Error::new(
                    ErrorCode::NoRoute,
                    format!("test-plugin: no route matches {}", url.as_str()),
                )
                .with_next_action(TEST_LAYER_NO_ROUTE_NEXT_ACTION)
            })?;
        let capabilities = entry
            .instance
            .cfg
            .lock()
            .expect("instance cfg")
            .capabilities
            .clone();
        Ok((
            TestBackend {
                instance: entry.instance.clone(),
            },
            capabilities,
        ))
    }

    fn target(&self, url: &Url) -> Result<(TestBackend, ResolvedTarget)> {
        let (backend, _) = self.route(url)?;
        let target = resolved_target(&backend, url);
        Ok((backend, target))
    }

    /// Route and gate the operation on the target root's capability bit.
    fn gated_target(
        &self,
        url: &Url,
        what: &str,
        supported: impl FnOnce(&Capabilities) -> bool,
    ) -> Result<(TestBackend, ResolvedTarget)> {
        let (backend, capabilities) = self.route(url)?;
        if !supported(&capabilities) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                format!("test-plugin: route does not support {what}"),
            ));
        }
        let target = resolved_target(&backend, url);
        Ok((backend, target))
    }

    /// The access token the connection's live bundle carries: an OAuth token
    /// in the `oauth` field, as the production layers keep it.
    fn held_token(&self, connection: &Connection) -> Option<(Vec<u8>, Option<SystemTime>)> {
        let root = connection.current_addresses.first()?;
        let instance = self.shared.lookup_instance(root)?;
        let credentials = instance.credentials.lock().expect("instance credentials");
        match credentials.fields.get("oauth") {
            Some(SecretValue::OAuthToken {
                token, expires_at, ..
            }) if !token.0.is_empty() => Some((token.0.clone(), *expires_at)),
            _ => None,
        }
    }

    fn token_parked(&self, connection: &Connection) -> bool {
        connection
            .current_addresses
            .first()
            .and_then(|root| self.shared.lookup_instance(root))
            .is_some_and(|instance| instance.cfg.lock().expect("instance cfg").token_parked)
    }

    /// Report the token `connection` holds now (none while parked) through
    /// the shared token-change module, which calls the host's
    /// `token_rotated` when it changed.
    fn report_token(&self, connection: &Connection) {
        let token = (!self.token_parked(connection))
            .then(|| self.held_token(connection))
            .flatten();
        ovstorage_plugin::token_events::observe(
            &self.name,
            &connection.id.0,
            connection.realm.as_deref(),
            token
                .as_ref()
                .map(|(bytes, expires_at)| (bytes.as_slice(), *expires_at)),
        );
    }

    fn connection_for_key(&self, key: &ConnectionKey) -> Result<Connection> {
        if key.target != self.name {
            return Err(Error::new(ErrorCode::NotFound, "target layer not found"));
        }
        self.state
            .lock()
            .expect("test-layer state")
            .connections
            .iter()
            .find(|connection| connection.id == key.id)
            .cloned()
            .ok_or_else(|| Error::new(ErrorCode::NotFound, "connection not found"))
    }
}

/// Appends `event` to the instance named by `test_management_events_root`.
fn record_management_event(log: Option<&Arc<TestInstance>>, event: &str) {
    if let Some(log) = log {
        log.management_events
            .lock()
            .expect("management events")
            .push(event.to_owned());
    }
}

/// Sleeps `delay_ms` before a scripted management mutation, failing with
/// `Cancelled` if `cancel` fires first. Zero is a no-op.
async fn cancellable_delay(delay_ms: u64, cancel: Option<&CancellationToken>) -> Result<()> {
    if delay_ms == 0 {
        return Ok(());
    }
    let delay = std::time::Duration::from_millis(delay_ms);
    match cancel {
        Some(token) => tokio::select! {
            biased;
            _ = token.cancelled() => {
                Err(Error::new(ErrorCode::Cancelled, "test-plugin: cancelled by host"))
            }
            _ = tokio::time::sleep(delay) => Ok(()),
        },
        None => {
            tokio::time::sleep(delay).await;
            Ok(())
        }
    }
}

fn resolved_target(backend: &TestBackend, url: &Url) -> ResolvedTarget {
    let root = backend
        .instance
        .cfg
        .lock()
        .expect("instance cfg")
        .root
        .clone();
    ResolvedTarget {
        backend_id: BackendId(format!("test:{root}")),
        resolved_address: url.clone(),
    }
}

#[async_trait]
impl Layer for TestLayer {
    fn name(&self) -> &str {
        &self.name
    }

    fn owned_targets(&self) -> Vec<String> {
        if self.owned_targets.is_empty() {
            vec![self.name.clone()]
        } else {
            self.owned_targets.clone()
        }
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        descriptor_to_layer_kind(&self.shared.descriptor())
    }

    async fn root_info_for(
        &self,
        url: &Url,
        _cx: &Extensions,
        _cancel: Option<CancellationToken>,
    ) -> Result<RootInfo> {
        let state = self.state.lock().expect("test-layer state");
        state
            .roots
            .iter()
            .filter(|entry| ovstorage_plugin::address::is_ancestor_or_self(&entry.root, url))
            .max_by_key(|entry| ovstorage_plugin::address::node_rank(&entry.root))
            .map(|entry| self.root_info(entry))
            .ok_or_else(|| {
                // The hint is load-bearing for the cross-`.so` test that
                // pins `next_action` surviving the plugin ABI.
                Error::new(
                    ErrorCode::NoRoute,
                    format!("test-plugin: no route matches {}", url.as_str()),
                )
                .with_next_action(TEST_LAYER_NO_ROUTE_NEXT_ACTION)
            })
    }

    async fn list_address_roots(
        &self,
        _cx: &Extensions,
        _cancel: Option<CancellationToken>,
    ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
        // Register the subscriber before reading the snapshot so a root added
        // between the two is observed on the stream rather than lost.
        let (tx, rx) = mpsc::unbounded();
        let mut state = self.state.lock().expect("test-layer state");
        state.root_subs.push(tx);
        let stream: RootInfoUpdateStream = Box::pin(rx);
        let mut roots = Vec::with_capacity(state.roots.len());
        for entry in &state.roots {
            let backend = TestBackend {
                instance: entry.instance.clone(),
            };
            // Recorder, counters, and injection knobs are per-root state
            // (roots and instances are 1:1, keyed by root), so recording
            // inside the loop is once per call in each root's OWN log —
            // the count a test polls via one root's `__test_meta` stays 1
            // per host call. An injection knob on any root intentionally
            // fails the whole call, matching every other recorded slot.
            backend.enter_recorded("list_address_roots", Some(ObservedCall::ListAddressRoots))?;
            roots.push(self.root_info(entry));
        }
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
        let (backend, target) = self.target(&request.input.address)?;
        backend.stat(target, request.input.options, cancel).await
    }

    async fn read(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        let (backend, target) = self.target(&request.input.address)?;
        backend.read(target, request.input.options, cancel).await
    }

    async fn write(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        let (backend, caps) = self.route(&request.input.address)?;
        let target = resolved_target(&backend, &request.input.address);
        match request.input.body {
            Body::Bytes(bytes) if caps.supports_write => {
                backend
                    .write(target, bytes, request.input.options, cancel)
                    .await
            }
            // Promote a buffered body to a one-chunk stream so
            // write-stream-only configs still service `Body::Bytes` callers.
            Body::Bytes(bytes) if caps.supports_write_stream => {
                let stream = BodyStream::from_iter(std::iter::once(Ok(bytes)));
                backend
                    .write_stream(target, stream, request.input.options, cancel)
                    .await
            }
            Body::Bytes(_) => Err(Error::new(
                ErrorCode::Unsupported,
                "test-plugin: route does not support write",
            )),
            Body::LocalFile(_) | Body::Stream(_) if !caps.supports_write_stream => Err(Error::new(
                ErrorCode::Unsupported,
                "test-plugin: route does not support write_stream",
            )),
            Body::LocalFile(path) => {
                let stream = body_stream_from_file(&path)?;
                backend
                    .write_stream(target, stream, request.input.options, cancel)
                    .await
            }
            Body::Stream(stream) => {
                backend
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
        let (backend, target) =
            self.gated_target(&request.input.address, "write_redirect", |caps| {
                caps.supports_write_redirect
            })?;
        backend
            .write_redirect(target, request.input.options, cancel)
            .await
    }

    async fn continue_write(
        &self,
        request: Request<ContinueWriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        let (backend, target) = self.gated_target(
            &request.input.address,
            "write_redirect / continue_write",
            |caps| caps.supports_write_redirect,
        )?;
        // The commit stashes metadata that travelled out through the caller
        // inside the continuation, so a host attribution layer's value is taken
        // from the request instead. Read before the input is moved.
        let attested = ovstorage_plugin::attested_modified_by(&request.extensions);
        backend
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
        let (backend, target) = self.gated_target(&request.input.address, "delete", |caps| {
            caps.supports_delete
        })?;
        backend.delete(target, request.input.options, cancel).await
    }

    async fn copy(
        &self,
        request: Request<CopyRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        // Gate on the source route's availability bit, like every other
        // mutating verb — otherwise a read-only route can be mutated through
        // `copy`, contradicting the capabilities it publishes.
        let (source_backend, source) =
            self.gated_target(&request.input.source, "copy", |caps| caps.supports_copy)?;
        let (dest_backend, destination) = self.target(&request.input.destination)?;
        if !Arc::ptr_eq(&source_backend.instance, &dest_backend.instance) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "test-plugin: cross-instance copy is not supported",
            ));
        }
        source_backend
            .copy(source, destination, request.input.options, cancel)
            .await
    }

    async fn rename(
        &self,
        request: Request<RenameRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let (source_backend, source) =
            self.gated_target(&request.input.source, "rename", |caps| caps.supports_rename)?;
        let (dest_backend, destination) = self.target(&request.input.destination)?;
        if !Arc::ptr_eq(&source_backend.instance, &dest_backend.instance) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "test-plugin: cross-instance rename is not supported",
            ));
        }
        source_backend
            .rename(source, destination, request.input.options, cancel)
            .await
    }

    async fn update_metadata(
        &self,
        request: Request<UpdateMetadataRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        let allow_rewrite_emulation = request.input.options.allow_rewrite_emulation;
        let (backend, target) =
            self.gated_target(&request.input.address, "metadata updates", |caps| {
                caps.supports_native_metadata_patch
                    || (allow_rewrite_emulation && caps.supports_metadata_rewrite_emulation)
            })?;
        backend
            .update_metadata(target, request.input.options, cancel)
            .await
    }

    async fn check_access(
        &self,
        request: Request<CheckAccessRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<AccessDecision> {
        let (backend, target) =
            self.gated_target(&request.input.address, "access checks", |caps| {
                caps.supports_access_check
            })?;
        backend
            .check_access(target, request.input.operations, cancel)
            .await
    }

    async fn list_stream(
        &self,
        request: Request<ListRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        let prefix = request.input.prefix;
        let (backend, caps) = self.route(&prefix)?;
        if !caps.supports_list {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "test-plugin: route does not support list",
            ));
        }
        let options = request.input.options;
        let recursive = options.recursive;
        let target = resolved_target(&backend, &prefix);
        let stream_cancel = cancel.clone();
        // The in-memory backend enumerates eagerly; the fold and delivery are
        // incremental so the slot exercises the same pull contract a paging
        // backend does.
        let items = backend.list(target, options, cancel.clone()).await?;
        let stream = cancellable_list_items(items, cancel);
        Ok(cancel_list_stream(
            Box::pin(IncrementalListFold::new(
                stream,
                &prefix,
                caps.has_real_directories,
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
        let (backend, target) =
            self.gated_target(&request.input.address, "version listing", |caps| {
                caps.supports_version_listing
            })?;
        let stream_cancel = cancel.clone();
        let items = backend
            .list_versions(target, request.input.options, cancel.clone())
            .await?;
        Ok(cancel_list_stream(
            cancellable_list_items(items, cancel),
            stream_cancel,
        ))
    }

    async fn get_latest_version(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let (backend, target) =
            self.gated_target(&request.input.address, "version listing", |caps| {
                caps.supports_version_listing
            })?;
        backend.get_latest_version(target, cancel).await
    }

    async fn watch_directory(
        &self,
        request: Request<WatchDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ChangeStream> {
        let (backend, target) =
            self.gated_target(&request.input.prefix, "watch_directory", |caps| {
                caps.supports_watch_directory
            })?;
        let stream = backend
            .watch_directory(target, request.input.options, cancel)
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
        let (backend, target) =
            self.gated_target(&request.input.address, "create_directory", |caps| {
                caps.supports_create_directory
            })?;
        backend
            .create_directory(target, request.input.options, cancel)
            .await
    }

    async fn delete_directory(
        &self,
        request: Request<DeleteDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let (backend, target) =
            self.gated_target(&request.input.address, "delete_directory", |caps| {
                caps.supports_delete_directory
            })?;
        backend
            .delete_directory(target, request.input.options, cancel)
            .await
    }

    async fn probe(
        &self,
        request: Request<LayerConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        let _ = &cancel; // conformance plugin op: no async work to cancel.
        if request.input.target != self.name {
            return Err(Error::new(ErrorCode::NotFound, "target layer not found"));
        }
        // Validate the config and return the would-be connection without
        // installing anything.
        let persist = request.input.connection.persist;
        let display_name = request.input.connection.display_name.clone();
        let cfg = TestConfig::from_request(&request.input.connection)?;
        // Credential-validating probe: the knob rides the
        // probe request itself, so the gate checks the request's own bundle
        // against the request's own `require_token` — before any other
        // probe behavior.
        if cfg.probe_validates_token && !token_matches(&cfg, &request.input.connection.credentials)
        {
            return Err(Error::new(
                ErrorCode::AuthRequired,
                "test-plugin: test_probe_validates_token: probed credentials do not carry \
                 the required 'token'",
            ));
        }
        Ok(Connection {
            id: ConnectionId(fresh_id(BACKEND_KIND)),
            backend_kind: BACKEND_KIND.to_string(),
            display_name: display_name.unwrap_or_else(|| "Test backend".to_string()),
            source: ConnectionSource::Runtime { persisted: persist },
            capabilities: cfg.capabilities.clone(),
            current_addresses: vec![cfg.root],
            auth_state: ConnectionAuthState::Anonymous,
            last_probed: Some(SystemTime::now()),
            user_metadata: UserMetadata::new(),
            owning_target: self.attribute_to.clone(),
            access_mode: None,
            visible: None,
            realm: None,
        })
    }

    async fn add_connection(
        &self,
        request: Request<LayerConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        if request.input.target != self.name {
            return Err(Error::new(ErrorCode::NotFound, "target layer not found"));
        }
        let cfg = TestConfig::from_request(&request.input.connection)?;
        // The new connection's own root has no instance until install, so it
        // is created here (as `install_connection` would) to log into.
        let events = match cfg.management_events_root.as_ref() {
            Some(root) if *root == cfg.root => Some(self.shared.shared_instance(cfg.clone())),
            root => self.management_events_log(root)?,
        };
        record_management_event(events.as_ref(), "add_connection:started");
        if let Err(err) = cancellable_delay(cfg.add_connection_delay_ms, cancel.as_ref()).await {
            record_management_event(events.as_ref(), "add_connection:cancelled");
            return Err(err);
        }
        let persist = request.input.connection.persist;
        let connection = self.install_connection(
            request.input.connection,
            ConnectionSource::Runtime { persisted: persist },
        )?;
        self.report_token(&connection);
        record_management_event(events.as_ref(), "add_connection:committed");
        if let Some(code) = cfg.add_connection_error_code {
            return Err(Error::new(
                code,
                "test-plugin: test_add_connection_error_code: scripted add_connection failure after commit",
            ));
        }
        Ok(connection)
    }

    async fn replace_connection(
        &self,
        request: Request<ReplaceConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        let ReplaceConnectionRequest { key, connection } = request.input;
        self.connection_for_key(&key)?;
        let cfg = Self::validate_connection(&connection)?;
        // Stage a new root's log privately until commit; an existing log is
        // reused without changing the incumbent's config.
        let mut events = match cfg.management_events_root.as_ref() {
            Some(root) if *root == cfg.root => Some(
                self.shared
                    .lookup_instance(root)
                    .unwrap_or_else(|| Arc::new(TestInstance::new(cfg.clone()))),
            ),
            root => self.management_events_log(root)?,
        };
        record_management_event(events.as_ref(), "replace_connection:started");
        if let Err(err) = cancellable_delay(cfg.add_connection_delay_ms, cancel.as_ref()).await {
            record_management_event(events.as_ref(), "replace_connection:cancelled");
            return Err(err);
        }
        let successor = {
            let mut state = self.state.lock().expect("test-layer state");
            // The incumbent may have been removed while the delay was pending.
            let index = state
                .connections
                .iter()
                .position(|connection| connection.id == key.id)
                .ok_or_else(|| Error::new(ErrorCode::NotFound, "connection not found"))?;
            let persist = connection.persist;
            let successor = self.install_connection_locked(
                &mut state,
                connection,
                ConnectionSource::Runtime { persisted: persist },
            )?;
            if let Some(log) = events.as_ref()
                && cfg.management_events_root.as_ref() == Some(&cfg.root)
            {
                let installed = self
                    .shared
                    .lookup_instance(&cfg.root)
                    .expect("installed instance");
                if !Arc::ptr_eq(log, &installed) {
                    installed
                        .management_events
                        .lock()
                        .expect("management events")
                        .extend(std::mem::take(
                            &mut *log.management_events.lock().expect("management events"),
                        ));
                    events = Some(installed);
                }
            }
            state.connections.remove(index);
            let mut removed_roots = Vec::new();
            state.roots.retain(|entry| {
                if entry.connection_id == key.id {
                    removed_roots.push(self.root_info(entry));
                    false
                } else {
                    true
                }
            });
            if !removed_roots.is_empty() {
                state.announce_roots(RootInfoChange::Removed(removed_roots));
            }
            state.announce_connection(ConnectionChange::Removed { id: key.id.clone() });
            successor
        };
        // The successor continues the incumbent's token generation; the
        // incumbent's token is revoked with it.
        ovstorage_plugin::token_events::inherit(
            &key,
            &ConnectionKey {
                target: self.name.clone(),
                id: successor.id.clone(),
            },
        );
        self.report_token(&successor);
        ovstorage_plugin::token_events::observe(&self.name, &key.id.0, None, None);
        record_management_event(events.as_ref(), "replace_connection:committed");
        Ok(successor)
    }

    async fn remove_connection(
        &self,
        key: Request<ConnectionKey>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        if key.input.target != self.name {
            return Err(Error::new(ErrorCode::NotFound, "target layer not found"));
        }
        let root = {
            let state = self.state.lock().expect("test-layer state");
            let connection = state
                .connections
                .iter()
                .find(|connection| connection.id == key.input.id)
                .ok_or_else(|| Error::new(ErrorCode::NotFound, "connection not found"))?;
            connection.current_addresses.first().cloned()
        };
        // A connection with no address has no instance, so no knobs apply.
        let cfg = root
            .and_then(|root| self.shared.lookup_instance(&root))
            .map(|instance| instance.cfg.lock().expect("instance cfg").clone());
        let delay_ms = cfg.as_ref().map_or(0, |cfg| cfg.remove_connection_delay_ms);
        let events = self.management_events_log(
            cfg.as_ref()
                .and_then(|cfg| cfg.management_events_root.as_ref()),
        )?;
        record_management_event(events.as_ref(), "remove_connection:started");
        if let Err(err) = cancellable_delay(delay_ms, cancel.as_ref()).await {
            record_management_event(events.as_ref(), "remove_connection:cancelled");
            return Err(err);
        }
        {
            // Mutation and both announcements under one guard — see
            // `install_connection` for why, and for why `Ordered` is not used.
            // An unknown id is rejected before anything is announced, so no
            // subscriber sees a `Removed` for a connection it never saw
            // `Added`.
            let mut state = self.state.lock().expect("test-layer state");
            let index = state
                .connections
                .iter()
                .position(|connection| connection.id == key.input.id)
                .ok_or_else(|| Error::new(ErrorCode::NotFound, "connection not found"))?;
            state.connections.remove(index);
            let mut removed_roots = Vec::new();
            state.roots.retain(|entry| {
                if entry.connection_id == key.input.id {
                    removed_roots.push(self.root_info(entry));
                    false
                } else {
                    true
                }
            });
            if !removed_roots.is_empty() {
                state.announce_roots(RootInfoChange::Removed(removed_roots));
            }
            state.announce_connection(ConnectionChange::Removed {
                id: key.input.id.clone(),
            });
        }
        ovstorage_plugin::token_events::observe(&self.name, &key.input.id.0, None, None);
        record_management_event(events.as_ref(), "remove_connection:committed");
        if let Some(code) = cfg.and_then(|cfg| cfg.remove_connection_error_code) {
            return Err(Error::new(
                code,
                "test-plugin: test_remove_connection_error_code: scripted remove_connection failure after commit",
            ));
        }
        Ok(())
    }

    async fn list_connections(
        &self,
        _cx: &Extensions,
        _cancel: Option<CancellationToken>,
    ) -> Result<(ConnectionSnapshot, Option<ConnectionUpdateStream>)> {
        // Subscribe before snapshotting for the same at-least-once
        // discipline as `list_address_roots`.
        let (tx, rx) = mpsc::unbounded();
        let mut state = self.state.lock().expect("test-layer state");
        state.conn_subs.push(tx);
        let stream: ConnectionUpdateStream = Box::pin(rx);
        Ok((
            ConnectionSnapshot {
                connections: state.connections.clone(),
                updates: true,
            },
            Some(stream),
        ))
    }

    async fn update_connection_credentials(
        &self,
        request: Request<UpdateConnectionCredentialsRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        let connection = self.connection_for_key(&request.input.key)?;
        self.shared
            .update_credentials(&connection, request.input.credentials, cancel)
            .await?;
        self.report_token(&connection);
        Ok(connection)
    }

    async fn current_access_token(
        &self,
        key: Request<ConnectionKey>,
        _cancel: Option<CancellationToken>,
    ) -> Result<AccessToken> {
        let connection = self.connection_for_key(&key.input)?;
        if self.token_parked(&connection) {
            self.report_token(&connection);
            return Err(Error::new(
                ErrorCode::AuthRequired,
                "test-plugin: test_token_parked: the connection needs sign-in",
            ));
        }
        let Some((token, expires_at)) = self.held_token(&connection) else {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "test-plugin: the connection's credential is not an access token",
            ));
        };
        self.report_token(&connection);
        Ok(AccessToken {
            access_token: SecretBytes(token),
            expires_at,
            generation: ovstorage_plugin::token_events::generation(&self.name, &connection.id.0),
        })
    }

    async fn update_connection_attributes(
        &self,
        request: Request<UpdateConnectionAttributesRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        if request.input.key.target != self.name {
            return Err(Error::new(ErrorCode::NotFound, "target layer not found"));
        }
        let id = request.input.key.id;
        // Knobs come from the updated connection's own instance, as for remove.
        let root = {
            let state = self.state.lock().expect("test-layer state");
            let connection = state
                .connections
                .iter()
                .find(|connection| connection.id == id)
                .ok_or_else(|| Error::new(ErrorCode::NotFound, "connection not found"))?;
            connection.current_addresses.first().cloned()
        };
        let cfg = root
            .and_then(|root| self.shared.lookup_instance(&root))
            .map(|instance| instance.cfg.lock().expect("instance cfg").clone());
        let events = self.management_events_log(
            cfg.as_ref()
                .and_then(|cfg| cfg.management_events_root.as_ref()),
        )?;
        record_management_event(events.as_ref(), "update_connection_attributes:started");
        let delay_ms = cfg.as_ref().map_or(0, |cfg| cfg.update_connection_delay_ms);
        if let Err(err) = cancellable_delay(delay_ms, cancel.as_ref()).await {
            record_management_event(events.as_ref(), "update_connection_attributes:cancelled");
            return Err(err);
        }
        let updated = {
            let mut state = self.state.lock().expect("test-layer state");
            let connection = state
                .connections
                .iter_mut()
                .find(|connection| connection.id == id)
                .ok_or_else(|| Error::new(ErrorCode::NotFound, "connection not found"))?;
            if let Some(display_name) = request.input.patch.display_name {
                connection.display_name = display_name;
            }
            // Stored for read-back only; the fixture enforces neither attribute.
            if let Some(mode) = request.input.patch.access_mode {
                connection.access_mode = Some(mode);
            }
            if let Some(visible) = request.input.patch.visible {
                connection.visible = Some(visible);
            }
            for (key, value) in request.input.patch.user_metadata {
                match value {
                    Some(value) => {
                        connection.user_metadata.insert(key, value);
                    }
                    None => {
                        connection.user_metadata.remove(&key);
                    }
                }
            }
            connection.clone()
        };
        record_management_event(events.as_ref(), "update_connection_attributes:committed");
        if let Some(code) = cfg.and_then(|cfg| cfg.update_connection_error_code) {
            return Err(Error::new(
                code,
                "test-plugin: test_update_connection_error_code: scripted update failure after commit",
            ));
        }
        Ok(updated)
    }

    async fn authenticate_connection(
        &self,
        request: Request<AuthenticateRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<AuthEventStream> {
        let connection = self.connection_for_key(&request.input.key)?;
        // `TestFactory::authenticate` owns the flow synthesis, counter bumps,
        // and host-callback driving.
        self.shared
            .authenticate(connection, request.input.capability, cancel)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn layer_with_config(root: &str, extra: &[(&str, ConfigValue)]) -> TestLayer {
        let factory = TestLayerFactory::default();
        let layer = TestLayer {
            name: "test".to_string(),
            shared: factory.shared,
            state: Mutex::new(LayerState::default()),
            owned_targets: Vec::new(),
            attribute_to: Some("test".to_string()),
        };
        let mut config = HashMap::new();
        config.insert("test_root".into(), ConfigValue::String(root.into()));
        for (key, value) in extra {
            config.insert((*key).into(), value.clone());
        }
        layer
            .install_connection(
                ConnectionRequest {
                    backend_kind: BACKEND_KIND.into(),
                    config,
                    credentials: SecretBundle::default(),
                    persist: false,
                    display_name: None,
                },
                ConnectionSource::Static {
                    layer: ConfigLayer::Programmatic,
                },
            )
            .expect("install static connection");
        layer
    }

    fn layer_with_root(root: &str) -> TestLayer {
        layer_with_config(root, &[])
    }

    fn runtime_connection(root: &str) -> ConnectionRequest {
        let mut config = HashMap::new();
        config.insert("test_root".into(), ConfigValue::String(root.into()));
        ConnectionRequest {
            backend_kind: BACKEND_KIND.into(),
            config,
            credentials: SecretBundle::default(),
            persist: false,
            display_name: None,
        }
    }

    #[tokio::test]
    async fn connection_attributes_are_stored_for_readback() {
        let layer = layer_with_root("test://demo/");
        let (snapshot, _) = layer
            .list_connections(&Extensions::new(), None)
            .await
            .unwrap();
        let initial = &snapshot.connections[0];
        assert_eq!(initial.access_mode, None);
        assert_eq!(initial.visible, None);
        let key = ConnectionKey {
            target: "test".into(),
            id: initial.id.clone(),
        };

        for (mode, visible) in [("read_only", false), ("read_write", true), ("", false)] {
            let updated = layer
                .update_connection_attributes(
                    Request::new(UpdateConnectionAttributesRequest {
                        key: key.clone(),
                        patch: AttributePatch {
                            access_mode: Some(mode.into()),
                            visible: Some(visible),
                            ..Default::default()
                        },
                    }),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(updated.access_mode.as_deref(), Some(mode));
            assert_eq!(updated.visible, Some(visible));

            // An unrelated patch preserves both stored attributes.
            let updated = layer
                .update_connection_attributes(
                    Request::new(UpdateConnectionAttributesRequest {
                        key: key.clone(),
                        patch: AttributePatch {
                            display_name: Some("Renamed".into()),
                            ..Default::default()
                        },
                    }),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(updated.access_mode.as_deref(), Some(mode));
            assert_eq!(updated.visible, Some(visible));
            let (snapshot, _) = layer
                .list_connections(&Extensions::new(), None)
                .await
                .unwrap();
            let stored = snapshot
                .connections
                .iter()
                .find(|c| c.id == key.id)
                .unwrap();
            assert_eq!(stored.access_mode.as_deref(), Some(mode));
            assert_eq!(stored.visible, Some(visible));
            assert_eq!(stored.display_name, "Renamed");
        }
    }

    #[tokio::test]
    async fn management_errors_are_returned_after_commit_and_announcements() {
        let layer = layer_with_root("test://demo/");
        let mut connection = runtime_connection("test://second/");
        for key in [
            "test_add_connection_error_code",
            "test_remove_connection_error_code",
        ] {
            connection
                .config
                .insert(key.into(), ConfigValue::String("CommitAmbiguous".into()));
        }
        let (_, updates) = layer
            .list_connections(&Extensions::new(), None)
            .await
            .unwrap();
        let (_, roots) = layer
            .list_address_roots(&Extensions::new(), None)
            .await
            .unwrap();
        let err = layer
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "test".into(),
                    connection,
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::CommitAmbiguous);
        let (snapshot, updates_after_add) = layer
            .list_connections(&Extensions::new(), None)
            .await
            .unwrap();
        let installed = snapshot
            .connections
            .iter()
            .find(|c| c.current_addresses[0].as_str() == "test://second/")
            .unwrap();
        assert!(
            matches!(queued(updates), Some(Ok(ConnectionChange::Added(c))) if c.id == installed.id)
        );
        assert!(matches!(queued(roots), Some(Ok(RootInfoChange::Added(_)))));
        let (_, roots_after_add) = layer
            .list_address_roots(&Extensions::new(), None)
            .await
            .unwrap();
        let err = layer
            .remove_connection(
                Request::new(ConnectionKey {
                    target: "test".into(),
                    id: installed.id.clone(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::CommitAmbiguous);
        let (snapshot, _) = layer
            .list_connections(&Extensions::new(), None)
            .await
            .unwrap();
        assert!(snapshot.connections.iter().all(|c| c.id != installed.id));
        assert!(
            matches!(queued(updates_after_add), Some(Ok(ConnectionChange::Removed { id })) if id == installed.id)
        );
        assert!(matches!(
            queued(roots_after_add),
            Some(Ok(RootInfoChange::Removed(_)))
        ));
        assert!(
            layer
                .route(&Url::parse("test://second/file").unwrap())
                .is_err()
        );
    }

    #[tokio::test]
    async fn invalid_management_error_codes_reject_add_without_mutation() {
        let layer = layer_with_root("test://demo/");
        for key in [
            "test_add_connection_error_code",
            "test_remove_connection_error_code",
        ] {
            let (_, updates) = layer
                .list_connections(&Extensions::new(), None)
                .await
                .unwrap();
            let mut connection = runtime_connection("test://second/");
            connection
                .config
                .insert(key.into(), ConfigValue::String("Bogus".into()));
            let err = layer
                .add_connection(
                    Request::new(LayerConnectionRequest {
                        target: "test".into(),
                        connection,
                    }),
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::InvalidArgument);
            let (snapshot, _) = layer
                .list_connections(&Extensions::new(), None)
                .await
                .unwrap();
            assert_eq!(snapshot.connections.len(), 1);
            assert!(queued(updates).is_none());
            assert!(
                layer
                    .shared
                    .lookup_instance(&Url::parse("test://second/").unwrap())
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn management_delays_cancel_before_mutation() {
        for pre_cancelled in [false, true] {
            let layer = layer_with_config(
                "test://demo/",
                &[("test_remove_connection_delay_ms", ConfigValue::Int(60_000))],
            );
            let (snapshot, updates) = layer
                .list_connections(&Extensions::new(), None)
                .await
                .unwrap();
            let (_, roots) = layer
                .list_address_roots(&Extensions::new(), None)
                .await
                .unwrap();
            let token = CancellationToken::new();
            if pre_cancelled {
                token.cancel();
            }
            let mut connection = runtime_connection("test://second/");
            connection.config.insert(
                "test_add_connection_delay_ms".into(),
                ConfigValue::Int(60_000),
            );
            let mut add = layer.add_connection(
                Request::new(LayerConnectionRequest {
                    target: "test".into(),
                    connection,
                }),
                Some(token.clone()),
            );
            if !pre_cancelled {
                assert!(futures::poll!(&mut add).is_pending());
                assert!(
                    layer
                        .shared
                        .lookup_instance(&Url::parse("test://second/").unwrap())
                        .is_none()
                );
                token.cancel();
            }
            let err = tokio::time::timeout(std::time::Duration::from_secs(1), add)
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::Cancelled);
            let token = CancellationToken::new();
            if pre_cancelled {
                token.cancel();
            }
            let mut remove = layer.remove_connection(
                Request::new(ConnectionKey {
                    target: "test".into(),
                    id: snapshot.connections[0].id.clone(),
                }),
                Some(token.clone()),
            );
            if !pre_cancelled {
                assert!(futures::poll!(&mut remove).is_pending());
                assert!(
                    layer
                        .route(&Url::parse("test://demo/file").unwrap())
                        .is_ok()
                );
                token.cancel();
            }
            let err = tokio::time::timeout(std::time::Duration::from_secs(1), remove)
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::Cancelled);
            let (after, _) = layer
                .list_connections(&Extensions::new(), None)
                .await
                .unwrap();
            assert_eq!(after.connections.len(), 1);
            assert_eq!(after.connections[0].id, snapshot.connections[0].id);
            assert!(queued(updates).is_none());
            assert!(queued(roots).is_none());
        }
    }

    #[tokio::test]
    async fn management_delays_proceed_with_or_without_token() {
        for cancel in [None, Some(CancellationToken::new())] {
            let layer = layer_with_root("test://demo/");
            let mut connection = runtime_connection("test://second/");
            for key in [
                "test_add_connection_delay_ms",
                "test_remove_connection_delay_ms",
            ] {
                connection.config.insert(key.into(), ConfigValue::Int(10));
            }
            let start = tokio::time::Instant::now();
            let mut add = layer.add_connection(
                Request::new(LayerConnectionRequest {
                    target: "test".into(),
                    connection,
                }),
                cancel.clone(),
            );
            assert!(futures::poll!(&mut add).is_pending());
            assert!(
                layer
                    .shared
                    .lookup_instance(&Url::parse("test://second/").unwrap())
                    .is_none()
            );
            let installed = add.await.unwrap();
            assert!(start.elapsed() >= std::time::Duration::from_millis(10));
            let start = tokio::time::Instant::now();
            let mut remove = layer.remove_connection(
                Request::new(ConnectionKey {
                    target: "test".into(),
                    id: installed.id.clone(),
                }),
                cancel,
            );
            assert!(futures::poll!(&mut remove).is_pending());
            assert!(
                layer
                    .route(&Url::parse("test://second/file").unwrap())
                    .is_ok()
            );
            remove.await.unwrap();
            assert!(start.elapsed() >= std::time::Duration::from_millis(10));
            let (snapshot, _) = layer
                .list_connections(&Extensions::new(), None)
                .await
                .unwrap();
            assert!(snapshot.connections.iter().all(|c| c.id != installed.id));
        }
    }

    #[tokio::test]
    async fn redirect_metadata_survives_rounds_and_terminal_commit_reasserts_attribution() {
        let layer = layer_with_config(
            "test://demo/",
            &[
                (
                    "test_redirect_url",
                    ConfigValue::String("https://test.example".into()),
                ),
                ("test_continue_write_loops", ConfigValue::Int(2)),
            ],
        );
        let address = Url::parse("test://demo/attributed.bin").unwrap();
        let user_metadata = UserMetadata::from([
            ("project".to_string(), "scene".to_string()),
            (
                ATTRIBUTION_KEY_MODIFIED_BY.to_string(),
                "caller-forged".to_string(),
            ),
            ("ovstorage_forged".to_string(), "remove-me".to_string()),
        ]);
        let batch1 = layer
            .write_redirect(
                Request::new(WriteRequest {
                    address: address.clone(),
                    body: Body::Bytes(Vec::new()),
                    options: WriteOptions {
                        user_metadata: Some(user_metadata.clone()),
                        ..WriteOptions::default()
                    },
                }),
                None,
            )
            .await
            .unwrap();
        let results_for = |batch: &WriteRedirectBatch| RedirectResultBatch {
            results: batch
                .redirects
                .iter()
                .map(|_| RedirectResult {
                    status_code: 200,
                    captured_headers: Vec::new(),
                    captured_body: Vec::new(),
                })
                .collect(),
        };

        let mut first_request = Request::new(ContinueWriteRequest {
            address: address.clone(),
            results: results_for(&batch1),
            redirects: batch1,
        });
        first_request.extensions.insert(
            ovstorage_plugin::ext::ATTRIBUTED_MODIFIED_BY,
            b"intermediate-host".to_vec(),
        );
        let first_step = layer.continue_write(first_request, None).await.unwrap();
        let WriteStep::Redirects(batch2) = first_step else {
            panic!("expected a second redirect round");
        };
        let continued = crate::decode_continuation(&batch2.continuation).unwrap();
        assert_eq!(continued.user_metadata, Some(user_metadata));

        let mut terminal_request = Request::new(ContinueWriteRequest {
            address,
            results: results_for(&batch2),
            redirects: batch2,
        });
        terminal_request.extensions.insert(
            ovstorage_plugin::ext::ATTRIBUTED_MODIFIED_BY,
            b"terminal-host".to_vec(),
        );
        let terminal_step = layer.continue_write(terminal_request, None).await.unwrap();
        let WriteStep::Done(_) = terminal_step else {
            panic!("expected Done after the final round");
        };
        let stored_info = layer
            .stat(
                Request::new(StatRequest {
                    address: Url::parse("test://demo/attributed.bin").unwrap(),
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        let stored_metadata = stored_info.user_metadata.unwrap();
        assert_eq!(
            stored_metadata.get("project").map(String::as_str),
            Some("scene")
        );
        assert_eq!(
            stored_metadata
                .get(ATTRIBUTION_KEY_MODIFIED_BY)
                .map(String::as_str),
            Some("terminal-host")
        );
        assert!(!stored_metadata.contains_key("ovstorage_forged"));
    }

    /// Poll one already-queued item off an update stream.
    ///
    /// Every announcement runs synchronously before the slot returns, so the
    /// item is queued by the time the caller gets here; `now_or_never` reads it
    /// without blocking on a stream that would otherwise never end. `None`
    /// means nothing was announced.
    fn queued<T>(
        stream: Option<impl futures::Stream<Item = Result<T>> + Unpin>,
    ) -> Option<Result<T>> {
        use futures::FutureExt as _;
        use futures::StreamExt as _;
        stream
            .expect("update stream present")
            .next()
            .now_or_never()
            .flatten()
    }

    /// `install_connection` announces the connection and its root.
    ///
    /// The announcements cannot be tested for "inside the guard" at runtime —
    /// see [`LayerState`]: `announce_roots`/`announce_connection` are methods on
    /// the guarded state, so announcing outside the critical section does not
    /// compile, and there is nothing left for a runtime assertion to catch.
    #[tokio::test]
    async fn install_connection_announces_the_connection_and_its_root() {
        let layer = layer_with_root("test://demo/");
        let (_conn_snapshot, conn_updates) = layer
            .list_connections(&Extensions::new(), None)
            .await
            .expect("subscribe to connection updates");
        let (_root_snapshot, root_updates) = layer
            .list_address_roots(&Extensions::new(), None)
            .await
            .expect("subscribe to root updates");

        let installed = layer
            .install_connection(
                runtime_connection("test://second/"),
                ConnectionSource::Runtime { persisted: false },
            )
            .expect("install the runtime connection");

        let conn_event = queued(conn_updates);
        assert!(
            matches!(conn_event, Some(Ok(ConnectionChange::Added(ref c))) if c.id == installed.id),
            "installing a connection must announce ConnectionChange::Added, got {conn_event:?}",
        );
        let root_event = queued(root_updates);
        let announced = match root_event {
            Some(Ok(RootInfoChange::Added(ref roots))) => {
                roots.iter().any(|r| r.root.as_str() == "test://second/")
            }
            _ => false,
        };
        assert!(
            announced,
            "installing a connection must announce its root, got {root_event:?}",
        );
    }

    #[tokio::test]
    async fn replace_connection_announces_successor_before_retiring_incumbent() {
        for root in ["test://demo/", "test://successor/"] {
            let layer = layer_with_root("test://demo/");
            let (snapshot, mut connections) = layer
                .list_connections(&Extensions::new(), None)
                .await
                .unwrap();
            let incumbent = &snapshot.connections[0];
            let (_, mut roots) = layer
                .list_address_roots(&Extensions::new(), None)
                .await
                .unwrap();
            let mut connection = runtime_connection(root);
            connection.config.insert(
                "test_management_events_root".into(),
                ConfigValue::String(root.into()),
            );
            let successor = layer
                .replace_connection(
                    Request::new(ReplaceConnectionRequest {
                        key: ConnectionKey {
                            target: "test".into(),
                            id: incumbent.id.clone(),
                        },
                        connection,
                    }),
                    None,
                )
                .await
                .unwrap();

            assert_ne!(successor.id, incumbent.id);
            assert!(
                matches!(queued(connections.as_mut()), Some(Ok(ConnectionChange::Added(c))) if c == successor)
            );
            assert!(
                matches!(queued(connections.as_mut()), Some(Ok(ConnectionChange::Removed { id })) if id == incumbent.id)
            );
            assert!(queued(connections).is_none());
            assert!(
                matches!(queued(roots.as_mut()), Some(Ok(RootInfoChange::Added(r)))
                if r.len() == 1 && r[0].root.as_str() == root && r[0].connection_id.as_ref() == Some(&successor.id))
            );
            if root != "test://demo/" {
                assert!(
                    matches!(queued(roots.as_mut()), Some(Ok(RootInfoChange::Removed(r)))
                    if r.len() == 1 && r[0].connection_id.as_ref() == Some(&incumbent.id))
                );
            }
            assert!(queued(roots).is_none());
            let (snapshot, _) = layer
                .list_connections(&Extensions::new(), None)
                .await
                .unwrap();
            assert_eq!(snapshot.connections, vec![successor]);
            assert!(layer.route(&Url::parse(root).unwrap()).is_ok());
            let instance = layer
                .shared
                .lookup_instance(&Url::parse(root).unwrap())
                .unwrap();
            assert_eq!(
                *instance.management_events.lock().unwrap(),
                ["replace_connection:started", "replace_connection:committed"]
            );
        }
    }

    #[tokio::test]
    async fn rejected_replacement_preserves_incumbent_and_announces_nothing() {
        let layer = layer_with_root("test://demo/");
        let (before, _) = layer
            .list_connections(&Extensions::new(), None)
            .await
            .unwrap();
        let (before_roots, _) = layer
            .list_address_roots(&Extensions::new(), None)
            .await
            .unwrap();
        for failure in ["target", "id", "config", "token"] {
            let (_, connections) = layer
                .list_connections(&Extensions::new(), None)
                .await
                .unwrap();
            let (_, roots) = layer
                .list_address_roots(&Extensions::new(), None)
                .await
                .unwrap();
            let mut key = ConnectionKey {
                target: "test".into(),
                id: before.connections[0].id.clone(),
            };
            let mut connection = runtime_connection("test://demo/");
            match failure {
                "target" => key.target = "missing".into(),
                "id" => key.id = ConnectionId("missing".into()),
                "config" => {
                    connection
                        .config
                        .insert("test_root".into(), ConfigValue::Int(1));
                }
                "token" => {
                    connection.config.insert(
                        "test_require_token".into(),
                        ConfigValue::String("secret".into()),
                    );
                    connection.config.insert(
                        "test_reject_bad_token_at_add".into(),
                        ConfigValue::String("true".into()),
                    );
                    connection.config.insert(
                        "test_management_events_root".into(),
                        ConfigValue::String("test://demo/".into()),
                    );
                }
                _ => unreachable!(),
            }
            let error = layer
                .replace_connection(
                    Request::new(ReplaceConnectionRequest { key, connection }),
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(
                error.code(),
                match failure {
                    "target" | "id" => ErrorCode::NotFound,
                    "token" => ErrorCode::AuthRequired,
                    _ => ErrorCode::InvalidArgument,
                }
            );
            assert!(queued(connections).is_none());
            assert!(queued(roots).is_none());
            let (after, _) = layer
                .list_connections(&Extensions::new(), None)
                .await
                .unwrap();
            let (after_roots, _) = layer
                .list_address_roots(&Extensions::new(), None)
                .await
                .unwrap();
            assert_eq!(after.connections, before.connections);
            assert_eq!(after_roots.roots, before_roots.roots);
            assert!(
                layer
                    .shared
                    .lookup_instance(&Url::parse("test://demo/").unwrap())
                    .unwrap()
                    .cfg
                    .lock()
                    .unwrap()
                    .require_token
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn replacement_delay_is_cancellable_without_mutation() {
        use futures::FutureExt;

        let layer = layer_with_root("test://demo/");
        let (before, connections) = layer
            .list_connections(&Extensions::new(), None)
            .await
            .unwrap();
        let (_, roots) = layer
            .list_address_roots(&Extensions::new(), None)
            .await
            .unwrap();
        let mut connection = runtime_connection("test://successor/");
        connection.config.insert(
            "test_add_connection_delay_ms".into(),
            ConfigValue::Int(60_000),
        );
        connection.config.insert(
            "test_management_events_root".into(),
            ConfigValue::String("test://demo/".into()),
        );
        let cancel = CancellationToken::new();
        let mut replacement = layer.replace_connection(
            Request::new(ReplaceConnectionRequest {
                key: ConnectionKey {
                    target: "test".into(),
                    id: before.connections[0].id.clone(),
                },
                connection,
            }),
            Some(cancel.clone()),
        );
        assert!(replacement.as_mut().now_or_never().is_none());
        let instance = layer
            .shared
            .lookup_instance(&Url::parse("test://demo/").unwrap())
            .unwrap();
        assert_eq!(
            *instance.management_events.lock().unwrap(),
            ["replace_connection:started"]
        );
        cancel.cancel();
        assert_eq!(replacement.await.unwrap_err().code(), ErrorCode::Cancelled);
        assert_eq!(
            *instance.management_events.lock().unwrap(),
            ["replace_connection:started", "replace_connection:cancelled"]
        );
        assert!(queued(connections).is_none());
        assert!(queued(roots).is_none());
        let (after, _) = layer
            .list_connections(&Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(after.connections, before.connections);
        assert!(
            layer
                .shared
                .lookup_instance(&Url::parse("test://successor/").unwrap())
                .is_none()
        );
    }

    /// Removing an id this layer never installed is rejected before anything is
    /// announced, so no subscriber sees a `Removed` for a connection it never
    /// saw `Added`.
    #[tokio::test]
    async fn removing_an_unknown_connection_is_not_found_and_announces_nothing() {
        let layer = layer_with_root("test://demo/");
        let (_conn_snapshot, conn_updates) = layer
            .list_connections(&Extensions::new(), None)
            .await
            .expect("subscribe to connection updates");

        let err = layer
            .remove_connection(
                Request::new(ConnectionKey {
                    target: "test".to_string(),
                    id: ConnectionId("never-installed".to_string()),
                }),
                None,
            )
            .await
            .expect_err("removing an unknown connection must fail");
        assert_eq!(err.code(), ErrorCode::NotFound);

        let conn_event = queued(conn_updates);
        assert!(
            conn_event.is_none(),
            "a rejected removal must announce nothing, got {conn_event:?}",
        );
    }

    /// `remove_connection` announces `Removed` on both streams.
    #[tokio::test]
    async fn remove_connection_announces_on_both_streams() {
        let layer = layer_with_root("test://demo/");
        let installed = layer
            .install_connection(
                runtime_connection("test://second/"),
                ConnectionSource::Runtime { persisted: false },
            )
            .expect("install the runtime connection");

        // Subscribe after the install so each stream carries only the removal.
        let (_conn_snapshot, conn_updates) = layer
            .list_connections(&Extensions::new(), None)
            .await
            .expect("subscribe to connection updates");
        let (_root_snapshot, root_updates) = layer
            .list_address_roots(&Extensions::new(), None)
            .await
            .expect("subscribe to root updates");

        layer
            .remove_connection(
                Request::new(ConnectionKey {
                    target: "test".to_string(),
                    id: installed.id.clone(),
                }),
                None,
            )
            .await
            .expect("remove the connection");

        let conn_event = queued(conn_updates);
        assert!(
            matches!(
                conn_event,
                Some(Ok(ConnectionChange::Removed { ref id })) if *id == installed.id
            ),
            "removing a connection must announce ConnectionChange::Removed, got {conn_event:?}",
        );
        let root_event = queued(root_updates);
        let retracted = match root_event {
            Some(Ok(RootInfoChange::Removed(ref roots))) => {
                roots.iter().any(|r| r.root.as_str() == "test://second/")
            }
            _ => false,
        };
        assert!(
            retracted,
            "removing a connection must announce RootInfoChange::Removed for its root, got \
             {root_event:?}",
        );
    }

    #[test]
    fn routes_by_longest_prefix_and_rejects_unrouted() {
        let layer = layer_with_root("test://demo/");
        let owned = Url::parse("test://demo/a/b").unwrap();
        assert!(layer.route(&owned).is_ok());
        let unrouted = Url::parse("test://other/x").unwrap();
        let err = match layer.route(&unrouted) {
            Ok(_) => panic!("expected NoRoute for unrouted address"),
            Err(err) => err,
        };
        assert_eq!(err.code(), ErrorCode::NoRoute);
    }

    #[tokio::test]
    async fn static_config_installs_connection_and_root() {
        let layer = layer_with_root("test://demo/");
        let (snapshot, _) = layer
            .list_connections(&Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(snapshot.connections.len(), 1);
        let (roots, stream) = layer
            .list_address_roots(&Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(roots.roots.len(), 1);
        assert_eq!(roots.roots[0].root.as_str(), "test://demo/");
        assert!(stream.is_some());
    }
}
