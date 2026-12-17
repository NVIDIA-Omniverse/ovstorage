// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A host's cancellation token is an EXIT from a wedged connection apply.
//!
//! Applying a declared `[[ovstorage.connections]]` through a Router waits for
//! the route-table catch-up that makes the address routable. A backend that
//! commits the mutation and then never answers the root re-query holds that
//! wait until the catch-up's own 30-second deadline. A host that supplies a
//! token gets out on cancellation instead, and this asserts the difference in
//! wall-clock terms: the build returns in a fraction of that bound.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ovstorage::{
    BackendFactory, CancellationToken, Capabilities, Connection, ConnectionAuthState,
    ConnectionConfig, ConnectionId, ConnectionSource, ConnectionUpdateStream, Extensions, Layer,
    LayerConfig, LayerConnectionRequest, LayerHandle, LayerKindDescriptor, LayerTable, LayerType,
    LoadedLayerFactory, Request, Result, RootInfoSnapshot, RootInfoUpdateStream, StackConfig, Url,
    UserMetadata,
};
use ovstorage_plugin_core::RouterFactoryImpl;
use tokio::sync::Notify;

/// The wedge is deliberately narrow: root discovery answers normally while the
/// Stack instantiates, so the build reaches the connection loop, and only the
/// catch-up that follows the committed mutation hangs. A backend that hung from
/// the start would wedge layer construction instead and prove a different
/// thing.
const WEDGE_KIND: &str = "wedge";

/// How long a cancelled build may take to return once its token fires. Far
/// below the library's 30-second child-root-query bound, so passing cannot mean
/// "the bound fired".
const PROMPT: Duration = Duration::from_secs(5);

/// Fails the test rather than hanging it when cancellation does not take: long
/// enough that a slow machine cannot trip it, short enough to sit under the
/// bound a token-less build would wait out.
const GIVE_UP: Duration = Duration::from_secs(10);

struct WedgeBackend {
    wedged: AtomicBool,
    /// Notified when the root re-query wedges: the build has committed the
    /// mutation and is waiting on the catch-up, the wait under test.
    wedge_reached: Arc<Notify>,
    /// Answers the root re-query with an error instead of wedging, so a
    /// post-commit catch-up FAILS promptly rather than waiting out its bound.
    /// Armed at the commit like `wedged`, so construction still succeeds.
    fails_after_commit: bool,
    failing: AtomicBool,
}

#[async_trait]
impl Layer for WedgeBackend {
    fn name(&self) -> &str {
        WEDGE_KIND
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        wedge_descriptor()
    }

    fn owned_targets(&self) -> Vec<String> {
        vec![WEDGE_KIND.to_string()]
    }

    async fn list_address_roots(
        &self,
        _cx: &Extensions,
        _cancel: Option<CancellationToken>,
    ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
        if self.failing.load(Ordering::SeqCst) {
            return Err(ovstorage::Error::new(
                ovstorage::ErrorCode::Transient,
                "root re-query failed",
            ));
        }
        if self.wedged.load(Ordering::SeqCst) {
            self.wedge_reached.notify_one();
            // Never answers, and never observes the token either — a foreign
            // child whose only exit is the caller giving up on it.
            std::future::pending::<()>().await;
        }
        Ok((
            RootInfoSnapshot {
                roots: Vec::new(),
                updates: false,
            },
            None,
        ))
    }

    async fn list_connections(
        &self,
        _cx: &Extensions,
        _cancel: Option<CancellationToken>,
    ) -> Result<(
        ovstorage::ConnectionSnapshot,
        Option<ConnectionUpdateStream>,
    )> {
        Ok((
            ovstorage::ConnectionSnapshot {
                connections: Vec::new(),
                updates: false,
            },
            None,
        ))
    }

    async fn add_connection(
        &self,
        _request: Request<LayerConnectionRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        // Commit, then wedge: the catch-up the Router runs next is the wait
        // under test, and it only exists because a mutation landed.
        if self.fails_after_commit {
            self.failing.store(true, Ordering::SeqCst);
        } else {
            self.wedged.store(true, Ordering::SeqCst);
        }
        Ok(Connection {
            id: ConnectionId(WEDGE_KIND.to_string()),
            backend_kind: WEDGE_KIND.to_string(),
            display_name: WEDGE_KIND.to_string(),
            source: ConnectionSource::Runtime { persisted: false },
            capabilities: Capabilities::empty(),
            current_addresses: vec![Url::parse("wedge://host/").unwrap()],
            auth_state: ConnectionAuthState::Anonymous,
            last_probed: None,
            user_metadata: UserMetadata::new(),
            owning_target: None,
            access_mode: None,
            visible: None,
            realm: None,
        })
    }
}

struct WedgeFactory {
    /// Built backends answer the root re-query with an error rather than
    /// wedging, so a catch-up failure can be exercised without waiting out the
    /// child-root-query bound.
    failing: bool,
    /// Handed to every backend it builds; see [`WedgeBackend::wedge_reached`].
    wedge_reached: Arc<Notify>,
}

#[async_trait]
impl BackendFactory for WedgeFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        wedge_descriptor()
    }

    async fn create_backend(
        &self,
        _name: &str,
        _config: &LayerConfig,
        _cancel: Option<CancellationToken>,
    ) -> Result<LayerHandle> {
        Ok(Arc::new(WedgeBackend {
            wedged: AtomicBool::new(false),
            wedge_reached: Arc::clone(&self.wedge_reached),
            fails_after_commit: self.failing,
            failing: AtomicBool::new(false),
        }))
    }
}

fn wedge_descriptor() -> LayerKindDescriptor {
    LayerKindDescriptor {
        kind: WEDGE_KIND.to_string(),
        layer_type: LayerType::Backend,
        display_name: WEDGE_KIND.to_string(),
        description: None,
        config_schema: Vec::new(),
        credential_schema: Vec::new(),
        credential_methods: Vec::new(),
        icon: None,
        accepts_connections: true,
        auth_capable: false,
        supports_user_metadata: true,
    }
}

/// A Router over the wedging backend, with one declared connection targeting it.
fn wedging_stack_config() -> StackConfig {
    StackConfig {
        product_name: None,
        product_version: None,
        root: Some("router".into()),
        layers: HashMap::from([
            (
                "router".to_string(),
                LayerTable {
                    kind: Some("router".into()),
                    children: vec![WEDGE_KIND.into()],
                    ..LayerTable::default()
                },
            ),
            (
                WEDGE_KIND.to_string(),
                LayerTable {
                    kind: Some(WEDGE_KIND.into()),
                    ..LayerTable::default()
                },
            ),
        ]),
        connections: vec![ConnectionConfig {
            backend_kind: WEDGE_KIND.into(),
            target: Some(WEDGE_KIND.into()),
            display_name: Some("wedged".into()),
            config: HashMap::new(),
            credentials: HashMap::new(),
        }],
        ..Default::default()
    }
}

fn wedge_factories(wedge_reached: Arc<Notify>) -> Vec<LoadedLayerFactory> {
    vec![
        LoadedLayerFactory::Router(Arc::new(RouterFactoryImpl)),
        LoadedLayerFactory::Backend(Arc::new(WedgeFactory {
            failing: false,
            wedge_reached,
        })),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_the_host_token_exits_a_wedged_connection_apply() {
    let cancel = CancellationToken::new();
    let fired = cancel.clone();
    // Cancel once the build is in the wait under test: the mutation has
    // committed and the catch-up's root re-query has wedged. A token fired
    // earlier, while the Stack is still being built, is a different exit
    // (`Cancelled`, nothing committed), which a fixed delay could not rule
    // out on a slow runner.
    let wedge_reached = Arc::new(Notify::new());
    let reached = Arc::clone(&wedge_reached);
    let fired_at = Arc::new(std::sync::Mutex::new(None::<Instant>));
    let stamp = Arc::clone(&fired_at);
    tokio::spawn(async move {
        reached.notified().await;
        *stamp.lock().unwrap() = Some(Instant::now());
        fired.cancel();
    });

    let outcome = tokio::time::timeout(
        GIVE_UP,
        ovstorage::host::build_stack_with_cancel(
            &wedging_stack_config(),
            wedge_factories(wedge_reached),
            Some(cancel),
        ),
    )
    .await;
    let returned = Instant::now();

    let result = outcome.unwrap_or_else(|_| match *fired_at.lock().unwrap() {
        // The token fires only at the wedge, so with no firing recorded the
        // cancellation path never ran: the build was slow to reach the wedge,
        // never reached it, or reached it just as the bound ran out.
        None => panic!(
            "the build timed out after {GIVE_UP:?} before the cancellation task recorded \
             firing the token: building the Stack took that long, the build never got to \
             the wedged catch-up, or it got there just before the bound"
        ),
        Some(fired) => panic!(
            "the build did not return within {:?} of a fired token — the wedged connection \
             apply is waiting out the child-root-query bound instead",
            fired.elapsed()
        ),
    });
    // The mutation committed on the child, so the answer is ambiguity, not
    // `Cancelled`: what the token buys is an exit, not a different outcome.
    let error = result
        .err()
        .expect("a wedged catch-up cannot report success");
    assert_eq!(error.code(), ovstorage::ErrorCode::CommitAmbiguous);
    let fired_at = fired_at
        .lock()
        .unwrap()
        .expect("the build returned an ambiguity, so the wait it cancelled had wedged");
    let elapsed = returned.duration_since(fired_at);
    assert!(
        elapsed < PROMPT,
        "the build returned {elapsed:?} after the token fired; a cancelled wait must return \
         promptly, well under the child-root-query bound"
    );
}

/// The other `CommitAmbiguous`, and the one a host must NOT survive.
///
/// A declared connection whose post-commit catch-up fails is registered, wanted,
/// and merely unpublished — and with an `updates: false` child nothing
/// republishes it and no rebuild is scheduled, so a build that reported success
/// would hand back a Stack answering `NoRoute` for a connection the operator
/// declared, for the life of the process.
///
/// Its sibling — a refusal whose rollback failed — IS survivable, because that
/// connection can never route and the host cannot repair it; the builder tells
/// them apart by the `next_action` the refusing Layer sets, not by the code they
/// share. This asserts the unmarked one still travels.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_catch_up_is_not_tolerated_by_the_stack_build() {
    let result = ovstorage::host::build_stack_with_cancel(
        &wedging_stack_config(),
        vec![
            LoadedLayerFactory::Router(Arc::new(RouterFactoryImpl)),
            LoadedLayerFactory::Backend(Arc::new(WedgeFactory {
                failing: true,
                wedge_reached: Arc::new(Notify::new()),
            })),
        ],
        None,
    )
    .await;

    let error = result
        .err()
        .expect("a connection the graph cannot route must not be reported as applied");
    assert_eq!(
        error.code(),
        ovstorage::ErrorCode::CommitAmbiguous,
        "the mutation committed and the table did not follow: {error}",
    );
    assert_ne!(
        error.next_action(),
        Some(ovstorage::NEXT_ACTION_REFUSED_LEFTOVER),
        "this is a reconcile failure, not a refusal whose leftover cannot route",
    );
}
