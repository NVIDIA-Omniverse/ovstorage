// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Post-authentication root readiness, driven through the real `Layer`.
//!
//! A connection to a discovery deployment that is added with no credential
//! parks `AwaitingAuth` and advertises no roots. When an interactive sign-in
//! then completes, the `Succeeded` event must carry a connection whose roots
//! are discovered and installed in the route table — a host that observes the
//! event may route to them at once, with no polling — and when discovery
//! fails or the server publishes no roots, the flow must report `Failed`
//! rather than an `Authenticated` connection nothing can route to.
//!
//! The fixture is the whole deployment in miniature: a `wiremock` discovery
//! root (auth-config, OIDC discovery, device-code + token endpoints, and
//! `/api/v1/services`) pointing at a TCP-bound tonic `CapabilitiesService`
//! whose `ListTopLevelAddresses` answer is keyed on the bearer it receives, so
//! the one-shot roots watcher (which fires on the same bearer) and the
//! transition's own discovery see one consistent server.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use ovstorage_plugin::{
    AuthEvent, AuthReason, AuthenticateRequest, BackendFactory, ConfigValue, ConnectionAuthState,
    ConnectionKey, ConnectionRequest, ErrorCode, Extensions, InteractiveAuthCapability,
    LayerConnectionRequest, LayerHandle, Request, SecretBundle, SecretBytes, SecretValue,
    UpdateConnectionCredentialsRequest, Url,
};
use ovstorage_plugin_services_client::OmniverseStorageLayerFactory;
use ovstorage_plugin_services_client::config;
use ovstorage_services_protos::nvidia::omniverse::storage::capabilities::v1alpha as cap;
use tonic::{Request as GrpcRequest, Response, Status};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const LAYER: &str = "svc";
const ROOT: &str = "omni://server/root/";
/// The root another account sees when it signs in to the same deployment.
const OTHER_ROOT: &str = "omni://server/other-account/";
/// The bearer the mocked token endpoint mints for every grant.
const SIGNED_IN_BEARER: &str = "Bearer fresh-access";
const TIMER_BEARER: &str = "Bearer timer-access";

/// What the server answers to `ListTopLevelAddresses` for the signed-in bearer.
/// A test flips it between sign-ins to play a second account whose roots
/// differ from the first's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RootsAnswer {
    OneRoot,
    HiddenRoot,
    OtherRoot,
    Empty,
    Unavailable,
}

struct CapState {
    answer: RootsAnswer,
    /// Every `authorization` header seen on `ListTopLevelAddresses`, in order.
    bearers: Vec<Option<String>>,
    listing_gate: Option<Arc<tokio::sync::Semaphore>>,
    rotation_gate: Option<Arc<tokio::sync::Semaphore>>,
}

struct FakeCapabilities {
    state: Arc<Mutex<CapState>>,
}

#[tonic::async_trait]
impl cap::capabilities_service_server::CapabilitiesService for FakeCapabilities {
    async fn list_top_level_addresses(
        &self,
        req: GrpcRequest<cap::ListTopLevelAddressesRequest>,
    ) -> std::result::Result<Response<cap::ListTopLevelAddressesResponse>, Status> {
        let bearer = req
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let (answer, gate) = {
            let mut st = self.state.lock().unwrap();
            st.bearers.push(bearer.clone());
            let gate = if bearer.as_deref() == Some(TIMER_BEARER)
                && st
                    .bearers
                    .iter()
                    .filter(|b| b.as_deref() == Some(TIMER_BEARER))
                    .count()
                    > 1
            {
                st.rotation_gate.clone()
            } else {
                st.listing_gate.clone()
            };
            (st.answer, gate)
        };
        if let Some(gate) = gate {
            gate.acquire().await.unwrap().forget();
        }
        // The deployment accepts only the fixture's sign-in and timer bearers.
        if !matches!(bearer.as_deref(), Some(SIGNED_IN_BEARER | TIMER_BEARER)) {
            return Err(Status::unauthenticated("bearer required"));
        }
        match answer {
            RootsAnswer::OneRoot => Ok(Response::new(cap::ListTopLevelAddressesResponse {
                items: vec![cap::TopLevelAddressEntry {
                    top_level_address: ROOT.into(),
                }],
            })),
            RootsAnswer::OtherRoot => Ok(Response::new(cap::ListTopLevelAddressesResponse {
                items: vec![cap::TopLevelAddressEntry {
                    top_level_address: OTHER_ROOT.into(),
                }],
            })),
            RootsAnswer::Empty | RootsAnswer::HiddenRoot => {
                Ok(Response::new(cap::ListTopLevelAddressesResponse {
                    items: Vec::new(),
                }))
            }
            RootsAnswer::Unavailable => Err(Status::unavailable("roots are not available")),
        }
    }

    async fn list_routes(
        &self,
        req: GrpcRequest<cap::ListRoutesRequest>,
    ) -> std::result::Result<Response<cap::ListRoutesResponse>, Status> {
        if self.state.lock().unwrap().answer == RootsAnswer::HiddenRoot {
            assert!(matches!(
                req.metadata()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok()),
                Some(SIGNED_IN_BEARER | TIMER_BEARER)
            ));
            return Ok(Response::new(cap::ListRoutesResponse {
                items: vec![cap::Route {
                    route_type: Some(cap::route::RouteType::WildcardPattern(format!("{ROOT}**"))),
                }],
            }));
        }
        Ok(Response::new(cap::ListRoutesResponse::default()))
    }

    async fn list_services(
        &self,
        _req: GrpcRequest<cap::ListServicesRequest>,
    ) -> std::result::Result<Response<cap::ListServicesResponse>, Status> {
        Ok(Response::new(cap::ListServicesResponse::default()))
    }
}

/// The deployment: a discovery root whose `/api/v1/services` names a real
/// TCP-bound storage gRPC endpoint. Returns the wiremock server (kept alive by
/// the caller), the discovery URL, and the gRPC fixture's observation state.
async fn spawn_deployment(answer: RootsAnswer) -> (MockServer, String, Arc<Mutex<CapState>>) {
    let state = Arc::new(Mutex::new(CapState {
        answer,
        bearers: Vec::new(),
        listing_gate: None,
        rotation_gate: None,
    }));
    // Bind and serve the SAME listener so no other process can take the port
    // between the two steps.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = listener.local_addr().unwrap();
    let service = FakeCapabilities {
        state: state.clone(),
    };
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(cap::capabilities_service_server::CapabilitiesServiceServer::new(service))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .ok();
    });

    let server = MockServer::start().await;
    let base = server.uri();
    Mock::given(method("GET"))
        .and(path("/api/v1/auth-config"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "openid_configuration": format!("{base}/oidc"),
            "clients": { "default": { "client_id": "svc-client", "scope": "openid" } }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/oidc"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "issuer": base,
            "token_endpoint": format!("{base}/token"),
            "device_authorization_endpoint": format!("{base}/device_authorization"),
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "fresh-access",
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": "rotated-refresh"
        })))
        .mount(&server)
        .await;
    // Device-code endpoint (RFC 8628): a 1 s poll interval; the first token
    // poll succeeds against `/token`.
    Mock::given(method("POST"))
        .and(path("/device_authorization"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "device_code": "dev-code-123",
            "user_code": "WDJB-MJHT",
            "verification_uri": format!("{base}/device"),
            "expires_in": 300,
            "interval": 1
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/services"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "services": [{
                "type": "storage",
                "name": "storage",
                "id": "storage",
                "grpc": format!("grpc://{grpc_addr}")
            }]
        })))
        .mount(&server)
        .await;
    (server, base, state)
}

/// Build the layer and add a credential-less connection to `discovery_url`.
/// No host secret store is registered, so warm-continue finds nothing and the
/// connection parks `AwaitingAuth` with no roots — the shape under test.
async fn parked_connection(discovery_url: &str) -> (LayerHandle, ConnectionKey) {
    let layer = OmniverseStorageLayerFactory::default()
        .create_backend(LAYER, &HashMap::new(), None)
        .await
        .expect("an empty config builds an unseeded layer");
    let mut cfg = HashMap::new();
    cfg.insert(
        "address".to_string(),
        ConfigValue::String(discovery_url.to_string()),
    );
    let connection = layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: LAYER.into(),
                connection: ConnectionRequest {
                    backend_kind: config::KIND.into(),
                    config: cfg,
                    credentials: SecretBundle::default(),
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .expect("a credential-less connection to an auth-required deployment parks");
    assert!(
        matches!(
            connection.auth_state,
            ConnectionAuthState::AwaitingAuth { .. }
        ),
        "the connection parks for sign-in, got {:?}",
        connection.auth_state,
    );
    assert!(
        connection.current_addresses.is_empty(),
        "a parked connection advertises no roots"
    );
    let key = ConnectionKey {
        target: LAYER.into(),
        id: connection.id,
    };
    (layer, key)
}

/// Drive the headless (device-code) sign-in and drain its event stream to
/// completion on a blocking thread, returning every event in order.
async fn sign_in(layer: &LayerHandle, key: &ConnectionKey) -> Vec<AuthEvent> {
    let stream = layer
        .authenticate_connection(
            Request::new(AuthenticateRequest {
                key: key.clone(),
                capability: InteractiveAuthCapability::Headless,
                auto_open_browser: false,
            }),
            None,
        )
        .await
        .expect("the interactive flow starts");
    tokio::task::spawn_blocking(move || {
        stream
            .filter_map(std::result::Result::ok)
            .collect::<Vec<_>>()
    })
    .await
    .unwrap()
}

fn root() -> Url {
    Url::parse(ROOT).unwrap()
}

/// AC1: the `Succeeded` event carries a connection whose root is discovered,
/// and the layer routes to that root the moment the event is observed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_success_carries_discovered_roots() {
    let (_deployment, discovery_url, state) = spawn_deployment(RootsAnswer::OneRoot).await;
    let (layer, key) = parked_connection(&discovery_url).await;

    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    state.lock().unwrap().listing_gate = Some(gate.clone());
    let mut completion = {
        let (layer, key) = (layer.clone(), key.clone());
        tokio::spawn(async move { sign_in(&layer, &key).await })
    };
    wait_for_signed_in_listings(&state, 1).await;
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut completion)
            .await
            .is_err(),
        "authentication cannot complete while all root listings are blocked"
    );
    gate.add_permits(2);
    let events = tokio::time::timeout(std::time::Duration::from_secs(5), completion)
        .await
        .expect("authentication completes after discovery is released")
        .unwrap();
    let succeeded = events
        .iter()
        .find_map(|event| match event {
            AuthEvent::Succeeded { connection, .. } => Some(connection),
            _ => None,
        })
        .unwrap_or_else(|| panic!("the flow reaches Succeeded, got {events:?}"));
    assert!(
        matches!(
            succeeded.auth_state,
            ConnectionAuthState::Authenticated { .. }
        ),
        "Succeeded reports the authenticated view, got {:?}",
        succeeded.auth_state,
    );
    assert_eq!(
        succeeded.current_addresses,
        vec![root()],
        "Succeeded carries the discovered root; a host may act on it without polling",
    );

    // No sleep, no poll: the route table was rebuilt before the event was
    // forwarded.
    let (roots, _) = layer
        .list_address_roots(&Extensions::new(), None)
        .await
        .unwrap();
    assert_eq!(
        roots
            .roots
            .iter()
            .map(|r| r.root.clone())
            .collect::<Vec<_>>(),
        vec![root()],
    );
    let resolved = layer
        .root_info_for(
            &Url::parse("omni://server/root/file.usd").unwrap(),
            &Extensions::new(),
            None,
        )
        .await
        .expect("an address under the discovered root routes");
    assert_eq!(resolved.root, root());
    assert_eq!(resolved.connection_id.as_ref(), Some(&key.id));

    let (connections, _) = layer
        .list_connections(&Extensions::new(), None)
        .await
        .unwrap();
    let published = connections
        .connections
        .iter()
        .find(|c| c.id == key.id)
        .expect("the connection is listed");
    assert_eq!(published.current_addresses, vec![root()]);
    assert!(
        state
            .lock()
            .unwrap()
            .bearers
            .iter()
            .any(|b| b.as_deref() == Some(SIGNED_IN_BEARER)),
        "discovery ran with the signed-in bearer",
    );
}

/// AC2: a server that publishes no roots after sign-in is not a success. The
/// flow reports `Failed` with `NotConfigured`, the connection is parked for the
/// backend rather than left `Authenticated` with nothing to route to, and the
/// route table stays empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_sign_in_fails_when_root_discovery_returns_nothing() {
    let (_deployment, discovery_url, _state) = spawn_deployment(RootsAnswer::Empty).await;
    let (layer, key) = parked_connection(&discovery_url).await;

    let events = sign_in(&layer, &key).await;
    assert_failed_with(&events, ErrorCode::NotConfigured);
    assert_parked_without_roots(&layer, &key).await;
}

/// AC2: a discovery error after sign-in surfaces as the flow's failure with
/// the discovery's own code, never as a clean `Succeeded`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_sign_in_fails_when_root_discovery_is_unavailable() {
    let (_deployment, discovery_url, _state) = spawn_deployment(RootsAnswer::Unavailable).await;
    let (layer, key) = parked_connection(&discovery_url).await;

    let events = sign_in(&layer, &key).await;
    assert_failed_with(&events, ErrorCode::Transient);
    assert_parked_without_roots(&layer, &key).await;
}

/// A second interactive sign-in replaces the credentials, and the roots a
/// deployment publishes belong to the account that asked. So the second
/// `Succeeded` carries the second account's roots, and the layer routes to
/// them (and no longer to the first account's) the moment it is observed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_sign_in_installs_the_new_accounts_roots() {
    let (_deployment, discovery_url, state) = spawn_deployment(RootsAnswer::OneRoot).await;
    let (layer, key) = parked_connection(&discovery_url).await;
    let first = sign_in(&layer, &key).await;
    assert_eq!(succeeded_connection(&first).current_addresses, vec![root()]);

    wait_for_signed_in_listings(&state, 2).await;
    let before = state.lock().unwrap().bearers.len();
    // The same deployment, seen by another account.
    state.lock().unwrap().answer = RootsAnswer::OtherRoot;
    let second = sign_in(&layer, &key).await;
    assert_eq!(
        state.lock().unwrap().bearers.len(),
        before + 1,
        "the second sign-in must run its own discovery"
    );
    let other_root = Url::parse(OTHER_ROOT).unwrap();
    assert_eq!(
        succeeded_connection(&second).current_addresses,
        vec![other_root.clone()],
        "the second Succeeded carries the second account's roots, not the first's",
    );
    let resolved = layer
        .root_info_for(
            &Url::parse("omni://server/other-account/file.usd").unwrap(),
            &Extensions::new(),
            None,
        )
        .await
        .expect("the new account's root routes the moment the event is observed");
    assert_eq!(resolved.root, other_root);
    assert_eq!(
        layer
            .root_info_for(
                &Url::parse("omni://server/root/file.usd").unwrap(),
                &Extensions::new(),
                None,
            )
            .await
            .unwrap_err()
            .code(),
        ErrorCode::NoRoute,
        "the first account's root is no longer published",
    );
}

/// A second sign-in as an account the deployment publishes no roots for is
/// not a success over the first account's routes: the flow reports `Failed`
/// with `NotConfigured` and the connection is parked for the backend. The
/// first account's roots are withdrawn rather than kept: the transport now
/// signs requests with the second account's bearer, which the first
/// account's roots never authorised, so nothing routes until a discovery
/// under the new identity succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_sign_in_fails_when_the_new_account_has_no_roots() {
    let (_deployment, discovery_url, state) = spawn_deployment(RootsAnswer::OneRoot).await;
    let (layer, key) = parked_connection(&discovery_url).await;
    let first = sign_in(&layer, &key).await;
    assert_eq!(succeeded_connection(&first).current_addresses, vec![root()]);

    wait_for_signed_in_listings(&state, 2).await;
    let before = state.lock().unwrap().bearers.len();
    state.lock().unwrap().answer = RootsAnswer::Empty;
    let second = sign_in(&layer, &key).await;
    assert_eq!(
        state.lock().unwrap().bearers.len(),
        before + 1,
        "the second sign-in must run its own discovery"
    );
    assert_failed_with(&second, ErrorCode::NotConfigured);
    let (connections, _) = layer
        .list_connections(&Extensions::new(), None)
        .await
        .unwrap();
    let published = connections
        .connections
        .iter()
        .find(|c| c.id == key.id)
        .expect("the connection is still registered");
    assert!(
        matches!(
            published.auth_state,
            ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::BackendUnreachable,
                ..
            }
        ),
        "an account with no roots is parked, not reported Authenticated: {:?}",
        published.auth_state,
    );
    assert!(
        published.current_addresses.is_empty(),
        "the first account's roots are withdrawn, got {:?}",
        published.current_addresses,
    );
    assert_eq!(
        layer
            .root_info_for(
                &Url::parse("omni://server/root/file.usd").unwrap(),
                &Extensions::new(),
                None,
            )
            .await
            .unwrap_err()
            .code(),
        ErrorCode::NoRoute,
        "the first account's root must not route under the second account's bearer",
    );
    let (roots, _) = layer
        .list_address_roots(&Extensions::new(), None)
        .await
        .unwrap();
    assert!(roots.roots.is_empty(), "got {:?}", roots.roots);
}

/// A caller-supplied discovery credential may name a different account.
/// Its failed discovery must not retain the previous account's routes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_explicit_credential_update_with_no_roots_withdraws_the_previous_accounts_roots() {
    let (_deployment, discovery_url, state) = spawn_deployment(RootsAnswer::OneRoot).await;
    let (layer, key) = parked_connection(&discovery_url).await;
    let first = sign_in(&layer, &key).await;
    assert_eq!(succeeded_connection(&first).current_addresses, vec![root()]);
    wait_for_signed_in_listings(&state, 2).await;
    state.lock().unwrap().answer = RootsAnswer::Empty;
    let error = layer
        .update_connection_credentials(
            Request::new(UpdateConnectionCredentialsRequest {
                key: key.clone(),
                credentials: ovstorage_plugin::oauth_secret_store::oauth_bundle(
                    "timer-access",
                    None,
                    None,
                ),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::NotConfigured);
    let (connections, _) = layer
        .list_connections(&Extensions::new(), None)
        .await
        .unwrap();
    let connection = connections
        .connections
        .iter()
        .find(|c| c.id == key.id)
        .unwrap();
    assert!(connection.current_addresses.is_empty());
    assert!(matches!(
        connection.auth_state,
        ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::BackendUnreachable,
            ..
        }
    ));
    assert_eq!(
        layer
            .root_info_for(
                &Url::parse("omni://server/root/file.usd").unwrap(),
                &Extensions::new(),
                None,
            )
            .await
            .unwrap_err()
            .code(),
        ErrorCode::NoRoute
    );
}

/// The timer's root discovery fails as superseded only after the interactive
/// flow has committed its newer identity and queued its own discovery.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_superseded_rotation_does_not_park_the_new_sign_in() {
    let (_deployment, discovery_url, state) = spawn_deployment(RootsAnswer::OneRoot).await;
    let (layer, key) = parked_connection(&discovery_url).await;
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    state.lock().unwrap().rotation_gate = Some(gate.clone());
    let update = {
        let (layer, key) = (layer.clone(), key.clone());
        tokio::spawn(async move {
            let mut credentials = SecretBundle::default();
            credentials.fields.insert(
                "oauth".into(),
                SecretValue::OAuthToken {
                    token: SecretBytes(b"timer-access".to_vec()),
                    refresh: None,
                    expires_at: None,
                },
            );
            layer
                .update_connection_credentials(
                    Request::new(UpdateConnectionCredentialsRequest { key, credentials }),
                    None,
                )
                .await
        })
    };
    // Verification is the first request; the hook and watcher follow on the
    // installed bearer. Keep both blocked until the new commit is visible.
    wait_for_bearer_listings(&state, TIMER_BEARER, 3).await;
    // The rotation's commit shows only once its hook has discovered roots.
    assert!(matches!(
        published_auth_state(&layer, &key).await,
        ConnectionAuthState::AwaitingAuth { .. }
    ));
    state.lock().unwrap().answer = RootsAnswer::OtherRoot;
    let interactive = {
        let (layer, key) = (layer.clone(), key.clone());
        tokio::spawn(async move { sign_in(&layer, &key).await })
    };
    // The interactive commit installs the new bearer; its hook then waits
    // behind the rotation's blocked discovery. Until a hook of the last
    // commit has ended, the connection still shows parked.
    wait_for_access_token(&layer, &key, b"fresh-access").await;
    assert!(matches!(
        published_auth_state(&layer, &key).await,
        ConnectionAuthState::AwaitingAuth { .. }
    ));
    assert!(!interactive.is_finished());
    gate.add_permits(2);
    let events = tokio::time::timeout(std::time::Duration::from_secs(5), interactive)
        .await
        .unwrap()
        .unwrap();
    let winner = succeeded_connection(&events);
    assert!(matches!(
        winner.auth_state,
        ConnectionAuthState::Authenticated { .. }
    ));
    assert_eq!(
        winner.current_addresses,
        vec![Url::parse(OTHER_ROOT).unwrap()]
    );
    let updated = tokio::time::timeout(std::time::Duration::from_secs(5), update)
        .await
        .unwrap()
        .unwrap()
        .expect("the superseded update observes the routable winner");
    assert!(matches!(
        updated.auth_state,
        ConnectionAuthState::Authenticated { .. }
    ));
    assert_eq!(updated.current_addresses, winner.current_addresses);
    assert_eq!(published_auth_state(&layer, &key).await, winner.auth_state);
    layer
        .root_info_for(&Url::parse(OTHER_ROOT).unwrap(), &Extensions::new(), None)
        .await
        .expect("the new identity's roots remain routable");
}

/// Wait until the connection presents `token` as its access token.
async fn wait_for_access_token(layer: &LayerHandle, key: &ConnectionKey, token: &[u8]) {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let current = layer
                .current_access_token(Request::new(key.clone()), None)
                .await;
            if current.is_ok_and(|current| current.access_token.0 == token) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the interactive flow commits its bearer");
}

async fn published_auth_state(layer: &LayerHandle, key: &ConnectionKey) -> ConnectionAuthState {
    layer
        .list_connections(&Extensions::new(), None)
        .await
        .unwrap()
        .0
        .connections
        .into_iter()
        .find(|connection| connection.id == key.id)
        .unwrap()
        .auth_state
}

async fn wait_for_signed_in_listings(state: &Arc<Mutex<CapState>>, expected: usize) {
    wait_for_bearer_listings(state, SIGNED_IN_BEARER, expected).await;
}

async fn wait_for_bearer_listings(state: &Arc<Mutex<CapState>>, bearer: &str, expected: usize) {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let count = state
                .lock()
                .unwrap()
                .bearers
                .iter()
                .filter(|seen| seen.as_deref() == Some(bearer))
                .count();
            if count >= expected {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the hook and one-shot watcher both list roots");
}

fn succeeded_connection(events: &[AuthEvent]) -> &ovstorage_plugin::Connection {
    events
        .iter()
        .find_map(|event| match event {
            AuthEvent::Succeeded { connection, .. } => Some(connection.as_ref()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("the flow reaches Succeeded, got {events:?}"))
}

fn assert_failed_with(events: &[AuthEvent], code: ErrorCode) {
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, AuthEvent::Succeeded { .. })),
        "a sign-in whose roots cannot be discovered must not report Succeeded: {events:?}",
    );
    let error = events
        .iter()
        .find_map(|event| match event {
            AuthEvent::Failed { error } => Some(error),
            _ => None,
        })
        .unwrap_or_else(|| panic!("the flow reports Failed, got {events:?}"));
    assert_eq!(
        error.code(),
        code,
        "the failure is the discovery's: {error}"
    );
}

async fn assert_parked_without_roots(layer: &LayerHandle, key: &ConnectionKey) {
    let (connections, _) = layer
        .list_connections(&Extensions::new(), None)
        .await
        .unwrap();
    let published = connections
        .connections
        .iter()
        .find(|c| c.id == key.id)
        .expect("the connection is still registered");
    assert!(
        matches!(
            published.auth_state,
            ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::BackendUnreachable,
                ..
            }
        ),
        "the connection is parked for the backend, not reported Authenticated: {:?}",
        published.auth_state,
    );
    assert!(published.current_addresses.is_empty());
    let (roots, _) = layer
        .list_address_roots(&Extensions::new(), None)
        .await
        .unwrap();
    assert!(
        roots.roots.is_empty(),
        "nothing is routable after a failed discovery, got {:?}",
        roots.roots,
    );
    assert_eq!(
        layer
            .root_info_for(
                &Url::parse("omni://server/root/file.usd").unwrap(),
                &Extensions::new(),
                None,
            )
            .await
            .unwrap_err()
            .code(),
        ErrorCode::NoRoute,
    );
}

/// Successful sign-in can establish routing without a browsable root.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_success_carries_hidden_roots() {
    let (_deployment, discovery_url, _state) = spawn_deployment(RootsAnswer::HiddenRoot).await;
    let (layer, key) = parked_connection(&discovery_url).await;
    let events = sign_in(&layer, &key).await;
    let connection = succeeded_connection(&events);
    assert!(matches!(
        connection.auth_state,
        ConnectionAuthState::Authenticated { .. }
    ));
    assert_eq!(
        connection.current_addresses,
        vec![Url::parse("omni://server/root").unwrap()]
    );
    let info = layer
        .root_info_for(
            &Url::parse("omni://server/root/alice/file.usd").unwrap(),
            &Extensions::new(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(info.visibility, ovstorage_plugin::AddressVisibility::Hidden);
    assert!(!info.visible);
}
