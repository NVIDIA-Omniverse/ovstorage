// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! End-to-end connection-lifecycle tests (RFC-0066).
//!
//! These drive the REAL auth paths — not synthetic errors:
//!
//! - an in-process tonic `CapabilitiesService` over a duplex channel provides
//!   the auth-gated `list_top_level_addresses` probe and a `list_services` data
//!   op (and records the bearer it actually received), and
//! - a `wiremock` OIDC provider (auth-config → discovery → token endpoint) backs
//!   the OAuth grants.
//!
//! Coverage:
//!
//! - C4 — warm-start (refresh-only bundle) mints a fresh access token during
//!   `validate` rather than sending an empty bearer.
//! - C17 — `validate` against a server that rejects the bearer does NOT report
//!   `Authenticated`.
//! - C3 — a successful interactive (device-code) sign-in installs the token into
//!   the shared `DiscoveryState`.
//! - C2 — a data op on a plugin-owned sign-in that gets `UNAUTHENTICATED` once,
//!   then succeeds, drives exactly one refresh + one retry via
//!   `ConnectionSet::with_recovery` through the real `map_status` chain.

mod support;

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use ovstorage_plugin::connection::{
    ConnectionAuthDriver, ConnectionSet, GrantPolicy, Obtained, ProbeOutcome,
};
use ovstorage_plugin::{
    AuthEvent, Capabilities, Connection, ConnectionAuthState, ConnectionId, ConnectionSource,
    ErrorCode, InteractiveAuthCapability, SecretBundle, SecretBytes, SecretValue, UserMetadata,
    oauth_secret_store,
};
use ovstorage_plugin_services_client::auth::{
    DiscoveryState, PersistRefresh, drive_interactive_login, fetch_auth_config, fetch_oidc_config,
};
use ovstorage_plugin_services_client::convert::map_status;
use ovstorage_plugin_services_client::driver::OmniverseStorageDriver;
use ovstorage_plugin_services_client::setup::CallDeadline;
use ovstorage_plugin_services_client::transport::OmniverseStorageTransport;
use ovstorage_services_protos::nvidia::omniverse::storage::capabilities::v1alpha as cap;
use tonic::transport::Channel;
use tonic::{Request, Response, Status};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

// ---- in-process gRPC CapabilitiesService mock -------------------------------

#[derive(Default)]
struct CapState {
    /// When true, `list_top_level_addresses` (the validate probe) rejects with
    /// UNAUTHENTICATED — used by C17.
    reject_top_level: bool,
    /// When true, the FIRST `list_services` call rejects with UNAUTHENTICATED;
    /// subsequent calls succeed — used by C2.
    fail_first_list_services: bool,
    /// When set, `list_top_level_addresses` awaits this before responding —
    /// lets a test hold the validate probe in flight.
    gate_top_level: Option<Arc<tokio::sync::Notify>>,
    /// Signals that the validate probe has reached the server.
    entered_top_level: Option<Arc<tokio::sync::Notify>>,
    top_level_calls: usize,
    list_services_calls: usize,
    /// The `authorization` header seen on the most recent probe call.
    last_top_level_bearer: Option<String>,
}

#[derive(Clone)]
struct FakeCapabilities {
    state: Arc<Mutex<CapState>>,
}

#[tonic::async_trait]
impl cap::capabilities_service_server::CapabilitiesService for FakeCapabilities {
    async fn list_services(
        &self,
        _req: Request<cap::ListServicesRequest>,
    ) -> std::result::Result<Response<cap::ListServicesResponse>, Status> {
        let reject = {
            let mut st = self.state.lock().unwrap();
            st.list_services_calls += 1;
            st.fail_first_list_services && st.list_services_calls == 1
        };
        if reject {
            return Err(Status::unauthenticated("bearer rejected"));
        }
        Ok(Response::new(cap::ListServicesResponse::default()))
    }

    async fn list_top_level_addresses(
        &self,
        req: Request<cap::ListTopLevelAddressesRequest>,
    ) -> std::result::Result<Response<cap::ListTopLevelAddressesResponse>, Status> {
        let (reject, gate, entered) = {
            let mut st = self.state.lock().unwrap();
            st.top_level_calls += 1;
            st.last_top_level_bearer = req
                .metadata()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            (
                st.reject_top_level,
                st.gate_top_level.clone(),
                st.entered_top_level.clone(),
            )
        };
        if let Some(entered) = entered {
            entered.notify_one();
        }
        if let Some(gate) = gate {
            gate.notified().await;
        }
        if reject {
            return Err(Status::unauthenticated("bearer rejected"));
        }
        Ok(Response::new(cap::ListTopLevelAddressesResponse {
            items: vec![cap::TopLevelAddressEntry {
                top_level_address: "omni://server/root/".into(),
            }],
        }))
    }

    async fn list_routes(
        &self,
        _req: Request<cap::ListRoutesRequest>,
    ) -> std::result::Result<Response<cap::ListRoutesResponse>, Status> {
        Ok(Response::new(cap::ListRoutesResponse::default()))
    }
}

/// Stand up the fake CapabilitiesService over an in-memory duplex stream and
/// return a connected `Channel` plus the shared behavior/state handle.
async fn spawn_capabilities(state: Arc<Mutex<CapState>>) -> Channel {
    let service = FakeCapabilities {
        state: state.clone(),
    };
    let (client, server) = tokio::io::duplex(64 * 1024);
    let mut server_io = Some(server);
    let server_task = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(cap::capabilities_service_server::CapabilitiesServiceServer::new(service))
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
    // Detach; the server shuts down when its duplex peer closes.
    drop(server_task);
    channel
}

// ---- wiremock OIDC provider -------------------------------------------------

/// Mock the OIDC discovery + token endpoints. Returns `(server, base_url)`; the
/// `base_url` doubles as the driver's discovery URL. The token endpoint always
/// mints `fresh-access` (+ a rotated refresh token).
async fn mock_oidc() -> (MockServer, String) {
    mock_oidc_minting(serde_json::json!({
        "access_token": "fresh-access",
        "token_type": "Bearer",
        "expires_in": 3600,
        "refresh_token": "rotated-refresh"
    }))
    .await
}

/// [`mock_oidc`] with the token endpoint answering every grant with `token`.
async fn mock_oidc_minting(token: serde_json::Value) -> (MockServer, String) {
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
        .respond_with(ResponseTemplate::new(200).set_body_json(token))
        .mount(&server)
        .await;

    // Device-code endpoint (RFC 8628): hands out a device code with a 1 s poll
    // interval; the very first token poll then succeeds against `/token`.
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

    (server, base)
}

fn build_driver(
    discovery_url: String,
    channel: Channel,
) -> (
    OmniverseStorageDriver,
    OmniverseStorageTransport,
    DiscoveryState,
) {
    let state = DiscoveryState::new("default");
    let transport = OmniverseStorageTransport::with_channel(channel, state.clone());
    let driver = OmniverseStorageDriver::new(
        Some(discovery_url),
        state.clone(),
        transport.clone(),
        reqwest::Client::new(),
        "",
        false,
    )
    .unwrap();
    (driver, transport, state)
}

fn conn(id: &str) -> Connection {
    conn_with_source(id, false)
}

fn conn_with_source(id: &str, persisted: bool) -> Connection {
    Connection {
        id: ConnectionId(id.into()),
        backend_kind: "omniverse-storage-service".into(),
        display_name: id.into(),
        source: ConnectionSource::Runtime { persisted },
        capabilities: Capabilities::empty(),
        current_addresses: Vec::new(),
        auth_state: ConnectionAuthState::AwaitingAuth {
            reason: ovstorage_plugin::AuthReason::NeverAuthenticated,
            last_attempt: None,
        },
        last_probed: None,
        user_metadata: UserMetadata::new(),
        owning_target: None,
        access_mode: None,
        visible: None,
        realm: None,
    }
}

async fn count_token_posts(server: &MockServer) -> usize {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.url.path() == "/token")
        .count()
}

/// Count `/token` POSTs whose form body carries a specific `grant_type` — lets a
/// test tell a `client_credentials` grant apart from a `refresh_token` grant
/// (both mint `fresh-access` at this mock endpoint).
async fn count_grant_posts(server: &MockServer, grant_type: &str) -> usize {
    let needle = format!("grant_type={grant_type}");
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.url.path() == "/token")
        .filter(|r| String::from_utf8_lossy(&r.body).contains(&needle))
        .count()
}

// ---- C4 ---------------------------------------------------------------------

/// C4: a keyring warm-start (refresh-token-only bundle, empty access token)
/// mints a fresh access token during `obtain` (on driver-private staging, never
/// the live cell), `verify`'s auth-gated probe carries that real bearer — never
/// an empty `Bearer ` — and `activate` lands it on the live cell.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn warm_start_mints_access_token_during_obtain() {
    let (oidc, discovery_url) = mock_oidc().await;
    let state_handle = Arc::new(Mutex::new(CapState::default()));
    let channel = spawn_capabilities(state_handle.clone()).await;
    let (driver, _transport, disco) = build_driver(discovery_url, channel);

    // Warm-continue shape: refresh token, but NO access token yet.
    let warm = oauth_secret_store::oauth_bundle("", Some("stored-refresh"), None);
    let obtained = driver
        .obtain(&warm, GrantPolicy::AllowConsuming, None)
        .await
        .expect("obtain ok");

    let Obtained::Bearer {
        credentials: effective,
        ..
    } = obtained
    else {
        panic!("warm-start with a valid refresh token must obtain a bearer, got {obtained:?}");
    };
    // The effective bundle carries a freshly-minted access token — the refresh
    // grant ran on PRIVATE staging, so the live cell is still untouched here.
    match effective.fields.get("oauth") {
        Some(ovstorage_plugin::SecretValue::OAuthToken { token, .. }) => assert_eq!(
            token.0, b"fresh-access",
            "obtain must mint a real access token from the refresh grant"
        ),
        other => panic!("expected an oauth bundle on the effective creds, got {other:?}"),
    }
    assert!(
        disco.access_token().await.is_none(),
        "obtain grants on private staging; the live cell is untouched until activate"
    );

    // verify accepts the bearer, and its auth-gated probe carried that real
    // bearer (not an empty one) over an ephemeral transport.
    driver.verify(&effective, None).await.expect("verify ok");
    let bearer = state_handle.lock().unwrap().last_top_level_bearer.clone();
    assert_eq!(
        bearer.as_deref(),
        Some("Bearer fresh-access"),
        "the auth-gated verify probe must send the minted bearer"
    );

    // activate lands the proven bundle on the live cell (the transport reads it).
    driver
        .activate(&effective, driver.identity_gen())
        .await
        .expect("activate ok");
    assert_eq!(
        disco.access_token().await.as_deref(),
        Some("fresh-access"),
        "activate installs the minted bearer on the live cell"
    );
    assert!(
        count_token_posts(&oidc).await >= 1,
        "a token grant happened"
    );
}

// ---- C17 --------------------------------------------------------------------

/// C17 (round-2, 3537943264): even though the OAuth grant succeeds, if the
/// backend rejects the bearer (`list_top_level_addresses` → UNAUTHENTICATED)
/// the connection must NOT authenticate. `obtain` mints a bearer, but `verify`
/// surfaces the ORIGINAL probe error (`Err`) — so `ConnectionSet` reports
/// rejected credentials as a failed grant rather than a false success, and the
/// bring-up path classifies this `Err` and parks the connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_probe_rejection_does_not_authenticate() {
    let (_oidc, discovery_url) = mock_oidc().await;
    let state_handle = Arc::new(Mutex::new(CapState {
        reject_top_level: true,
        ..CapState::default()
    }));
    let channel = spawn_capabilities(state_handle.clone()).await;
    let (driver, _transport, _disco) = build_driver(discovery_url, channel);

    // A refresh token is present, so the token grant succeeds and a bearer is
    // minted — but the backend rejects it.
    let creds = oauth_secret_store::oauth_bundle("", Some("stored-refresh"), None);
    let obtained = driver
        .obtain(&creds, GrantPolicy::AllowConsuming, None)
        .await
        .expect("the refresh grant mints a bearer");
    let Obtained::Bearer {
        credentials: effective,
        ..
    } = obtained
    else {
        panic!("a valid refresh token must obtain a bearer, got {obtained:?}");
    };

    let err = driver
        .verify(&effective, None)
        .await
        .expect_err("a server-rejected bearer must surface Err from verify");
    assert!(
        matches!(
            err.code(),
            ErrorCode::AuthRequired | ErrorCode::AuthExpired | ErrorCode::PermissionDenied
        ),
        "probe rejection surfaces a credential/authz-class error, got {err:?}"
    );
    assert!(
        state_handle.lock().unwrap().top_level_calls >= 1,
        "verify must actually probe the backend"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_a_read_during_refresh_retains_the_successor_credential() {
    use ovstorage_plugin::{AuthenticateRequest, CancellationToken, ConfigValue, ReadRequest};
    use wiremock::matchers::body_string_contains;

    let objects = support::FakeStorageObjects::new("id", "id", "http://localhost/object", 0);
    objects.set_read_from_address_error_after_metadata(tonic::Code::Unauthenticated);
    let storage = support::deployment_with_objects(objects.clone()).await;
    let (oidc, discovery_url) = mock_oidc().await;
    let ConfigValue::String(endpoint) = &storage["address"] else {
        panic!("expected a storage endpoint")
    };
    Mock::given(method("GET"))
        .and(path("/api/v1/services"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "services": [{"type": "storage", "name": "storage", "id": "storage", "grpc": endpoint}]
        })))
        .mount(&oidc)
        .await;
    let config = [("address".into(), ConfigValue::String(discovery_url))].into();
    let (layer, key) = support::connected_layer("rotation", config, "initial-bearer").await;
    let events = layer
        .authenticate_connection(
            ovstorage_plugin::Request::new(AuthenticateRequest {
                key,
                capability: InteractiveAuthCapability::Headless,
                auto_open_browser: false,
            }),
            None,
        )
        .await
        .unwrap();
    let events =
        tokio::task::spawn_blocking(move || events.collect::<ovstorage_plugin::Result<Vec<_>>>())
            .await
            .unwrap()
            .unwrap();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AuthEvent::Succeeded { .. }))
    );

    // Cancel when the provider consumes the first refresh token, before the
    // connection has received the successor in the HTTP response.
    let cancel = CancellationToken::new();
    let cancel_at_grant = cancel.clone();
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("refresh_token=rotated-refresh"))
        .respond_with(move |_: &wiremock::Request| {
            cancel_at_grant.cancel();
            ResponseTemplate::new(200)
                .set_delay(Duration::from_millis(25))
                .set_body_json(serde_json::json!({
                    "access_token": "successor-access", "token_type": "Bearer",
                    "expires_in": 3600, "refresh_token": "successor-refresh"
                }))
        })
        .with_priority(1)
        .expect(1)
        .mount(&oidc)
        .await;
    let read = || {
        ovstorage_plugin::Request::new(ReadRequest {
            address: format!("{}object", support::ROOT).parse().unwrap(),
            options: Default::default(),
        })
    };
    let error = layer.read(read(), Some(cancel)).await.unwrap_err();
    assert_eq!(error.code(), ErrorCode::Cancelled);

    // A second reader also hits UNAUTHENTICATED. Only a grant using the
    // successor refresh token releases it to see the object's NotFound.
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("refresh_token=successor-refresh"))
        .respond_with(move |_: &wiremock::Request| {
            objects.set_read_from_address_error_after_metadata(tonic::Code::NotFound);
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "next-access", "token_type": "Bearer", "expires_in": 3600
            }))
        })
        .with_priority(1)
        .expect(1)
        .mount(&oidc)
        .await;
    assert_eq!(
        layer.read(read(), None).await.unwrap_err().code(),
        ErrorCode::NotFound
    );
}

// ---- C2 ---------------------------------------------------------------------

/// C2: a data op on a plugin-owned sign-in that hits `UNAUTHENTICATED` once
/// then succeeds is recovered by `ConnectionSet::with_recovery` — exactly one
/// refresh + one retry — driving the real gRPC → `map_status` → `classify` →
/// refresh chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn data_path_unauthenticated_triggers_single_refresh_and_retry() {
    let (oidc, discovery_url) = mock_oidc().await;
    let state_handle = Arc::new(Mutex::new(CapState::default()));
    let channel = spawn_capabilities(state_handle.clone()).await;
    let (driver, transport, _disco) = build_driver(discovery_url, channel);

    let set = Arc::new(ConnectionSet::<OmniverseStorageDriver>::with_defaults());
    let id = ConnectionId("c1".into());
    let auth_state = set
        .add_connection(conn("c1"), Arc::new(driver), SecretBundle::default(), None)
        .await
        .expect("add_connection ok");
    assert!(
        matches!(auth_state, ConnectionAuthState::AwaitingAuth { .. }),
        "empty credentials park until sign-in, got {auth_state:?}"
    );
    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Headless, None)
        .await
        .expect("interactive flow starts");
    let events =
        tokio::task::spawn_blocking(move || stream.collect::<ovstorage_plugin::Result<Vec<_>>>())
            .await
            .unwrap()
            .expect("interactive flow completes without errors");
    assert!(
        events
            .iter()
            .any(|event| matches!(event, AuthEvent::Succeeded { .. })),
        "device-code flow must reach Succeeded: {events:?}"
    );
    assert!(matches!(
        set.auth_state(&id),
        Some(ConnectionAuthState::Authenticated { .. })
    ));
    assert_eq!(
        count_grant_posts(&oidc, "refresh_token").await,
        0,
        "sign-in uses the device grant; only recovery must refresh"
    );
    {
        let mut state = state_handle.lock().unwrap();
        state.fail_first_list_services = true;
        state.list_services_calls = 0;
    }

    // The data op: `list_services` fails UNAUTHENTICATED the first time, then
    // succeeds. `with_recovery` must refresh once and retry once.
    let transport = transport.clone();
    let result = set
        .with_recovery(&id, || {
            let transport = transport.clone();
            async move {
                let mut client = transport.capabilities_client().await?;
                client
                    .list_services(Request::new(cap::ListServicesRequest {}))
                    .await
                    .map(|r| r.into_inner())
                    .map_err(map_status)
            }
        })
        .await;

    assert!(result.is_ok(), "op ultimately succeeds after recovery");
    assert_eq!(
        state_handle.lock().unwrap().list_services_calls,
        2,
        "exactly one failed attempt + one retry"
    );
    assert_eq!(
        count_grant_posts(&oidc, "refresh_token").await,
        1,
        "exactly one refresh grant during recovery"
    );
    assert!(
        matches!(
            set.auth_state(&id).unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ),
        "connection stays authenticated after recovery"
    );
}

// ---- C3 ---------------------------------------------------------------------

/// C3: a successful interactive (device-code) sign-in installs the minted token
/// into the shared `DiscoveryState`, so the transport interceptor sends the new
/// bearer on the next RPC (and `wait_for_token` unblocks) — rather than the
/// connection succeeding on paper while every RPC still fails UNAUTHENTICATED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_success_installs_token_into_discovery_state() {
    let (_oidc, discovery_url) = mock_oidc().await;
    let state_handle = Arc::new(Mutex::new(CapState::default()));
    let channel = spawn_capabilities(state_handle).await;
    let (driver, _transport, disco) = build_driver(discovery_url, channel);

    // Before sign-in the shared token cell is empty.
    assert!(disco.access_token().await.is_none());

    let stream = driver
        .interactive(conn("c1"), InteractiveAuthCapability::Headless, None)
        .await
        .expect("interactive flow starts");
    // Drain the (sync) event stream to completion on a blocking thread; the last
    // event is `Succeeded`, and our fix installs the token before forwarding it.
    let events = tokio::task::spawn_blocking(move || {
        stream
            .filter_map(std::result::Result::ok)
            .collect::<Vec<_>>()
    })
    .await
    .unwrap();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AuthEvent::Succeeded { .. })),
        "device-code flow must reach Succeeded"
    );

    // C3: the minted access token landed on the shared DiscoveryState.
    assert_eq!(
        disco.access_token().await.as_deref(),
        Some("fresh-access"),
        "interactive Succeeded must install the token into DiscoveryState"
    );
    // A caller blocked in `wait_for_token` now unblocks promptly.
    tokio::time::timeout(Duration::from_secs(2), disco.wait_for_token())
        .await
        .expect("wait_for_token unblocks after interactive success");
}

// ---- round-2: DiscoveryState / flow-thread token-lifecycle rework -----------

/// 3537943586 + 3539838239 (reshaped): the concern the old live-cell staging +
/// `restore_access_only_if_current` rollback machinery solved is now gone by
/// construction — `obtain` grants on driver-PRIVATE staging and `verify` probes
/// over an EPHEMERAL transport, so a rejected candidate never touches the live
/// cell in the first place. A concurrent RPC / subsequent op keeps the
/// prior-good bearer with nothing to roll back. (The deleted test also asserted
/// the rotated refresh successor was retained; that is moot now — no rotation
/// ever lands on the live cell pre-`activate`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_candidate_leaves_live_cell_untouched() {
    let (_oidc, discovery_url) = mock_oidc().await;
    let state_handle = Arc::new(Mutex::new(CapState::default()));
    let channel = spawn_capabilities(state_handle.clone()).await;
    let (driver, _transport, disco) = build_driver(discovery_url, channel);

    // A prior-good bearer is already live on the transport.
    disco
        .install_tokens(
            "prior-good".into(),
            Some("prior-refresh".into()),
            Some(Duration::from_secs(3600)),
        )
        .await;

    // The backend will reject the candidate bearer the grant mints.
    state_handle.lock().unwrap().reject_top_level = true;
    let creds = oauth_secret_store::oauth_bundle("", Some("candidate-refresh"), None);
    // obtain grants on PRIVATE staging; verify probes on an EPHEMERAL transport.
    let obtained = driver
        .obtain(&creds, GrantPolicy::AllowConsuming, None)
        .await
        .expect("the refresh grant mints a bearer");
    let Obtained::Bearer {
        credentials: effective,
        ..
    } = obtained
    else {
        panic!("a valid refresh token must obtain a bearer, got {obtained:?}");
    };
    assert!(
        driver.verify(&effective, None).await.is_err(),
        "the backend rejects the candidate bearer"
    );

    // The live cell was NEVER touched — no candidate was staged onto it, so the
    // prior-good access + refresh remain exactly as they were (no rollback).
    assert_eq!(
        disco.access_token().await.as_deref(),
        Some("prior-good"),
        "obtain/verify never stage onto the live cell, so the prior-good bearer stands"
    );
    assert_eq!(
        disco.refresh_token().await.as_deref(),
        Some("prior-refresh"),
        "the live refresh token is untouched — nothing rotated on the live cell"
    );
}

/// 3537944750 / 3539557310 / 3539558503: a superseded (slow / abandoned)
/// interactive flow must NOT overwrite a newer IDENTITY-changing credential
/// update that landed on the shared cell while the user was signing in — and
/// the losing flow forwards `Succeeded { credentials: None }` so the generic
/// lifecycle does not commit/persist the superseded bundle either (entry and
/// keyring stay consistent with the winning update).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn superseded_interactive_flow_does_not_overwrite_newer_update() {
    let (_oidc, discovery_url) = mock_oidc().await;
    let state_handle = Arc::new(Mutex::new(CapState::default()));
    let channel = spawn_capabilities(state_handle).await;
    let (driver, _transport, disco) = build_driver(discovery_url, channel);

    // Start the device-code flow (it polls /token only after a 1s interval).
    let stream = driver
        .interactive(conn("c1"), InteractiveAuthCapability::Headless, None)
        .await
        .expect("interactive flow starts");
    // Before the flow's first token poll, a NEWER identity-changing update
    // lands (e.g. another interactive sign-in / an explicit credential update).
    disco
        .replace_tokens(
            "newer-access".into(),
            Some("newer-refresh".into()),
            Some(Duration::from_secs(3600)),
        )
        .await;
    let events = tokio::task::spawn_blocking(move || {
        stream
            .filter_map(std::result::Result::ok)
            .collect::<Vec<_>>()
    })
    .await
    .unwrap();
    let succeeded = events
        .iter()
        .find_map(|e| match e {
            AuthEvent::Succeeded { credentials, .. } => Some(credentials.clone()),
            _ => None,
        })
        .expect("device-code flow must reach Succeeded");
    // 3539558503: the losing flow hands NO bundle to the lifecycle, so the
    // adapter cannot commit or persist the superseded tokens.
    assert!(
        succeeded.is_none(),
        "a superseded flow must forward Succeeded without credentials"
    );
    // The superseded flow did NOT clobber the newer update.
    assert_eq!(
        disco.access_token().await.as_deref(),
        Some("newer-access"),
        "a superseded interactive flow must not overwrite a newer credential update"
    );
    assert_eq!(
        disco.refresh_token().await.as_deref(),
        Some("newer-refresh")
    );
}

/// 3539557310: a routine SAME-IDENTITY refresh grant (`install_tokens` merge)
/// completing during the minutes-long sign-in must NOT trip the supersession
/// guard — the freshly-minted sign-in tokens still win, end-to-end through the
/// `ConnectionSet` (transport + entry stay consistent).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_identity_refresh_mid_flow_does_not_supersede_sign_in() {
    let (_oidc, discovery_url) = mock_oidc().await;
    let state_handle = Arc::new(Mutex::new(CapState::default()));
    let channel = spawn_capabilities(state_handle).await;
    let (driver, _transport, disco) = build_driver(discovery_url, channel);

    // Registered connection with currently-valid creds (no grant at bring-up).
    let set = Arc::new(ConnectionSet::<OmniverseStorageDriver>::with_defaults());
    let id = ConnectionId("c1".into());
    let initial = oauth_secret_store::oauth_bundle(
        "initial-access",
        Some("stored-refresh"),
        Some(SystemTime::now() + Duration::from_secs(3600)),
    );
    set.add_connection(conn("c1"), Arc::new(driver), initial, None)
        .await
        .expect("add_connection ok");

    let stream = set
        .authenticate(&id, InteractiveAuthCapability::Headless, None)
        .await
        .expect("interactive flow starts");
    // A background refresh of the SAME identity lands mid-sign-in (merge-style
    // install, as `drive_refresh_token_grant` performs).
    disco
        .install_tokens(
            "mid-flight-refresh".into(),
            None,
            Some(Duration::from_secs(3600)),
        )
        .await;
    let events = tokio::task::spawn_blocking(move || {
        stream
            .filter_map(std::result::Result::ok)
            .collect::<Vec<_>>()
    })
    .await
    .unwrap();
    let succeeded = events
        .iter()
        .find_map(|e| match e {
            AuthEvent::Succeeded { credentials, .. } => Some(credentials.clone()),
            _ => None,
        })
        .expect("flow reaches Succeeded");
    assert!(
        succeeded.is_none(),
        "ConnectionSet consumes the internal persistence bundle before forwarding success"
    );
    // The sign-in tokens won on the live transport cell...
    assert_eq!(
        disco.access_token().await.as_deref(),
        Some("fresh-access"),
        "the sign-in tokens must win over a same-identity mid-flight refresh"
    );
    // ...and the ConnectionSet entry committed the same interactive bundle.
    let entry_creds = set.credentials(&id).expect("entry present");
    match entry_creds.fields.get("oauth") {
        Some(ovstorage_plugin::SecretValue::OAuthToken { refresh, .. }) => {
            assert_eq!(
                refresh.as_ref().map(|r| r.0.clone()),
                Some(b"rotated-refresh".to_vec()),
                "entry credentials carry the interactive refresh token"
            );
        }
        other => panic!("expected an oauth bundle on the entry, got {other:?}"),
    }
}

/// 3539558775 (reshaped): a credential update landing on the LIVE cell while a
/// `verify` probe is still in flight must be preserved — `verify` runs over an
/// EPHEMERAL transport bound to its own private state, so it can never wipe or
/// roll back a concurrent live-cell write (the old conditional-restore skip
/// machinery this exercised is deleted; the property is now structural).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_update_during_verify_is_preserved() {
    let (_oidc, discovery_url) = mock_oidc().await;
    let gate = Arc::new(tokio::sync::Notify::new());
    let state_handle = Arc::new(Mutex::new(CapState {
        reject_top_level: true,
        gate_top_level: Some(gate.clone()),
        ..CapState::default()
    }));
    let channel = spawn_capabilities(state_handle.clone()).await;
    let (driver, _transport, disco) = build_driver(discovery_url, channel);

    disco
        .install_tokens(
            "prior-good".into(),
            Some("prior-refresh".into()),
            Some(Duration::from_secs(3600)),
        )
        .await;

    // obtain the candidate bearer (on private staging), then run verify — whose
    // backend probe BLOCKS on the gate.
    let creds = oauth_secret_store::oauth_bundle("", Some("candidate-refresh"), None);
    let obtained = driver
        .obtain(&creds, GrantPolicy::AllowConsuming, None)
        .await
        .expect("the refresh grant mints a bearer");
    let Obtained::Bearer {
        credentials: effective,
        ..
    } = obtained
    else {
        panic!("a valid refresh token must obtain a bearer, got {obtained:?}");
    };
    let disco2 = disco.clone();
    let verify = tokio::spawn(async move {
        let driver = driver;
        driver.verify(&effective, None).await
    });
    // Wait until the verify probe is in flight (the RPC reached the fake service).
    loop {
        if state_handle.lock().unwrap().top_level_calls >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // A NEWER identity-changing update lands on the LIVE cell while verify blocks.
    disco2
        .replace_tokens(
            "newer-access".into(),
            Some("newer-refresh".into()),
            Some(Duration::from_secs(3600)),
        )
        .await;
    gate.notify_waiters(); // verify probe resumes → rejects the candidate
    let result = verify.await.unwrap();
    assert!(result.is_err(), "the candidate is rejected");
    // verify used an ephemeral transport, so the concurrent live-cell update is
    // untouched — it never regressed to the candidate or the prior-good bearer.
    assert_eq!(
        disco.access_token().await.as_deref(),
        Some("newer-access"),
        "verify must not disturb a credential update that landed on the live cell"
    );
    assert_eq!(
        disco.refresh_token().await.as_deref(),
        Some("newer-refresh")
    );
}

/// 3539558624: `remove_connection` cancels the entry's lifecycle token, and the
/// interactive flow thread fences its durable persist on it — a sign-in
/// completing after removal must not re-write the secret removal just deleted
/// (and must not land tokens on the transport either).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remove_during_interactive_flow_does_not_persist() {
    let (_oidc, discovery_url) = mock_oidc().await;
    let state = DiscoveryState::new("default");
    let http = reqwest::Client::new();
    let auth_config = fetch_auth_config(&http, &discovery_url, CallDeadline::Unbounded)
        .await
        .unwrap();
    state.install_auth_config(auth_config.clone()).await;
    let oidc = fetch_oidc_config(&http, &auth_config, CallDeadline::Unbounded)
        .await
        .unwrap();
    state.install_oidc_config(oidc).await;

    let persisted = Arc::new(AtomicBool::new(false));
    let p = persisted.clone();
    let persist: PersistRefresh = Arc::new(
        move |_access: &str,
              _rt: Option<String>,
              _expires_at: Option<SystemTime>,
              _generation: u64| {
            p.store(true, Ordering::SeqCst);
            Ok(())
        },
    );

    // The liveness token stands in for the ConnectionSet entry token that
    // `remove_connection` cancels (ConnectionSet::authenticate wires a child of
    // the entry token through the driver into this parameter).
    let liveness = ovstorage_plugin::CancellationToken::new();
    let stream = drive_interactive_login(
        &state,
        conn("c1"),
        InteractiveAuthCapability::Headless,
        persist,
        Some(liveness.clone()),
    )
    .await
    .expect("interactive flow starts");
    // The connection is removed while the user is mid-sign-in (device poll
    // fires only after the 1s interval).
    liveness.cancel();

    let events = tokio::task::spawn_blocking(move || {
        stream
            .filter_map(std::result::Result::ok)
            .collect::<Vec<_>>()
    })
    .await
    .unwrap();
    let succeeded = events
        .iter()
        .find_map(|e| match e {
            AuthEvent::Succeeded { credentials, .. } => Some(credentials.clone()),
            _ => None,
        })
        .expect("flow still completes");
    assert!(
        succeeded.is_none(),
        "a removed connection's flow forwards Succeeded without credentials"
    );
    assert!(
        !persisted.load(Ordering::SeqCst),
        "no durable write after remove_connection deleted the secret"
    );
    assert!(
        state.access_token().await.is_none(),
        "no tokens installed on the transport for a removed connection"
    );
}

/// 3537944901: interactive success REPLACES a prior client-credentials identity
/// — it clears the cached M2M grant and overwrites the refresh slot — so a later
/// `refresh` drives the interactive refresh-token grant and cannot silently
/// revert to the previous service identity.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_replaces_client_credentials_identity_no_revert() {
    let (_oidc, discovery_url) = mock_oidc().await;
    let state_handle = Arc::new(Mutex::new(CapState::default()));
    let channel = spawn_capabilities(state_handle).await;
    let (driver, _transport, disco) = build_driver(discovery_url, channel);

    // Prior machine-to-machine identity cached on the state.
    disco
        .set_client_credentials("m2m-id".into(), "m2m-secret".into())
        .await;
    assert!(disco.client_credentials().await.is_some());

    // Interactive sign-in.
    let stream = driver
        .interactive(conn("c1"), InteractiveAuthCapability::Headless, None)
        .await
        .expect("interactive flow starts");
    let events = tokio::task::spawn_blocking(move || {
        stream
            .filter_map(std::result::Result::ok)
            .collect::<Vec<_>>()
    })
    .await
    .unwrap();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AuthEvent::Succeeded { .. }))
    );

    // The M2M grant was cleared and the refresh slot is the interactive one.
    assert!(
        disco.client_credentials().await.is_none(),
        "interactive success must clear the cached client-credentials grant"
    );
    assert_eq!(
        disco.refresh_token().await.as_deref(),
        Some("rotated-refresh"),
        "interactive success overwrites the refresh slot with the interactive token"
    );

    // A subsequent refresh drives the REFRESH-TOKEN grant (M2M is gone), keeping
    // the interactive identity rather than reverting.
    driver
        .refresh(&SecretBundle::default(), None, 0)
        .await
        .expect("refresh via the interactive refresh-token grant succeeds");
    assert!(
        !disco.access_token().await.unwrap_or_default().is_empty(),
        "refresh keeps a live access token for the interactive identity"
    );
    assert!(
        disco.client_credentials().await.is_none(),
        "refresh must not resurrect the client-credentials identity"
    );
}

/// Durable persistence completes before the terminal `Succeeded` is
/// forwarded — the flow thread persists the refresh token synchronously ahead of
/// sending the event, so a process exit right after observing `Succeeded` cannot
/// lose the freshly-minted token.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interactive_persists_before_succeeded_is_observed() {
    let (_oidc, discovery_url) = mock_oidc().await;
    let state = DiscoveryState::new("default");
    let http = reqwest::Client::new();
    // Preload the config the flow needs (the driver normally does this).
    let auth_config = fetch_auth_config(&http, &discovery_url, CallDeadline::Unbounded)
        .await
        .unwrap();
    state.install_auth_config(auth_config.clone()).await;
    let oidc = fetch_oidc_config(&http, &auth_config, CallDeadline::Unbounded)
        .await
        .unwrap();
    state.install_oidc_config(oidc).await;

    // Record the pair and its lease before publishing persistence completion.
    let persisted = Arc::new(AtomicBool::new(false));
    let seen_token: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let seen_expiry = Arc::new(Mutex::new(None));
    let lease_was_current = Arc::new(AtomicBool::new(false));
    let epoch: Arc<dyn ovstorage_plugin::oauth_secret_store::IdentityEpoch> =
        Arc::new(state.clone());
    let current = lease_was_current.clone();
    let e = seen_expiry.clone();
    let p = persisted.clone();
    let s = seen_token.clone();
    let persist: PersistRefresh = Arc::new(
        move |access: &str, rt: Option<String>, expires_at: Option<SystemTime>, generation: u64| {
            let lease = ovstorage_plugin::oauth_secret_store::IdentityLease::at_generation(
                &epoch, generation,
            );
            current.store(lease.is_current(), Ordering::SeqCst);
            assert_eq!(access, "fresh-access");
            *s.lock().unwrap() = rt;
            *e.lock().unwrap() = expires_at;
            p.store(true, Ordering::SeqCst);
            Ok(())
        },
    );

    let stream = drive_interactive_login(
        &state,
        conn("c1"),
        InteractiveAuthCapability::Headless,
        persist,
        None,
    )
    .await
    .expect("interactive flow starts");

    let persisted_at_succeeded = persisted.clone();
    let observed = tokio::task::spawn_blocking(move || {
        let mut ok = false;
        for event in stream.filter_map(std::result::Result::ok) {
            if matches!(event, AuthEvent::Succeeded { .. }) {
                // Persist MUST have already run by the time Succeeded is observed.
                ok = persisted_at_succeeded.load(Ordering::SeqCst);
            }
        }
        ok
    })
    .await
    .unwrap();

    assert!(
        observed,
        "persistence must complete before the terminal Succeeded is forwarded"
    );
    assert!(
        lease_was_current.load(Ordering::SeqCst),
        "the persisted pair must belong to the flow's current lease"
    );
    assert!(
        seen_expiry
            .lock()
            .unwrap()
            .is_some_and(|at| at > SystemTime::now())
    );
    assert_eq!(
        seen_token.lock().unwrap().as_deref(),
        Some("rotated-refresh"),
        "the persisted token is the interactively-minted refresh token"
    );
}

/// The persist hook receives the committed pair and a current lease anchored
/// to the identity generation produced by this interactive flow.
#[tokio::test]
async fn interactive_hands_its_persist_hook_a_lease_that_is_current() {
    let (_oidc, discovery_url) = mock_oidc().await;
    let state = DiscoveryState::new("default");
    let http = reqwest::Client::new();
    let auth_config = fetch_auth_config(&http, &discovery_url, CallDeadline::Unbounded)
        .await
        .unwrap();
    state.install_auth_config(auth_config.clone()).await;
    let oidc = fetch_oidc_config(&http, &auth_config, CallDeadline::Unbounded)
        .await
        .unwrap();
    state.install_oidc_config(oidc).await;

    let epoch: Arc<dyn ovstorage_plugin::oauth_secret_store::IdentityEpoch> =
        Arc::new(state.clone());
    let lease_was_current = Arc::new(AtomicBool::new(false));
    let observed = lease_was_current.clone();
    let epoch_for_hook = Arc::clone(&epoch);
    let seen_token: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let token_for_hook = seen_token.clone();
    let persist: PersistRefresh = Arc::new(
        move |access: &str,
              rt: Option<String>,
              _expires_at: Option<SystemTime>,
              generation: u64| {
            let lease = ovstorage_plugin::oauth_secret_store::IdentityLease::at_generation(
                &epoch_for_hook,
                generation,
            );
            observed.store(lease.is_current(), Ordering::SeqCst);
            assert_eq!(access, "fresh-access");
            *token_for_hook.lock().unwrap() = rt;
            Ok(())
        },
    );

    let stream = drive_interactive_login(
        &state,
        conn("c1"),
        InteractiveAuthCapability::Headless,
        persist,
        None,
    )
    .await
    .expect("interactive flow starts");

    let succeeded = tokio::task::spawn_blocking(move || {
        stream.filter_map(std::result::Result::ok).any(|event| {
            matches!(
                event,
                AuthEvent::Succeeded {
                    credentials: Some(_),
                    ..
                }
            )
        })
    })
    .await
    .unwrap();

    assert!(
        succeeded,
        "the sign-in succeeds and publishes its credentials"
    );
    assert_eq!(
        seen_token.lock().unwrap().as_deref(),
        Some("rotated-refresh"),
        "the hook persists the pair's refresh token"
    );
    assert!(
        lease_was_current.load(Ordering::SeqCst),
        "a flow that just won must hold a lease it can write under; anchoring \
         where the flow started refuses every sign-in, since its own commit \
         advanced the generation",
    );
}

/// 3539557932: a STALE warm token at bring-up must not permanently kill root
/// discovery. Pre-fix, the warm-continue placeholder (`Some("")`) satisfied
/// `wait_for_token`, so the one-shot root watcher probed with an empty bearer,
/// failed, and exited — a later interactive success then yielded an
/// `Authenticated` connection with NO routes. Now the empty bearer does not
/// release the watcher (and the failed candidate is rolled off the cell), so
/// the watcher survives until the interactive sign-in installs a real token,
/// then discovers the roots — the connection is routable after sign-in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_warm_start_interactive_success_restores_root_discovery() {
    use futures::StreamExt;
    use ovstorage_plugin_services_client::OmniverseStorageBackend;

    // OIDC provider whose FIRST token grant fails `invalid_grant` (the stale
    // warm refresh token); later grants (the interactive flow) succeed.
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
    // First /token POST: the stale warm grant → 400 invalid_grant.
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(
            ResponseTemplate::new(400)
                .set_body_json(serde_json::json!({ "error": "invalid_grant" })),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    // Subsequent /token POSTs (the interactive flow) succeed.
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

    let state_handle = Arc::new(Mutex::new(CapState::default()));
    let channel = spawn_capabilities(state_handle).await;
    let (driver, transport, disco) = build_driver(base.clone(), channel);
    let backend = Arc::new(OmniverseStorageBackend::new(
        base.clone(),
        Capabilities::empty(),
        transport.clone(),
    ));

    // Stale warm bring-up: the refresh grant fails → obtain reports interactive
    // sign-in is required, and (because obtain grants on private staging) the
    // live cell is never touched by the dead warm placeholder.
    let warm = oauth_secret_store::oauth_bundle("", Some("stale-refresh"), None);
    let obtained = driver
        .obtain(&warm, GrantPolicy::AllowConsuming, None)
        .await
        .expect("obtain maps");
    assert!(
        matches!(obtained, Obtained::AwaitingInteractive { .. }),
        "a stale warm token parks for interactive sign-in, got {obtained:?}"
    );
    assert!(
        disco.access_token().await.is_none(),
        "obtain grants on private staging; the failed warm candidate never touches the live cell"
    );

    // The root watcher must STAY BLOCKED (no empty-bearer probe-and-die).
    let watcher = tokio::spawn(async move { backend.watch_address_roots(None).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !watcher.is_finished(),
        "the root watcher must wait for a real token, not probe with an empty bearer"
    );

    // Interactive sign-in succeeds and installs a real token.
    let stream = driver
        .interactive(conn("c1"), InteractiveAuthCapability::Headless, None)
        .await
        .expect("interactive flow starts");
    let events = tokio::task::spawn_blocking(move || {
        stream
            .filter_map(std::result::Result::ok)
            .collect::<Vec<_>>()
    })
    .await
    .unwrap();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AuthEvent::Succeeded { .. })),
        "device-code flow must reach Succeeded"
    );

    // The watcher now unblocks and discovers the roots — routable again.
    let mut roots_stream = tokio::time::timeout(Duration::from_secs(5), watcher)
        .await
        .expect("watcher unblocks after interactive success")
        .unwrap()
        .expect("watch_address_roots opens");
    match tokio::time::timeout(Duration::from_secs(5), roots_stream.next()).await {
        Ok(Some(Ok(ovstorage_plugin::AddressRootsChange::Snapshot(roots)))) => {
            assert_eq!(roots.len(), 1, "the discovered root is advertised");
            assert_eq!(roots[0].address.as_str(), "omni://server/root/");
        }
        other => panic!("expected a roots Snapshot after sign-in, got {other:?}"),
    }
}

// ---- M2M (client_credentials) background-refresh regression ------------------

/// Build a machine-to-machine credential bundle: a `client_id` + `client_secret`
/// pair (stamped as `Bytes`, the SPI shape) and NO oauth token — the shape that
/// drives a `client_credentials` grant.
fn client_credentials_bundle(client_id: &str, client_secret: &str) -> SecretBundle {
    let mut creds = SecretBundle::default();
    creds.fields.insert(
        "client_id".into(),
        SecretValue::Bytes(SecretBytes(client_id.as_bytes().to_vec())),
    );
    creds.fields.insert(
        "client_secret".into(),
        SecretValue::Bytes(SecretBytes(client_secret.as_bytes().to_vec())),
    );
    creds
}

/// M2M regression: `obtain` grants on driver-PRIVATE staging, so the client-
/// credentials pair never reaches the live cell. The fix carries the pair through
/// in the effective bundle, and `refresh` re-seeds it — so a background /
/// data-path `refresh` re-drives the CLIENT-CREDENTIALS grant (which an M2M
/// connection needs) rather than falling through to a tokenless refresh-token
/// grant that would fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m2m_refresh_redrives_client_credentials_grant() {
    let (oidc, discovery_url) = mock_oidc().await;
    let state_handle = Arc::new(Mutex::new(CapState::default()));
    let channel = spawn_capabilities(state_handle).await;
    let (driver, _transport, disco) = build_driver(discovery_url, channel);

    // `obtain` mints an access token via the client_credentials grant on private
    // staging — the live cell is untouched, so it holds no cached pair yet.
    let creds = client_credentials_bundle("svc-id", "svc-secret");
    let obtained = driver
        .obtain(&creds, GrantPolicy::AllowConsuming, None)
        .await
        .expect("obtain ok");
    let Obtained::Bearer {
        credentials: effective,
        ..
    } = obtained
    else {
        panic!("an M2M grant must mint a bearer, got {obtained:?}");
    };
    // The effective bundle carries the replayable client-credentials pair through
    // (so the ConnectionSet entry keeps it in-memory for a later refresh).
    assert!(
        matches!(effective.fields.get("client_id"), Some(SecretValue::Bytes(b)) if b.0 == b"svc-id"),
        "obtain must carry the client_id through in the effective bundle"
    );
    assert!(
        matches!(effective.fields.get("client_secret"), Some(SecretValue::Bytes(b)) if b.0 == b"svc-secret"),
        "obtain must carry the client_secret through in the effective bundle"
    );
    assert!(
        disco.client_credentials().await.is_none(),
        "obtain grants on private staging; the live cell caches no pair yet"
    );
    assert_eq!(
        count_grant_posts(&oidc, "client_credentials").await,
        1,
        "obtain drove exactly one client_credentials grant"
    );
    assert_eq!(
        count_grant_posts(&oidc, "refresh_token").await,
        0,
        "an M2M bring-up drives no refresh-token grant"
    );

    // The regression: a background / data-path `refresh(&effective, None)` must
    // re-drive the CLIENT-CREDENTIALS grant (re-seeded from `current`), NOT a
    // refresh-token grant with no stored token.
    driver
        .refresh(&effective, None, 0)
        .await
        .expect("M2M refresh re-drives the client_credentials grant");
    assert!(
        disco.client_credentials().await.is_some(),
        "refresh re-seeds the client-credentials pair onto the live cell"
    );
    assert_eq!(
        count_grant_posts(&oidc, "client_credentials").await,
        2,
        "refresh re-drove the client_credentials grant, not a refresh-token grant"
    );
    assert_eq!(
        count_grant_posts(&oidc, "refresh_token").await,
        0,
        "refresh must NOT fall through to a (tokenless) refresh-token grant"
    );
    assert!(
        !disco.access_token().await.unwrap_or_default().is_empty(),
        "refresh keeps a live access token for the M2M identity"
    );
}

// ---- refresh grants on private staging, commits under the fence ------------

/// Regression: `refresh` runs its grant on driver-PRIVATE staging, not the
/// LIVE token cell (the transport interceptor's slot), and the live-cell
/// commit is fenced on the set-captured `expected_gen`. Without that
/// staging+fence an in-flight refresh could clobber a concurrent
/// interactive winner's bearer. A refresh carrying a STALE fence still
/// mints and returns its bundle (for the set-side fence), but the live
/// cell keeps the winner's tokens.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refresh_with_stale_identity_fence_does_not_clobber_live_cell() {
    let (_oidc, discovery_url) = mock_oidc().await;
    let state_handle = Arc::new(Mutex::new(CapState::default()));
    let channel = spawn_capabilities(state_handle).await;
    let (driver, _transport, disco) = build_driver(discovery_url, channel);

    // The refresh's identity capture happens BEFORE the interactive winner
    // lands (the race under test): capture the pre-sign-in generation.
    let stale_gen = disco.identity_generation();

    // A concurrent interactive sign-in wins the live cell and bumps
    // `identity_gen`.
    disco
        .replace_tokens("winner-access".into(), Some("winner-refresh".into()), None)
        .await;
    assert_ne!(disco.identity_generation(), stale_gen);

    // The in-flight M2M refresh completes with the stale fence: the grant
    // itself succeeds (on private staging) and the minted bundle is
    // returned, but the fenced live-cell commit must SKIP.
    let refreshed = driver
        .refresh(
            &client_credentials_bundle("svc-id", "svc-secret"),
            None,
            stale_gen,
        )
        .await
        .expect("the grant itself succeeds on private staging");
    assert!(
        matches!(
            refreshed.credentials.fields.get("oauth"),
            Some(SecretValue::OAuthToken { .. })
        ),
        "the minted bundle is still returned for the set-side fence"
    );
    assert_eq!(
        disco.access_token().await.as_deref(),
        Some("winner-access"),
        "a stale-fenced refresh must not clobber the interactive winner's bearer"
    );
    assert_eq!(
        disco.refresh_token().await.as_deref(),
        Some("winner-refresh"),
        "the winner's refresh token survives the stale-fenced commit"
    );
    assert!(
        disco.client_credentials().await.is_none(),
        "a stale-fenced M2M refresh must not cache the service pair over the winner"
    );
}

// ---- probe: refresh-token-only bundle is Unverifiable, consuming nothing -----

/// A refresh-token-only bundle can only reach a bearer via a CONSUMING
/// refresh-token grant, so `probe_connection` (which grants `NonConsumingOnly`)
/// must report `Unverifiable` and drive ZERO IdP token calls — it never burns
/// the one-time refresh token to test it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn probe_refresh_only_bundle_is_unverifiable_without_consuming() {
    let (oidc, discovery_url) = mock_oidc().await;
    let state_handle = Arc::new(Mutex::new(CapState::default()));
    let channel = spawn_capabilities(state_handle).await;
    let (driver, _transport, _disco) = build_driver(discovery_url, channel);

    let set = Arc::new(ConnectionSet::<OmniverseStorageDriver>::with_defaults());
    let rt_only = oauth_secret_store::oauth_bundle("", Some("stored-refresh"), None);
    let outcome = set
        .probe_connection(Arc::new(driver), rt_only, None)
        .await
        .expect("probe returns a verdict");
    assert!(
        matches!(outcome, ProbeOutcome::Unverifiable),
        "a refresh-token-only bundle cannot be probed without consuming, got {outcome:?}"
    );
    assert_eq!(
        count_token_posts(&oidc).await,
        0,
        "a WouldConsume probe refuses before any network work — zero token calls"
    );
}

/// D1: a NON-EMPTY but already-EXPIRED access token plus a refresh token can only
/// reach a fresh bearer via a CONSUMING refresh-token grant — the old
/// `would_consume_only` treated any non-empty access token as usable and let the
/// probe drive (and burn) the refresh grant. The fix reports `WouldConsume` (→
/// `Unverifiable`) and drives ZERO IdP token calls.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn probe_expired_access_with_refresh_is_unverifiable_without_consuming() {
    let (oidc, discovery_url) = mock_oidc().await;
    let state_handle = Arc::new(Mutex::new(CapState::default()));
    let channel = spawn_capabilities(state_handle).await;
    let (driver, _transport, _disco) = build_driver(discovery_url, channel);

    let set = Arc::new(ConnectionSet::<OmniverseStorageDriver>::with_defaults());
    // Non-empty access token, but expired 1s ago, plus a refresh token.
    let expired = oauth_secret_store::oauth_bundle(
        "expired-access",
        Some("rt"),
        Some(SystemTime::now() - Duration::from_secs(1)),
    );
    let outcome = set
        .probe_connection(Arc::new(driver), expired, None)
        .await
        .expect("probe returns a verdict");
    assert!(
        matches!(outcome, ProbeOutcome::Unverifiable),
        "an expired-access + refresh bundle cannot be probed without consuming, got {outcome:?}"
    );
    assert_eq!(
        count_token_posts(&oidc).await,
        0,
        "a WouldConsume probe never drives the refresh grant — zero token calls"
    );
}

// ---- M2M (data-path recovery): immediate silent grant after bring-up ---------

/// Mock OIDC whose `/token` endpoint issues NO refresh token — the correct shape
/// for a `client_credentials` grant (RFC 6749 §4.4.3). This makes
/// `has_silent_grant` depend SOLELY on the cached client-credentials pair, so the
/// M2M-recovery test actually exercises the pair caching (the default `mock_oidc` returns a
/// refresh token for every grant, which would mask the fix).
async fn mock_oidc_client_credentials_no_refresh() -> (MockServer, String) {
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
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "fresh-access",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;
    (server, base)
}

/// M2M recovery: after an M2M (`client_credentials`) bring-up, the
/// live cell must have the client-credentials pair cached IMMEDIATELY — via
/// `activate`, not just the first background refresh — so `has_silent_grant` is
/// true and a data-path `UNAUTHENTICATED` classifies as a recoverable credential.
/// `with_recovery` then re-drives the CLIENT-CREDENTIALS grant and retries. The
/// `/token` endpoint issues no refresh token, so this can ONLY pass if the pair
/// was cached (not because a spurious refresh token made `has_silent_grant` true).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m2m_bringup_caches_client_credentials_for_immediate_recovery() {
    let (oidc, discovery_url) = mock_oidc_client_credentials_no_refresh().await;
    let state_handle = Arc::new(Mutex::new(CapState {
        fail_first_list_services: true,
        ..CapState::default()
    }));
    let channel = spawn_capabilities(state_handle.clone()).await;
    let (driver, transport, disco) = build_driver(discovery_url, channel);

    let set = Arc::new(ConnectionSet::<OmniverseStorageDriver>::with_defaults());
    let id = ConnectionId("c1".into());
    let creds = {
        let mut creds = SecretBundle::default();
        creds.fields.insert(
            "client_id".into(),
            SecretValue::Bytes(SecretBytes(b"svc-id".to_vec())),
        );
        creds.fields.insert(
            "client_secret".into(),
            SecretValue::Bytes(SecretBytes(b"svc-secret".to_vec())),
        );
        creds
    };
    let auth_state = set
        .add_connection(conn("c1"), Arc::new(driver), creds, None)
        .await
        .expect("M2M add_connection ok");
    assert!(
        matches!(auth_state, ConnectionAuthState::Authenticated { .. }),
        "M2M bring-up authenticates, got {auth_state:?}"
    );
    // `activate` cached the client-credentials pair on the LIVE cell during
    // bring-up, so a silent grant is available IMMEDIATELY (no background refresh
    // has run — the token TTL is an hour).
    assert!(
        disco.client_credentials().await.is_some(),
        "M2M bring-up must cache the client-credentials pair on the live cell"
    );
    assert!(
        disco.has_silent_grant(),
        "has_silent_grant is true right after M2M bring-up (the fix's payoff)"
    );
    assert!(
        disco.refresh_token().await.is_none(),
        "the client_credentials grant issued no refresh token — the pair is the only silent grant"
    );
    assert_eq!(
        count_grant_posts(&oidc, "client_credentials").await,
        1,
        "exactly one client_credentials grant at bring-up"
    );

    // A data op hits UNAUTHENTICATED once. Because has_silent_grant is true, the
    // driver classifies it RecoverableCredential and `with_recovery` re-drives the
    // client_credentials grant, then the retry succeeds.
    let result = set
        .with_recovery(&id, || {
            let transport = transport.clone();
            async move {
                let mut client = transport.capabilities_client().await?;
                client
                    .list_services(Request::new(cap::ListServicesRequest {}))
                    .await
                    .map(|r| r.into_inner())
                    .map_err(map_status)
            }
        })
        .await;
    assert!(
        result.is_ok(),
        "M2M recovery re-drove the client_credentials grant and retried, got {result:?}"
    );
    assert_eq!(
        count_grant_posts(&oidc, "client_credentials").await,
        2,
        "data-path recovery re-drove the client_credentials grant"
    );
    assert_eq!(
        count_grant_posts(&oidc, "refresh_token").await,
        0,
        "an M2M recovery must never fall through to a refresh-token grant"
    );
}

/// A host access-only replacement cannot recover as the previous M2M principal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_access_replacement_does_not_regrant_the_previous_machine_identity() {
    let (oidc, discovery_url) = mock_oidc_client_credentials_no_refresh().await;
    let state = Arc::new(Mutex::new(CapState::default()));
    let channel = spawn_capabilities(state.clone()).await;
    let (driver, transport, disco) = build_driver(discovery_url, channel);
    let set = Arc::new(ConnectionSet::with_defaults());
    let id = ConnectionId("machine-to-host-access".into());
    assert!(matches!(
        set.add_connection(
            conn(&id.0),
            Arc::new(driver),
            client_credentials_bundle("old-service", "old-secret"),
            None,
        )
        .await
        .unwrap(),
        ConnectionAuthState::Authenticated { .. }
    ));
    assert_eq!(count_grant_posts(&oidc, "client_credentials").await, 1);

    assert!(matches!(
        set.update_credentials(
            &id,
            oauth_secret_store::oauth_bundle("host-access", None, None),
            None,
        )
        .await
        .unwrap(),
        ConnectionAuthState::Authenticated { .. }
    ));
    state.lock().unwrap().fail_first_list_services = true;
    let result = set
        .with_recovery(&id, || {
            let transport = transport.clone();
            async move {
                let mut client = transport.capabilities_client().await?;
                client
                    .list_services(Request::new(cap::ListServicesRequest {}))
                    .await
                    .map(|response| response.into_inner())
                    .map_err(map_status)
            }
        })
        .await;
    assert_eq!(result.unwrap_err().code(), ErrorCode::AuthRequired);
    assert_eq!(state.lock().unwrap().list_services_calls, 1);
    assert_eq!(count_grant_posts(&oidc, "client_credentials").await, 1);
    assert_eq!(count_grant_posts(&oidc, "refresh_token").await, 0);
    assert_eq!(disco.access_token().await.as_deref(), Some("host-access"));
}

/// Run the test at `path` (its full name in this binary) in a child process of
/// its own, and report whether the caller IS that child.
///
/// A registered host and the captured log are both process-wide, so a test that
/// registers one, or counts warnings, would otherwise see what concurrently
/// running tests did. The parent asserts the child passed and returns `false`;
/// the child returns `true` and runs the body.
fn in_isolated_child(path: &str) -> bool {
    if std::env::var("OVSTORAGE_PAIR_DRIVER_CHILD").as_deref() == Ok(path) {
        return true;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", path, "--nocapture"])
        .env("OVSTORAGE_PAIR_DRIVER_CHILD", path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child failed: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    false
}

/// Host-supplied bearers and the background refresh timer, and a credential
/// supplied to a deployment that publishes no auth-config.
///
/// The refresh timer is armed only for a credential the plugin can renew
/// itself: a refresh token it owns, or a `client_id`/`client_secret` pair. A
/// host-supplied access token is the host's to rotate, so it reports no expiry
/// and never parks on its own clock, whatever `expires_at` it arrived with.
///
/// Timing comes from a test-configured `refresh_skew` / `min_refresh_delay`:
/// an armed timer whose wakeup is already due fires after `min_refresh_delay`,
/// so waiting a few multiples of it is enough to observe one that should not
/// exist.
mod host_token_lifetime {
    use super::*;
    use ovstorage_plugin::connection::ConnectionSetConfig;

    const MIN_REFRESH_DELAY: Duration = Duration::from_millis(50);
    const NO_AUTH_CONFIG_WARNING: &str = "publishes no auth-config";

    fn short_timer_set(refresh_skew: Duration) -> Arc<ConnectionSet<OmniverseStorageDriver>> {
        Arc::new(ConnectionSet::new(ConnectionSetConfig {
            refresh_skew,
            min_refresh_delay: MIN_REFRESH_DELAY,
            ..Default::default()
        }))
    }

    /// One auth-gated call through the transport, returning the bearer the
    /// fixture server received with it.
    async fn probe_bearer(
        transport: &OmniverseStorageTransport,
        state: &Mutex<CapState>,
    ) -> Option<String> {
        let mut client = transport.capabilities_client().await.expect("client");
        client
            .list_top_level_addresses(Request::new(cap::ListTopLevelAddressesRequest::default()))
            .await
            .expect("the fixture server accepts the call");
        state.lock().unwrap().last_top_level_bearer.clone()
    }

    /// A discovery deployment whose `/api/v1/auth-config` answers 404, with a
    /// token endpoint mounted anyway so a stray grant would be counted.
    async fn mock_no_auth_config() -> (MockServer, String) {
        let server = MockServer::start().await;
        let base = server.uri();
        Mock::given(method("GET"))
            .and(path("/api/v1/auth-config"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "fresh-access",
                "token_type": "Bearer",
                "expires_in": 3600
            })))
            .mount(&server)
            .await;
        (server, base)
    }

    /// An access-only host bundle whose `expires_at` falls inside
    /// `refresh_skew` reports no expiry, arms no timer, and stays usable after
    /// both the skew window and the supplied expiry have passed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_access_token_with_near_expiry_stays_authenticated() {
        let refresh_skew = Duration::from_millis(300);
        let set = short_timer_set(refresh_skew);
        let (oidc, discovery_url) = mock_oidc().await;
        let state = Arc::new(Mutex::new(CapState::default()));
        let channel = spawn_capabilities(state.clone()).await;
        let (driver, transport, _) = build_driver(discovery_url, channel);
        let id = ConnectionId("host-near-expiry".into());
        let expires_at = SystemTime::now() + refresh_skew / 2;

        let added = set
            .add_connection(
                conn(&id.0),
                Arc::new(driver),
                oauth_secret_store::oauth_bundle("host-access", None, Some(expires_at)),
                None,
            )
            .await
            .expect("add_connection");
        assert!(
            matches!(
                added,
                ConnectionAuthState::Authenticated {
                    expires_at: None,
                    ..
                }
            ),
            "a host access token reports no expiry, got {added:?}"
        );

        // Past the supplied expiry, and so past `expires_at - refresh_skew`,
        // by several multiples of the floor any armed timer fires at.
        let deadline = expires_at + 4 * MIN_REFRESH_DELAY;
        tokio::time::sleep(
            deadline
                .duration_since(SystemTime::now())
                .unwrap_or_default(),
        )
        .await;

        let current = set.auth_state(&id);
        assert!(
            matches!(
                current,
                Some(ConnectionAuthState::Authenticated {
                    expires_at: None,
                    ..
                })
            ),
            "the connection never parks on the host token's own clock, got {current:?}"
        );
        assert_eq!(
            count_token_posts(&oidc).await,
            0,
            "no grant of any kind is attempted for a host access token"
        );
        assert_eq!(
            probe_bearer(&transport, &state).await.as_deref(),
            Some("Bearer host-access"),
            "the host token is still the one sent, and the call succeeds"
        );
    }

    /// An access-only host bundle whose `expires_at` is already in the past is
    /// still sent, and judged by the server (which accepts it) rather than by
    /// the supplied expiry.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_access_token_with_past_expiry_stays_authenticated() {
        let set = short_timer_set(Duration::from_secs(60));
        let (oidc, discovery_url) = mock_oidc().await;
        let state = Arc::new(Mutex::new(CapState::default()));
        let channel = spawn_capabilities(state.clone()).await;
        let (driver, transport, _) = build_driver(discovery_url, channel);
        let id = ConnectionId("host-past-expiry".into());

        let added = set
            .add_connection(
                conn(&id.0),
                Arc::new(driver),
                oauth_secret_store::oauth_bundle(
                    "host-access",
                    None,
                    Some(SystemTime::now() - Duration::from_secs(3600)),
                ),
                None,
            )
            .await
            .expect("add_connection");
        assert!(
            matches!(
                added,
                ConnectionAuthState::Authenticated {
                    expires_at: None,
                    ..
                }
            ),
            "an expired-looking host token the server accepts is authenticated, got {added:?}"
        );

        tokio::time::sleep(4 * MIN_REFRESH_DELAY).await;

        let current = set.auth_state(&id);
        assert!(
            matches!(
                current,
                Some(ConnectionAuthState::Authenticated {
                    expires_at: None,
                    ..
                })
            ),
            "the connection does not park after twice min_refresh_delay, got {current:?}"
        );
        assert_eq!(count_token_posts(&oidc).await, 0);
        assert_eq!(
            probe_bearer(&transport, &state).await.as_deref(),
            Some("Bearer host-access")
        );

        // A rotation through `update_connection_credentials` follows the same
        // rule as the bundle the connection was added with.
        let updated = set
            .update_credentials(
                &id,
                oauth_secret_store::oauth_bundle(
                    "rotated-host-access",
                    None,
                    Some(SystemTime::now() + Duration::from_secs(1)),
                ),
                None,
            )
            .await
            .expect("update_credentials");
        assert!(
            matches!(
                updated,
                ConnectionAuthState::Authenticated {
                    expires_at: None,
                    ..
                }
            ),
            "a rotated host token reports no expiry, got {updated:?}"
        );
        tokio::time::sleep(4 * MIN_REFRESH_DELAY).await;
        assert!(matches!(
            set.auth_state(&id),
            Some(ConnectionAuthState::Authenticated {
                expires_at: None,
                ..
            })
        ));
        assert_eq!(count_token_posts(&oidc).await, 0);
        assert_eq!(
            probe_bearer(&transport, &state).await.as_deref(),
            Some("Bearer rotated-host-access")
        );
    }

    /// Regression guard: a client-credentials pair is a credential the plugin
    /// can renew, so a short-lived grant still reports its expiry and the
    /// background timer re-drives the grant before it lapses.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn client_credentials_bundle_still_arms_refresh() {
        let set = short_timer_set(Duration::from_secs(60));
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
            })))
            .mount(&server)
            .await;
        // Expires well inside `refresh_skew`, so the re-grant is due at once.
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "machine-access",
                "token_type": "Bearer",
                "expires_in": 30
            })))
            .mount(&server)
            .await;
        let state = Arc::new(Mutex::new(CapState::default()));
        let channel = spawn_capabilities(state).await;
        let (driver, _, _) = build_driver(base, channel);
        let id = ConnectionId("machine-short-lived".into());

        let added = set
            .add_connection(
                conn(&id.0),
                Arc::new(driver),
                client_credentials_bundle("svc-id", "svc-secret"),
                None,
            )
            .await
            .expect("add_connection");
        assert!(
            matches!(
                added,
                ConnectionAuthState::Authenticated {
                    expires_at: Some(_),
                    ..
                }
            ),
            "a client-credentials grant reports the expiry it is renewed against, got {added:?}"
        );
        assert_eq!(count_grant_posts(&server, "client_credentials").await, 1);

        tokio::time::timeout(Duration::from_secs(10), async {
            while count_grant_posts(&server, "client_credentials").await < 2 {
                tokio::time::sleep(MIN_REFRESH_DELAY).await;
            }
        })
        .await
        .expect("the background timer re-drives the client_credentials grant");
        assert_eq!(count_grant_posts(&server, "refresh_token").await, 0);
        assert!(matches!(
            set.auth_state(&id),
            Some(ConnectionAuthState::Authenticated {
                expires_at: Some(_),
                ..
            })
        ));
    }

    /// A host credential supplied to a deployment with no auth-config comes up
    /// anonymous, is never sent, and is reported once per connection, whatever
    /// shape the credential has.
    async fn assert_host_credential_without_auth_config_warns_once(
        supplied: SecretBundle,
        rotated: SecretBundle,
        secrets: &[&str],
    ) {
        let events = support::captured_events();
        let set = short_timer_set(Duration::from_secs(60));
        let (server, discovery_url) = mock_no_auth_config().await;
        let state = Arc::new(Mutex::new(CapState::default()));
        let channel = spawn_capabilities(state.clone()).await;
        let (driver, transport, _) = build_driver(discovery_url, channel);
        let id = ConnectionId("host-credential-no-auth-config".into());

        let added = set
            .add_connection(conn(&id.0), Arc::new(driver), supplied, None)
            .await
            .expect("add_connection succeeds");
        assert_eq!(added, ConnectionAuthState::Anonymous);
        assert_eq!(
            probe_bearer(&transport, &state).await,
            None,
            "no authorization header reaches the server"
        );
        assert_eq!(
            events
                .matching(tracing::Level::WARN, NO_AUTH_CONFIG_WARNING)
                .len(),
            1,
            "exactly one warning for the ignored credential: {:?}",
            events.warnings()
        );

        let updated = set
            .update_credentials(&id, rotated, None)
            .await
            .expect("update_credentials succeeds");
        assert_eq!(updated, ConnectionAuthState::Anonymous);
        assert_eq!(probe_bearer(&transport, &state).await, None);
        assert_eq!(
            events
                .matching(tracing::Level::WARN, NO_AUTH_CONFIG_WARNING)
                .len(),
            1,
            "a later update on the same connection does not repeat the warning"
        );
        assert_eq!(count_token_posts(&server).await, 0);
        support::assert_no_line_contains(secrets);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_token_without_auth_config_warns_once_and_connects_anonymous() {
        if !in_isolated_child(
            "host_token_lifetime::host_token_without_auth_config_warns_once_and_connects_anonymous",
        ) {
            return;
        }
        assert_host_credential_without_auth_config_warns_once(
            oauth_secret_store::oauth_bundle("first-host-secret", None, None),
            oauth_secret_store::oauth_bundle("second-host-secret", None, None),
            &["first-host-secret", "second-host-secret"],
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_refresh_only_bundle_without_auth_config_warns_once_and_connects_anonymous() {
        if !in_isolated_child(
            "host_token_lifetime::host_refresh_only_bundle_without_auth_config_warns_once_and_connects_anonymous",
        ) {
            return;
        }
        assert_host_credential_without_auth_config_warns_once(
            oauth_secret_store::oauth_bundle("", Some("first-host-refresh"), None),
            oauth_secret_store::oauth_bundle("", Some("second-host-refresh"), None),
            &["first-host-refresh", "second-host-refresh"],
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_access_and_refresh_bundle_without_auth_config_warns_once_and_connects_anonymous()
    {
        if !in_isolated_child(
            "host_token_lifetime::host_access_and_refresh_bundle_without_auth_config_warns_once_and_connects_anonymous",
        ) {
            return;
        }
        assert_host_credential_without_auth_config_warns_once(
            oauth_secret_store::oauth_bundle("first-host-secret", Some("first-host-refresh"), None),
            oauth_secret_store::oauth_bundle(
                "second-host-secret",
                Some("second-host-refresh"),
                None,
            ),
            &[
                "first-host-secret",
                "first-host-refresh",
                "second-host-secret",
                "second-host-refresh",
            ],
        )
        .await;
    }

    /// A refresh-only host bundle on a deployment that requires authentication
    /// carries no bearer the plugin may use, so the connection awaits sign-in
    /// and the refresh token is never redeemed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_refresh_only_bundle_with_auth_config_awaits_sign_in() {
        let set = short_timer_set(Duration::from_secs(60));
        let (oidc, discovery_url) = mock_oidc().await;
        let state = Arc::new(Mutex::new(CapState::default()));
        let channel = spawn_capabilities(state).await;
        let (driver, _, _) = build_driver(discovery_url, channel);
        let added = set
            .add_connection(
                conn("host-refresh-only"),
                Arc::new(driver),
                oauth_secret_store::oauth_bundle("", Some("host-refresh"), None),
                None,
            )
            .await
            .expect("add_connection");
        assert!(
            matches!(
                added,
                ConnectionAuthState::AwaitingAuth {
                    reason: ovstorage_plugin::AuthReason::NeverAuthenticated,
                    ..
                }
            ),
            "got {added:?}"
        );
        assert_eq!(count_token_posts(&oidc).await, 0);
    }

    /// An empty bundle on a deployment with no auth-config is the ordinary
    /// anonymous case and logs nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn empty_bundle_without_auth_config_logs_nothing() {
        if !in_isolated_child("host_token_lifetime::empty_bundle_without_auth_config_logs_nothing")
        {
            return;
        }
        let events = support::captured_events();
        let set = short_timer_set(Duration::from_secs(60));
        let (_server, discovery_url) = mock_no_auth_config().await;
        let state = Arc::new(Mutex::new(CapState::default()));
        let channel = spawn_capabilities(state.clone()).await;
        let (driver, transport, _) = build_driver(discovery_url, channel);
        let id = ConnectionId("empty-no-auth-config".into());

        let added = set
            .add_connection(conn(&id.0), Arc::new(driver), SecretBundle::default(), None)
            .await
            .expect("add_connection succeeds");
        assert_eq!(added, ConnectionAuthState::Anonymous);
        assert_eq!(probe_bearer(&transport, &state).await, None);
        assert_eq!(
            events.warnings(),
            Vec::<String>::new(),
            "an empty bundle on an anonymous deployment logs no warning"
        );
    }
}

/// A child process isolates the registered host from the hostless lifecycle tests.
mod stored_pairs {
    use super::*;
    use ovstorage_plugin::connection::{Expect, PersistOutcome, WriteKind};
    use ovstorage_plugin::oauth_secret_store::{StoredPair, with_store_lock};
    use ovstorage_plugin::{Error, Result, ffi};
    use std::collections::HashMap;
    use std::sync::TryLockError;
    use std::sync::atomic::AtomicUsize;
    use std::time::Instant;

    type Key = (String, String, String);

    #[derive(Default)]
    struct Host {
        secrets: Mutex<HashMap<Key, SecretBytes>>,
        gets: AtomicUsize,
        puts: AtomicUsize,
        deletes: AtomicUsize,
        refresh: Mutex<()>,
        publication: Mutex<Option<DiscoveryState>>,
        lock_calls: AtomicUsize,
        refuse_next_lock: AtomicBool,
        fail_reads: AtomicBool,
        failed_reads: AtomicUsize,
        before_refresh: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl Host {
        fn check_refresh_lock_order(&self) -> Result<()> {
            // These isolated tests have no concurrent publication writer here.
            // Refuse reversed lock acquisition instead of letting a regression hang.
            if let Some(state) = self.publication.lock().unwrap().as_ref()
                && state.publication_lock().try_lock().is_err()
            {
                return Err(Error::new(
                    ErrorCode::Internal,
                    "publication lock acquired before store lock",
                ));
            }
            Ok(())
        }

        fn check_write_locks(&self) -> Result<()> {
            if self.refresh.try_lock().is_ok() {
                return Err(Error::new(ErrorCode::Internal, "store lock is not held"));
            }
            if let Some(state) = self.publication.lock().unwrap().as_ref()
                && state.publication_lock().try_lock().is_ok()
            {
                return Err(Error::new(
                    ErrorCode::Internal,
                    "publication lock is not held",
                ));
            }
            Ok(())
        }
    }

    fn in_child(name: &str) -> bool {
        in_isolated_child(&format!("stored_pairs::{name}"))
    }

    fn register_host() -> &'static Host {
        let host = Box::leak(Box::new(Host::default()));
        let callbacks = Box::leak(Box::new(ffi::HostCallbacks {
            struct_size: std::mem::size_of::<ffi::HostCallbacks>(),
            host_state: std::ptr::from_ref(host) as *mut core::ffi::c_void,
            secret_get,
            secret_put,
            secret_delete,
            auth_refresh_lock_with_refresh,
            host_kind: ffi::HostKindV1::Library as u32,
            log,
            counter: None,
            tracer: std::ptr::null(),
            auth_refresh_lock_try_with_refresh: Some(auth_refresh_lock_try_with_refresh),
            metrics: std::ptr::null(),
            token_rotated: None,
        }));
        // SAFETY: the table and state live for this isolated test process.
        unsafe { ovstorage_plugin::marshal::register_host(callbacks) };
        host
    }

    unsafe fn key_from_ffi(key: *const ffi::SecretKey) -> Key {
        unsafe {
            let key = &*key;
            let read = |value: &ffi::Str| {
                std::str::from_utf8(std::slice::from_raw_parts(value.ptr.cast(), value.len))
                    .unwrap()
                    .to_owned()
            };
            (
                read(&key.backend_kind),
                read(&key.connection_id.id),
                read(&key.field),
            )
        }
    }

    fn error_ptr(error: Error) -> *mut ffi::Error {
        ffi::abi_alloc::abi_box(ovstorage_plugin::marshal::error::to_ffi(&error))
    }

    unsafe extern "C" fn secret_get(
        state: *mut core::ffi::c_void,
        key: *const ffi::SecretKey,
        out: *mut ffi::Optional<ffi::SecretBytes>,
    ) -> *mut ffi::Error {
        unsafe {
            let host = &*state.cast::<Host>();
            host.gets.fetch_add(1, Ordering::SeqCst);
            if host.fail_reads.load(Ordering::SeqCst) {
                host.failed_reads.fetch_add(1, Ordering::SeqCst);
                return error_ptr(Error::new(
                    ErrorCode::CredentialUnavailable,
                    "store read failed",
                ));
            }
            let value = host
                .secrets
                .lock()
                .unwrap()
                .get(&key_from_ffi(key))
                .cloned();
            out.write(value.map_or_else(ffi::Optional::none, |bytes| {
                ffi::Optional::some(ovstorage_plugin::marshal::descriptor::secret_bytes_to_ffi(
                    bytes,
                ))
            }));
            std::ptr::null_mut()
        }
    }

    unsafe extern "C" fn secret_put(
        state: *mut core::ffi::c_void,
        key: *const ffi::SecretKey,
        value: *const ffi::SecretBytes,
    ) -> *mut ffi::Error {
        unsafe {
            let host = &*state.cast::<Host>();
            host.puts.fetch_add(1, Ordering::SeqCst);
            if let Err(error) = host.check_write_locks() {
                return error_ptr(error);
            }
            let bytes = std::slice::from_raw_parts((*value).bytes.ptr, (*value).bytes.len).to_vec();
            host.secrets
                .lock()
                .unwrap()
                .insert(key_from_ffi(key), SecretBytes(bytes));
            std::ptr::null_mut()
        }
    }

    unsafe extern "C" fn secret_delete(
        state: *mut core::ffi::c_void,
        key: *const ffi::SecretKey,
    ) -> *mut ffi::Error {
        unsafe {
            let host = &*state.cast::<Host>();
            host.deletes.fetch_add(1, Ordering::SeqCst);
            if let Err(error) = host.check_write_locks() {
                return error_ptr(error);
            }
            host.secrets.lock().unwrap().remove(&key_from_ffi(key));
            std::ptr::null_mut()
        }
    }

    unsafe extern "C" fn auth_refresh_lock_with_refresh(
        state: *mut core::ffi::c_void,
        _kind: *const ffi::Str,
        _connection: *const ffi::ConnectionId,
        _window: u64,
        refresh_state: *mut core::ffi::c_void,
        refresh_fn: ffi::HostRefreshFn,
    ) -> *mut ffi::Error {
        unsafe {
            let host = &*state.cast::<Host>();
            if let Err(error) = host.check_refresh_lock_order() {
                return error_ptr(error);
            }
            let Ok(_lock) = host.refresh.try_lock() else {
                return error_ptr(Error::new(ErrorCode::Internal, "nested store lock"));
            };
            refresh_under_lock(host, refresh_state, refresh_fn)
        }
    }

    unsafe extern "C" fn auth_refresh_lock_try_with_refresh(
        state: *mut core::ffi::c_void,
        _kind: *const ffi::Str,
        _connection: *const ffi::ConnectionId,
        _window: u64,
        lock_timeout_ms: u64,
        refresh_state: *mut core::ffi::c_void,
        refresh_fn: ffi::HostRefreshFn,
        out_acquired: *mut bool,
    ) -> *mut ffi::Error {
        unsafe {
            *out_acquired = false;
            let host = &*state.cast::<Host>();
            if host.refuse_next_lock.swap(false, Ordering::SeqCst) {
                return std::ptr::null_mut();
            }
            if let Err(error) = host.check_refresh_lock_order() {
                return error_ptr(error);
            }
            let timeout = Duration::from_millis(lock_timeout_ms);
            let started = Instant::now();
            let _lock = loop {
                match host.refresh.try_lock() {
                    Ok(lock) => break lock,
                    Err(TryLockError::WouldBlock) => {
                        let remaining = timeout.saturating_sub(started.elapsed());
                        if remaining.is_zero() {
                            return std::ptr::null_mut();
                        }
                        std::thread::sleep(remaining.min(Duration::from_millis(1)));
                    }
                    Err(TryLockError::Poisoned(_)) => {
                        return error_ptr(Error::new(
                            ErrorCode::Internal,
                            "test refresh lock poisoned",
                        ));
                    }
                }
            };
            *out_acquired = true;
            refresh_under_lock(host, refresh_state, refresh_fn)
        }
    }

    unsafe fn refresh_under_lock(
        host: &Host,
        refresh_state: *mut core::ffi::c_void,
        refresh_fn: ffi::HostRefreshFn,
    ) -> *mut ffi::Error {
        unsafe {
            host.lock_calls.fetch_add(1, Ordering::SeqCst);
            let before_refresh = host.before_refresh.lock().unwrap().take();
            if let Some(before_refresh) = before_refresh {
                before_refresh();
            }
            refresh_fn(refresh_state)
        }
    }

    unsafe extern "C" fn log(
        _state: *mut core::ffi::c_void,
        _level: u8,
        _target: *const ffi::Str,
        _message: *const ffi::Str,
    ) {
    }

    fn persist(
        driver: &OmniverseStorageDriver,
        bundle: &SecretBundle,
        expected: Expect,
        kind: WriteKind,
    ) -> Result<PersistOutcome> {
        persist_at_generation(driver, bundle, expected, kind, driver.identity_gen())
    }

    fn persist_at_generation(
        driver: &OmniverseStorageDriver,
        bundle: &SecretBundle,
        expected: Expect,
        kind: WriteKind,
        expected_identity_gen: u64,
    ) -> Result<PersistOutcome> {
        with_store_lock(driver.backend_kind(), &driver.stable_id().unwrap(), || {
            futures::executor::block_on(driver.persist_stored_credentials(
                bundle,
                expected,
                kind,
                expected_identity_gen,
            ))
        })
    }

    fn pair(bundle: &SecretBundle) -> StoredPair {
        let mut pair = StoredPair::from_bundle(bundle, 0).unwrap();
        // Credential comparisons ignore store-assigned revision metadata.
        pair.sign_in_generation = 0;
        pair
    }

    fn host_bundle(
        access: &str,
        refresh: Option<&str>,
        expires: Option<SystemTime>,
    ) -> SecretBundle {
        oauth_secret_store::oauth_bundle(access, refresh, expires)
    }

    fn row_key(driver: &OmniverseStorageDriver) -> Key {
        (
            driver.backend_kind().into(),
            driver.stable_id().unwrap().0,
            "oauth_pair".into(),
        )
    }

    fn seed_row(
        host: &Host,
        driver: &OmniverseStorageDriver,
        access: &str,
        refresh: &str,
        generation: u64,
    ) {
        let pair = StoredPair {
            access_token: access.into(),
            refresh_token: refresh.into(),
            access_expires_at: None,
            refresh_expires_at: None,
            generation,
            sign_in_generation: generation,
        };
        host.secrets
            .lock()
            .unwrap()
            .insert(row_key(driver), SecretBytes(pair.encode()));
    }

    async fn sign_in(set: &Arc<ConnectionSet<OmniverseStorageDriver>>, id: &ConnectionId) {
        let stream = set
            .authenticate(id, InteractiveAuthCapability::Headless, None)
            .await
            .expect("interactive flow starts");
        let events = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>())
            .await
            .unwrap()
            .expect("interactive flow completes without errors");
        assert!(
            events
                .iter()
                .any(|event| matches!(event, AuthEvent::Succeeded { .. })),
            "interactive flow succeeds: {events:?}"
        );
        assert!(matches!(
            set.auth_state(id),
            Some(ConnectionAuthState::Authenticated { .. })
        ));
    }

    #[derive(Clone, Copy)]
    enum CancelUpdatePhase {
        Grant,
        Verify,
    }

    async fn cancel_supplied_update(
        set: &Arc<ConnectionSet<OmniverseStorageDriver>>,
        id: &ConnectionId,
        driver: &OmniverseStorageDriver,
        oidc: &MockServer,
        state: &DiscoveryState,
        capabilities: &Mutex<CapState>,
        phase: CancelUpdatePhase,
    ) {
        let auth_state = set.auth_state(id).unwrap();
        assert!(matches!(
            auth_state,
            ConnectionAuthState::Authenticated { .. }
        ));
        let credentials = set.credentials(id).unwrap();
        let access = state.access_token().await;
        let refresh = state.refresh_token().await;
        let identity = state.identity_generation();
        let had_stored_lineage = driver.load_stored_credentials().await.unwrap().is_some();
        let entered = Arc::new(tokio::sync::Notify::new());
        let notify = entered.clone();
        let gate = Arc::new(tokio::sync::Notify::new());
        if matches!(phase, CancelUpdatePhase::Verify) {
            let mut capabilities = capabilities.lock().unwrap();
            capabilities.gate_top_level = Some(gate.clone());
            capabilities.entered_top_level = Some(entered.clone());
        }
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(wiremock::matchers::body_string_contains(
                "client_id=cancelled-service",
            ))
            .respond_with(move |_: &wiremock::Request| {
                let response = ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "cancelled-access",
                    "token_type": "Bearer",
                    "expires_in": 3600
                }));
                match phase {
                    CancelUpdatePhase::Grant => {
                        notify.notify_one();
                        response.set_delay(Duration::from_secs(30))
                    }
                    CancelUpdatePhase::Verify => response,
                }
            })
            .with_priority(1)
            .mount(oidc)
            .await;
        let cancel = ovstorage_plugin::CancellationToken::new();
        let update = {
            let set = set.clone();
            let id = id.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                set.update_credentials(
                    &id,
                    client_credentials_bundle("cancelled-service", "cancelled-secret"),
                    Some(cancel),
                )
                .await
            })
        };
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .expect("the supplied update reaches the selected phase before cancellation");
        if had_stored_lineage {
            assert_eq!(
                driver.load_stored_credentials().await.unwrap_err().code(),
                ErrorCode::Transient,
                "an in-flight update defers lineage lookup instead of reporting an absent row"
            );
        }
        if matches!(phase, CancelUpdatePhase::Verify) {
            assert_eq!(
                capabilities
                    .lock()
                    .unwrap()
                    .last_top_level_bearer
                    .as_deref(),
                Some("Bearer cancelled-access"),
                "verification probes the replacement bearer before cancellation"
            );
        }
        cancel.cancel();
        let error = tokio::time::timeout(Duration::from_secs(2), update)
            .await
            .expect("the in-flight update is cancellable")
            .unwrap()
            .expect_err("the cancelled update does not commit");
        {
            let mut capabilities = capabilities.lock().unwrap();
            capabilities.gate_top_level = None;
            capabilities.entered_top_level = None;
        }
        gate.notify_one();
        assert_eq!(error.code(), ErrorCode::Cancelled);
        assert_eq!(set.auth_state(id), Some(auth_state));
        assert_eq!(set.credentials(id), Some(credentials));
        assert_eq!(state.identity_generation(), identity);
        assert_eq!(state.access_token().await, access);
        assert_eq!(state.refresh_token().await, refresh);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_host_update_preserves_plugin_recovery_and_removal() {
        if !in_child("cancelled_host_update_preserves_plugin_recovery_and_removal") {
            return;
        }
        assert_cancelled_host_update_preserves_plugin_recovery_and_removal(
            CancelUpdatePhase::Grant,
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_host_verification_preserves_plugin_recovery_and_removal() {
        if !in_child("cancelled_host_verification_preserves_plugin_recovery_and_removal") {
            return;
        }
        assert_cancelled_host_update_preserves_plugin_recovery_and_removal(
            CancelUpdatePhase::Verify,
        )
        .await;
    }

    async fn assert_cancelled_host_update_preserves_plugin_recovery_and_removal(
        phase: CancelUpdatePhase,
    ) {
        let host = register_host();
        let (oidc, discovery_url) = mock_oidc().await;
        let state = Arc::new(Mutex::new(CapState::default()));
        let channel = spawn_capabilities(state.clone()).await;
        let (driver, transport, disco) = build_driver(discovery_url, channel);
        *host.publication.lock().unwrap() = Some(disco.clone());
        let driver = Arc::new(driver);
        let set = Arc::new(ConnectionSet::with_defaults());
        let id = ConnectionId("cancelled-plugin-to-host".into());
        let interactive = host_bundle(
            "interactive-access",
            Some("interactive-refresh"),
            Some(SystemTime::now() + Duration::from_secs(3600)),
        );
        persist(&driver, &interactive, Expect::Absent, WriteKind::SignIn).unwrap();
        assert!(matches!(
            set.add_connection(conn(&id.0), driver.clone(), SecretBundle::default(), None)
                .await
                .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        // Warm-continue reconstructs expiry from the remaining lifetime. The
        // committed row, including its exact expiry, is cancellation's baseline.
        let stored_before = driver.load_stored_credentials().await.unwrap().unwrap();
        let before_pair = pair(&stored_before.credentials);
        assert_eq!(before_pair.access_token, "interactive-access");
        assert_eq!(before_pair.refresh_token, "interactive-refresh");
        assert!(before_pair.access_expires_at.is_some());
        assert_eq!(count_token_posts(&oidc).await, 0);
        let snapshot = host.secrets.lock().unwrap().clone();
        let puts = host.puts.load(Ordering::SeqCst);

        cancel_supplied_update(&set, &id, &driver, &oidc, &disco, &state, phase).await;
        assert_eq!(*host.secrets.lock().unwrap(), snapshot);
        assert_eq!(host.puts.load(Ordering::SeqCst), puts);
        let stored = driver.load_stored_credentials().await.unwrap().unwrap();
        assert_eq!(stored.generation, stored_before.generation);
        assert_eq!(stored.credentials, stored_before.credentials);

        state.lock().unwrap().fail_first_list_services = true;
        set.with_recovery(&id, || {
            let transport = transport.clone();
            async move {
                let mut client = transport.capabilities_client().await?;
                client
                    .list_services(Request::new(cap::ListServicesRequest {}))
                    .await
                    .map(|response| response.into_inner())
                    .map_err(map_status)
            }
        })
        .await
        .unwrap();
        assert_eq!(state.lock().unwrap().list_services_calls, 2);
        assert_eq!(count_grant_posts(&oidc, "refresh_token").await, 1);
        assert_eq!(count_grant_posts(&oidc, "client_credentials").await, 1);
        assert!(
            oidc.received_requests()
                .await
                .unwrap()
                .iter()
                .any(|request| {
                    request.url.path() == "/token"
                        && String::from_utf8_lossy(&request.body)
                            .contains("refresh_token=interactive-refresh")
                })
        );
        assert_eq!(disco.access_token().await.as_deref(), Some("fresh-access"));
        assert_eq!(
            pair(
                &driver
                    .load_stored_credentials()
                    .await
                    .unwrap()
                    .unwrap()
                    .credentials
            )
            .refresh_token,
            "rotated-refresh"
        );

        set.remove_connection(&id).await.unwrap();
        assert!(
            oauth_secret_store::read_pair(
                "test",
                driver.backend_kind(),
                &driver.stable_id().unwrap()
            )
            .unwrap()
            .is_none()
        );
        assert!(host.deletes.load(Ordering::SeqCst) > 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_host_update_preserves_m2m_recovery() {
        if !in_child("cancelled_host_update_preserves_m2m_recovery") {
            return;
        }
        assert_cancelled_host_update_preserves_m2m_recovery(CancelUpdatePhase::Grant).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_host_verification_preserves_m2m_recovery() {
        if !in_child("cancelled_host_verification_preserves_m2m_recovery") {
            return;
        }
        assert_cancelled_host_update_preserves_m2m_recovery(CancelUpdatePhase::Verify).await;
    }

    async fn assert_cancelled_host_update_preserves_m2m_recovery(phase: CancelUpdatePhase) {
        let host = register_host();
        let (oidc, discovery_url) = mock_oidc_client_credentials_no_refresh().await;
        let state = Arc::new(Mutex::new(CapState::default()));
        let channel = spawn_capabilities(state.clone()).await;
        let (driver, transport, disco) = build_driver(discovery_url, channel);
        *host.publication.lock().unwrap() = Some(disco.clone());
        let driver = Arc::new(driver);
        let set = Arc::new(ConnectionSet::with_defaults());
        let id = ConnectionId("cancelled-m2m-to-host".into());
        assert!(matches!(
            set.add_connection(
                conn(&id.0),
                driver.clone(),
                client_credentials_bundle("original-service", "original-secret"),
                None,
            )
            .await
            .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        assert_eq!(count_grant_posts(&oidc, "client_credentials").await, 1);

        cancel_supplied_update(&set, &id, &driver, &oidc, &disco, &state, phase).await;
        assert_eq!(count_grant_posts(&oidc, "client_credentials").await, 2);
        state.lock().unwrap().fail_first_list_services = true;
        set.with_recovery(&id, || {
            let transport = transport.clone();
            async move {
                let mut client = transport.capabilities_client().await?;
                client
                    .list_services(Request::new(cap::ListServicesRequest {}))
                    .await
                    .map(|response| response.into_inner())
                    .map_err(map_status)
            }
        })
        .await
        .unwrap();
        assert_eq!(state.lock().unwrap().list_services_calls, 2);
        assert_eq!(count_grant_posts(&oidc, "client_credentials").await, 3);
        assert_eq!(count_grant_posts(&oidc, "refresh_token").await, 0);
        let requests = oidc.received_requests().await.unwrap();
        let original_grants = requests
            .iter()
            .filter(|request| request.url.path() == "/token")
            .filter(|request| {
                String::from_utf8_lossy(&request.body).contains("client_id=original-service")
            })
            .count();
        assert_eq!(original_grants, 2);

        set.remove_connection(&id).await.unwrap();
        assert_eq!(host.gets.load(Ordering::SeqCst), 0);
        assert_eq!(host.puts.load(Ordering::SeqCst), 0);
        assert_eq!(host.deletes.load(Ordering::SeqCst), 0);
        assert!(host.secrets.lock().unwrap().is_empty());
    }

    /// An interactive sign-in whose IdP issues no refresh token is a credential
    /// the plugin cannot renew: it reports no expiry, arms no refresh timer,
    /// and stays authenticated past `expires_at - refresh_skew`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn access_only_interactive_sign_in_arms_no_refresh() {
        if !in_child("access_only_interactive_sign_in_arms_no_refresh") {
            return;
        }
        register_host();
        let min_refresh_delay = Duration::from_millis(50);
        let set = Arc::new(ConnectionSet::new(
            ovstorage_plugin::connection::ConnectionSetConfig {
                refresh_skew: Duration::from_secs(60),
                min_refresh_delay,
                ..Default::default()
            },
        ));
        // Expires well inside `refresh_skew`, so an armed timer is due at once.
        let (oidc, discovery_url) = mock_oidc_minting(serde_json::json!({
            "access_token": "interactive-access-only",
            "token_type": "Bearer",
            "expires_in": 30
        }))
        .await;
        let state = Arc::new(Mutex::new(CapState::default()));
        let channel = spawn_capabilities(state.clone()).await;
        let (driver, transport, _) = build_driver(discovery_url, channel);
        let id = ConnectionId("interactive-access-only".into());
        set.add_connection(conn(&id.0), Arc::new(driver), SecretBundle::default(), None)
            .await
            .unwrap();

        sign_in(&set, &id).await;
        let signed_in = set.auth_state(&id);
        assert!(
            matches!(
                signed_in,
                Some(ConnectionAuthState::Authenticated {
                    expires_at: None,
                    ..
                })
            ),
            "a sign-in without a refresh token reports no expiry, got {signed_in:?}"
        );
        let grants = count_token_posts(&oidc).await;

        tokio::time::sleep(4 * min_refresh_delay).await;
        let current = set.auth_state(&id);
        assert!(
            matches!(
                current,
                Some(ConnectionAuthState::Authenticated {
                    expires_at: None,
                    ..
                })
            ),
            "the connection does not park on the access token's own clock, got {current:?}"
        );
        assert_eq!(count_token_posts(&oidc).await, grants);
        assert_eq!(count_grant_posts(&oidc, "refresh_token").await, 0);

        // A token read inside the refresh skew serves the token as it is: no
        // expiry to act on, so no proactive refresh and no state change.
        set.bind_token_target("access-only-interactive");
        let token = set
            .current_access_token(&id)
            .await
            .expect("the signed-in token is readable");
        assert_eq!(token.access_token.as_bytes(), b"interactive-access-only");
        assert_eq!(token.expires_at, None);
        assert_eq!(set.auth_state(&id), current);
        assert_eq!(count_token_posts(&oidc).await, grants);
        let mut client = transport.capabilities_client().await.unwrap();
        client
            .list_top_level_addresses(Request::new(cap::ListTopLevelAddressesRequest::default()))
            .await
            .expect("the signed-in token still serves calls");
        assert_eq!(
            state.lock().unwrap().last_top_level_bearer.as_deref(),
            Some("Bearer interactive-access-only")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_bundle_refresh_token_is_never_redeemed() {
        if !in_child("host_bundle_refresh_token_is_never_redeemed") {
            return;
        }
        let events = support::captured_events();
        let set = Arc::new(ConnectionSet::new(
            ovstorage_plugin::connection::ConnectionSetConfig {
                refresh_skew: Duration::from_millis(200),
                min_refresh_delay: Duration::from_millis(50),
                ..Default::default()
            },
        ));
        let (oidc, discovery_url) = mock_oidc().await;
        let state = Arc::new(Mutex::new(CapState {
            fail_first_list_services: true,
            ..CapState::default()
        }));
        let channel = spawn_capabilities(state.clone()).await;
        let (driver, transport, _) = build_driver(discovery_url, channel);
        let id = ConnectionId("host-no-refresh".into());
        assert!(matches!(
            set.add_connection(
                conn(&id.0),
                Arc::new(driver),
                host_bundle(
                    "host-access",
                    Some("host-refresh"),
                    Some(SystemTime::now() + Duration::from_secs(1)),
                ),
                None,
            )
            .await
            .unwrap(),
            ConnectionAuthState::Authenticated {
                expires_at: None,
                ..
            }
        ));
        assert_eq!(count_grant_posts(&oidc, "refresh_token").await, 0);

        let result = set
            .with_recovery(&id, || {
                let transport = transport.clone();
                async move {
                    let mut client = transport.capabilities_client().await?;
                    client
                        .list_services(Request::new(cap::ListServicesRequest {}))
                        .await
                        .map(|response| response.into_inner())
                        .map_err(map_status)
                }
            })
            .await;
        assert_eq!(result.unwrap_err().code(), ErrorCode::AuthRequired);
        assert_eq!(state.lock().unwrap().list_services_calls, 1);
        assert_eq!(count_grant_posts(&oidc, "refresh_token").await, 0);
        assert!(matches!(
            set.auth_state(&id),
            Some(ConnectionAuthState::Authenticated { .. })
        ));

        // Cross the supplied expiry as well as the configured refresh window.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(count_grant_posts(&oidc, "refresh_token").await, 0);
        assert_eq!(
            events
                .matching(
                    tracing::Level::WARN,
                    "the refresh token supplied with a host credential bundle is not used",
                )
                .len(),
            1,
            "the ignored host refresh token produces exactly one warning"
        );
        support::assert_no_line_contains(&["host-refresh"]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn parked_host_token_connection_does_not_adopt_stored_sign_in() {
        if !in_child("parked_host_token_connection_does_not_adopt_stored_sign_in") {
            return;
        }
        let host = register_host();
        let set = Arc::new(ConnectionSet::new(
            ovstorage_plugin::connection::ConnectionSetConfig {
                min_refresh_delay: Duration::from_millis(50),
                ..Default::default()
            },
        ));
        let (_oidc, discovery_url) = mock_oidc().await;
        let state = Arc::new(Mutex::new(CapState::default()));
        let channel = spawn_capabilities(state.clone()).await;
        let (driver, _, disco) = build_driver(discovery_url, channel);
        let driver = Arc::new(driver);
        let id = ConnectionId("parked-host-token".into());
        assert!(matches!(
            set.add_connection(
                conn(&id.0),
                driver.clone(),
                host_bundle("host-access", None, None),
                None,
            )
            .await
            .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));

        state.lock().unwrap().reject_top_level = true;
        assert!(
            set.update_credentials(&id, host_bundle("bad-access", None, None), None)
                .await
                .is_err()
        );
        assert!(matches!(
            set.auth_state(&id),
            Some(ConnectionAuthState::AwaitingAuth {
                reason: ovstorage_plugin::AuthReason::CredentialsRotated,
                ..
            })
        ));
        let (top_level_calls, list_services_calls) = {
            let mut state = state.lock().unwrap();
            state.reject_top_level = false;
            (state.top_level_calls, state.list_services_calls)
        };
        seed_row(host, &driver, "stored-access", "stored-refresh", 3);
        let lock_calls = host.lock_calls.load(Ordering::SeqCst);

        // Let several parked observation ticks see the newly available row.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(
            host.lock_calls.load(Ordering::SeqCst) > lock_calls,
            "the parked timer must observe the connection"
        );
        {
            let state = state.lock().unwrap();
            assert_ne!(
                state.last_top_level_bearer.as_deref(),
                Some("Bearer stored-access")
            );
            assert_eq!(state.top_level_calls, top_level_calls);
            assert_eq!(state.list_services_calls, list_services_calls);
        }
        assert_ne!(disco.access_token().await.as_deref(), Some("stored-access"));
        assert!(matches!(
            set.auth_state(&id),
            Some(ConnectionAuthState::AwaitingAuth {
                reason: ovstorage_plugin::AuthReason::CredentialsRotated,
                ..
            })
        ));
        assert_eq!(host.puts.load(Ordering::SeqCst), 0);
        assert_eq!(host.deletes.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn contended_initial_host_bundle_keeps_store_isolation() {
        if !in_child("contended_initial_host_bundle_keeps_store_isolation") {
            return;
        }
        let host = register_host();
        for foreign_row in [false, true] {
            for immediate_remove in [true, false] {
                let (oidc, discovery_url) = mock_oidc().await;
                let state = Arc::new(Mutex::new(CapState::default()));
                let channel = spawn_capabilities(state.clone()).await;
                let (driver, _, disco) = build_driver(discovery_url, channel);
                let driver = Arc::new(driver);
                *host.publication.lock().unwrap() = Some(disco.clone());
                if foreign_row {
                    seed_row(host, &driver, "foreign-access", "foreign-refresh", 7);
                }
                let snapshot = host.secrets.lock().unwrap().clone();
                let gets = host.gets.load(Ordering::SeqCst);
                let puts = host.puts.load(Ordering::SeqCst);
                let deletes = host.deletes.load(Ordering::SeqCst);
                let set = Arc::new(ConnectionSet::new(
                    ovstorage_plugin::connection::ConnectionSetConfig {
                        min_refresh_delay: Duration::from_millis(50),
                        ..Default::default()
                    },
                ));
                let id = ConnectionId(format!("contended-host-{foreign_row}-{immediate_remove}"));
                // A bounded lock timeout happens before the driver's obtain verb.
                host.refuse_next_lock.store(true, Ordering::SeqCst);
                assert!(matches!(
                    set.add_connection(
                        conn(&id.0),
                        driver.clone(),
                        host_bundle(
                            "host-access",
                            Some("host-refresh"),
                            Some(SystemTime::now() - Duration::from_secs(1)),
                        ),
                        None,
                    )
                    .await
                    .unwrap(),
                    ConnectionAuthState::AwaitingAuth { .. }
                ));
                assert!(!host.refuse_next_lock.load(Ordering::SeqCst));
                assert_eq!(state.lock().unwrap().top_level_calls, 0);
                assert_eq!(count_token_posts(&oidc).await, 0);

                if !immediate_remove {
                    let lock_calls = host.lock_calls.load(Ordering::SeqCst);
                    tokio::time::timeout(Duration::from_secs(2), async {
                        while host.lock_calls.load(Ordering::SeqCst) <= lock_calls {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    })
                    .await
                    .expect("the parked timer observes the contended connection");
                    assert!(matches!(
                        set.auth_state(&id),
                        Some(ConnectionAuthState::AwaitingAuth { .. })
                    ));
                    assert_eq!(host.gets.load(Ordering::SeqCst), gets);
                    assert_eq!(state.lock().unwrap().top_level_calls, 0);

                    set.bring_up(&id, true, None).await.unwrap();
                    assert!(matches!(
                        set.auth_state(&id),
                        Some(ConnectionAuthState::Authenticated { .. })
                    ));
                    assert_eq!(disco.access_token().await.as_deref(), Some("host-access"));
                    assert_eq!(disco.refresh_token().await, None);
                    assert_eq!(
                        state.lock().unwrap().last_top_level_bearer.as_deref(),
                        Some("Bearer host-access")
                    );
                }

                set.remove_connection(&id).await.unwrap();
                assert_eq!(host.gets.load(Ordering::SeqCst), gets);
                assert_eq!(host.puts.load(Ordering::SeqCst), puts);
                assert_eq!(host.deletes.load(Ordering::SeqCst), deletes);
                assert_eq!(*host.secrets.lock().unwrap(), snapshot);
                assert_eq!(count_token_posts(&oidc).await, 0);
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn supplied_interactive_stamps_never_enter_the_held_bundle() {
        if !in_child("supplied_interactive_stamps_never_enter_the_held_bundle") {
            return;
        }
        let host = register_host();
        let (_oidc, discovery_url) = mock_oidc().await;
        let capabilities = Arc::new(Mutex::new(CapState::default()));
        let channel = spawn_capabilities(capabilities.clone()).await;
        let (driver, _, state) = build_driver(discovery_url, channel);
        let set = Arc::new(ConnectionSet::with_defaults());
        let id = ConnectionId("supplied-interactive-stamp".into());
        let mut supplied = host_bundle("host-access", None, None);
        supplied.fields.insert(
            "services_client_interactive_host_generation".into(),
            SecretValue::Bytes(SecretBytes(b"caller-metadata".to_vec())),
        );
        // A contended add retains the supplied input before obtain can rebuild it.
        host.refuse_next_lock.store(true, Ordering::SeqCst);
        assert!(matches!(
            set.add_connection(conn(&id.0), Arc::new(driver), supplied, None)
                .await
                .unwrap(),
            ConnectionAuthState::AwaitingAuth { .. }
        ));
        assert_eq!(capabilities.lock().unwrap().top_level_calls, 0);
        assert_eq!(
            set.credentials(&id).unwrap(),
            host_bundle("host-access", None, None)
        );
        set.bring_up(&id, true, None).await.unwrap();
        assert_eq!(state.access_token().await.as_deref(), Some("host-access"));

        let mut rejected = host_bundle("rejected-access", None, None);
        rejected.fields.insert(
            "services_client_interactive_host_generation".into(),
            SecretValue::Bytes(SecretBytes(u64::MAX.to_le_bytes().to_vec())),
        );
        capabilities.lock().unwrap().reject_top_level = true;
        assert!(set.update_credentials(&id, rejected, None).await.is_err());
        assert!(matches!(
            set.auth_state(&id),
            Some(ConnectionAuthState::AwaitingAuth { .. })
        ));
        assert_eq!(
            set.credentials(&id).unwrap(),
            host_bundle("rejected-access", None, None),
            "a rejected update retains its sanitized supplied candidate"
        );
        assert_eq!(state.access_token().await.as_deref(), Some("host-access"));
        set.remove_connection(&id).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn contended_machine_bring_up_keeps_recovery_and_expiry() {
        if !in_child("contended_machine_bring_up_keeps_recovery_and_expiry") {
            return;
        }
        let host = register_host();
        let (oidc, discovery_url) = mock_oidc_client_credentials_no_refresh().await;
        let state = Arc::new(Mutex::new(CapState::default()));
        let channel = spawn_capabilities(state.clone()).await;
        let (driver, transport, _) = build_driver(discovery_url, channel);
        let set = Arc::new(ConnectionSet::with_defaults());
        let id = ConnectionId("contended-machine".into());
        host.refuse_next_lock.store(true, Ordering::SeqCst);
        assert!(matches!(
            set.add_connection(
                conn(&id.0),
                Arc::new(driver),
                client_credentials_bundle("service", "secret"),
                None,
            )
            .await
            .unwrap(),
            ConnectionAuthState::AwaitingAuth { .. }
        ));
        assert_eq!(count_token_posts(&oidc).await, 0);
        set.bring_up(&id, true, None).await.unwrap();
        assert_eq!(count_grant_posts(&oidc, "client_credentials").await, 1);

        // A rejected validation parks the effective M2M bundle, including its
        // stamped access-token expiry, for a stored-lineage bring-up.
        let stamped = set.credentials(&id).unwrap();
        state.lock().unwrap().reject_top_level = true;
        assert!(set.update_credentials(&id, stamped, None).await.is_err());
        assert!(matches!(
            set.auth_state(&id),
            Some(ConnectionAuthState::AwaitingAuth { .. })
        ));
        state.lock().unwrap().reject_top_level = false;
        set.bring_up(&id, true, None).await.unwrap();
        assert!(matches!(
            set.auth_state(&id),
            Some(ConnectionAuthState::Authenticated {
                expires_at: Some(expires_at),
                ..
            }) if expires_at > SystemTime::now() + Duration::from_secs(3500)
        ));
        assert_eq!(count_grant_posts(&oidc, "client_credentials").await, 1);

        state.lock().unwrap().fail_first_list_services = true;
        set.with_recovery(&id, || {
            let transport = transport.clone();
            async move {
                let mut client = transport.capabilities_client().await?;
                client
                    .list_services(Request::new(cap::ListServicesRequest {}))
                    .await
                    .map(|response| response.into_inner())
                    .map_err(map_status)
            }
        })
        .await
        .unwrap();
        assert_eq!(state.lock().unwrap().list_services_calls, 2);
        assert_eq!(count_grant_posts(&oidc, "client_credentials").await, 2);
        assert_eq!(count_grant_posts(&oidc, "refresh_token").await, 0);
        set.remove_connection(&id).await.unwrap();
        assert_eq!(host.gets.load(Ordering::SeqCst), 0);
        assert_eq!(host.puts.load(Ordering::SeqCst), 0);
        assert_eq!(host.deletes.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn remove_host_token_connection_keeps_foreign_sign_in() {
        if !in_child("remove_host_token_connection_keeps_foreign_sign_in") {
            return;
        }
        let host = register_host();
        let (oidc, discovery_url) = mock_oidc().await;
        let channel = spawn_capabilities(Arc::new(Mutex::new(CapState::default()))).await;
        let (driver, _, _) = build_driver(discovery_url, channel);
        seed_row(host, &driver, "foreign-access", "foreign-refresh", 7);
        let snapshot = host.secrets.lock().unwrap().clone();
        let set = Arc::new(ConnectionSet::with_defaults());
        let id = ConnectionId("host-with-foreign-row".into());
        assert!(matches!(
            set.add_connection(
                conn_with_source(&id.0, false),
                Arc::new(driver),
                host_bundle("host-access", Some("host-refresh"), None),
                None,
            )
            .await
            .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));

        set.remove_connection(&id).await.unwrap();
        // Exact map equality also excludes a new generation marker.
        assert_eq!(*host.secrets.lock().unwrap(), snapshot);
        assert_eq!(host.deletes.load(Ordering::SeqCst), 0);
        assert_eq!(host.puts.load(Ordering::SeqCst), 0);
        assert_eq!(count_grant_posts(&oidc, "refresh_token").await, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn update_to_host_bundle_leaves_prior_row_untouched() {
        if !in_child("update_to_host_bundle_leaves_prior_row_untouched") {
            return;
        }
        let host = register_host();
        let (_oidc, discovery_url) = mock_oidc().await;
        let channel = spawn_capabilities(Arc::new(Mutex::new(CapState::default()))).await;
        let (driver, _, state) = build_driver(discovery_url, channel);
        *host.publication.lock().unwrap() = Some(state);
        let driver = Arc::new(driver);
        let set = Arc::new(ConnectionSet::with_defaults());
        let id = ConnectionId("plugin-to-host".into());
        assert!(matches!(
            set.add_connection(conn(&id.0), driver.clone(), SecretBundle::default(), None)
                .await
                .unwrap(),
            ConnectionAuthState::AwaitingAuth { .. }
        ));
        sign_in(&set, &id).await;
        assert!(
            oauth_secret_store::read_pair(
                "test",
                driver.backend_kind(),
                &driver.stable_id().unwrap()
            )
            .unwrap()
            .is_some()
        );
        let snapshot = host.secrets.lock().unwrap().clone();
        let puts = host.puts.load(Ordering::SeqCst);

        assert!(matches!(
            set.update_credentials(&id, host_bundle("host-access", None, None), None)
                .await
                .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        assert_eq!(*host.secrets.lock().unwrap(), snapshot);
        assert_eq!(host.puts.load(Ordering::SeqCst), puts);
        set.remove_connection(&id).await.unwrap();
        assert_eq!(*host.secrets.lock().unwrap(), snapshot);
        assert_eq!(host.puts.load(Ordering::SeqCst), puts);
        assert_eq!(host.deletes.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn anonymous_host_update_leaves_prior_row_untouched() {
        if !in_child("anonymous_host_update_leaves_prior_row_untouched") {
            return;
        }
        let host = register_host();
        let (oidc, discovery_url) = mock_oidc().await;
        let capabilities = Arc::new(Mutex::new(CapState::default()));
        let channel = spawn_capabilities(capabilities.clone()).await;
        let (driver, transport, state) = build_driver(discovery_url, channel);
        *host.publication.lock().unwrap() = Some(state.clone());
        let driver = Arc::new(driver);
        let set = Arc::new(ConnectionSet::with_defaults());
        let id = ConnectionId("anonymous-plugin-to-host".into());
        assert!(matches!(
            set.add_connection(conn(&id.0), driver.clone(), SecretBundle::default(), None)
                .await
                .unwrap(),
            ConnectionAuthState::AwaitingAuth { .. }
        ));
        sign_in(&set, &id).await;
        assert!(driver.load_stored_credentials().await.unwrap().is_some());
        assert_eq!(state.access_token().await.as_deref(), Some("fresh-access"));
        let snapshot = host.secrets.lock().unwrap().clone();
        let puts = host.puts.load(Ordering::SeqCst);
        let deletes = host.deletes.load(Ordering::SeqCst);

        // Missing auth-config makes discovery accept the candidate anonymously.
        oidc.reset().await;
        assert_eq!(
            set.update_credentials(
                &id,
                host_bundle("host-access", Some("host-refresh"), None),
                None,
            )
            .await
            .unwrap(),
            ConnectionAuthState::Anonymous
        );
        assert_eq!(state.access_token().await, None);
        assert_eq!(state.refresh_token().await, None);
        assert_eq!(state.access_token_expires_at().await, None);
        assert_eq!(state.client_credentials().await, None);
        assert!(!state.has_silent_grant());
        transport
            .capabilities_client()
            .await
            .unwrap()
            .list_top_level_addresses(cap::ListTopLevelAddressesRequest {})
            .await
            .unwrap();
        assert_eq!(capabilities.lock().unwrap().last_top_level_bearer, None);
        assert!(driver.load_stored_credentials().await.unwrap().is_none());
        assert_eq!(set.persist_debt(&id), Some(false));
        assert_eq!(*host.secrets.lock().unwrap(), snapshot);
        assert_eq!(count_token_posts(&oidc).await, 0);

        set.remove_connection(&id).await.unwrap();
        assert_eq!(*host.secrets.lock().unwrap(), snapshot);
        assert_eq!(host.puts.load(Ordering::SeqCst), puts);
        assert_eq!(host.deletes.load(Ordering::SeqCst), deletes);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn in_flight_host_update_preserves_the_stored_sign_in() {
        if !in_child("in_flight_host_update_preserves_the_stored_sign_in") {
            return;
        }
        let host = register_host();
        let (oidc, discovery_url) = mock_oidc().await;
        let capabilities = Arc::new(Mutex::new(CapState::default()));
        let channel = spawn_capabilities(capabilities.clone()).await;
        let (driver, transport, state) = build_driver(discovery_url, channel);
        *host.publication.lock().unwrap() = Some(state);
        let driver = Arc::new(driver);
        let set = Arc::new(ConnectionSet::with_defaults());
        let id = ConnectionId("in-flight-plugin-to-host".into());
        let interactive = host_bundle(
            "interactive-access",
            Some("interactive-refresh"),
            Some(SystemTime::now() + Duration::from_secs(3600)),
        );
        persist(&driver, &interactive, Expect::Absent, WriteKind::SignIn).unwrap();
        assert!(matches!(
            set.add_connection(conn(&id.0), driver.clone(), SecretBundle::default(), None)
                .await
                .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        let snapshot = host.secrets.lock().unwrap().clone();
        let puts = host.puts.load(Ordering::SeqCst);
        let deletes = host.deletes.load(Ordering::SeqCst);
        let entered = Arc::new(tokio::sync::Notify::new());
        let gate = Arc::new(tokio::sync::Notify::new());
        {
            let mut state = capabilities.lock().unwrap();
            state.entered_top_level = Some(entered.clone());
            state.gate_top_level = Some(gate.clone());
            state.fail_first_list_services = true;
        }
        let update = {
            let set = set.clone();
            let id = id.clone();
            tokio::spawn(async move {
                set.update_credentials(
                    &id,
                    host_bundle("host-access", Some("host-refresh"), None),
                    None,
                )
                .await
            })
        };
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .expect("the supplied update reaches verification");
        assert_eq!(
            driver.load_stored_credentials().await.unwrap_err().code(),
            ErrorCode::Transient,
            "the still-owned row is unavailable only while the update is pending"
        );
        let error = tokio::time::timeout(
            Duration::from_secs(2),
            set.with_recovery(&id, || {
                let transport = transport.clone();
                async move {
                    let mut client = transport.capabilities_client().await?;
                    client
                        .list_services(Request::new(cap::ListServicesRequest {}))
                        .await
                        .map(|response| response.into_inner())
                        .map_err(map_status)
                }
            }),
        )
        .await
        .expect("the refused request does not wait on the pending update")
        .expect_err("the pending host update fences recovery of the prior identity");
        assert_eq!(error.code(), ErrorCode::AuthRequired);
        assert_eq!(capabilities.lock().unwrap().list_services_calls, 1);
        assert_eq!(count_token_posts(&oidc).await, 0);
        assert_eq!(*host.secrets.lock().unwrap(), snapshot);
        assert_eq!(host.puts.load(Ordering::SeqCst), puts);
        assert_eq!(host.deletes.load(Ordering::SeqCst), deletes);

        tokio::time::timeout(Duration::from_secs(5), set.remove_connection(&id))
            .await
            .expect("removal cancels and drains the blocked verification")
            .unwrap();
        // Deleting the plugin-owned pair checkpoints its generation so a later
        // sign-in cannot reuse it. This is the removal's only durable write.
        assert_eq!(host.puts.load(Ordering::SeqCst), puts + 1);
        let error = tokio::time::timeout(Duration::from_secs(2), update)
            .await
            .expect("removal cancels the update without caller cancellation")
            .unwrap()
            .unwrap_err();
        gate.notify_one();
        assert_eq!(error.code(), ErrorCode::Cancelled);
        assert!(
            oauth_secret_store::read_pair(
                "test",
                driver.backend_kind(),
                &driver.stable_id().unwrap()
            )
            .unwrap()
            .is_none(),
            "removal deletes the plugin's row after the uncommitted host update is cancelled"
        );
        assert!(host.deletes.load(Ordering::SeqCst) > deletes);
        let mut expected = snapshot;
        let key = row_key(&driver);
        let removed = StoredPair::decode(&expected.remove(&key).unwrap().0).unwrap();
        expected.insert(
            (key.0, key.1, "oauth_pair_generation".into()),
            SecretBytes(removed.generation.to_string().into_bytes()),
        );
        assert_eq!(*host.secrets.lock().unwrap(), expected);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rejected_host_replacement_keeps_the_stored_sign_in_untouched() {
        if !in_child("rejected_host_replacement_keeps_the_stored_sign_in_untouched") {
            return;
        }
        let host = register_host();
        let (oidc, discovery_url) = mock_oidc().await;
        let state = Arc::new(Mutex::new(CapState::default()));
        let channel = spawn_capabilities(state.clone()).await;
        let (driver, _, disco) = build_driver(discovery_url, channel);
        *host.publication.lock().unwrap() = Some(disco.clone());
        let driver = Arc::new(driver);
        let set = Arc::new(ConnectionSet::new(
            ovstorage_plugin::connection::ConnectionSetConfig {
                min_refresh_delay: Duration::from_millis(50),
                ..Default::default()
            },
        ));
        let id = ConnectionId("rejected-plugin-to-host".into());
        let interactive = host_bundle(
            "interactive-access",
            Some("interactive-refresh"),
            Some(SystemTime::now() + Duration::from_secs(3600)),
        );
        persist(&driver, &interactive, Expect::Absent, WriteKind::SignIn).unwrap();
        assert!(matches!(
            set.add_connection(conn(&id.0), driver.clone(), SecretBundle::default(), None)
                .await
                .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        let snapshot = host.secrets.lock().unwrap().clone();
        let puts = host.puts.load(Ordering::SeqCst);
        let deletes = host.deletes.load(Ordering::SeqCst);
        state.lock().unwrap().reject_top_level = true;
        assert!(
            set.update_credentials(
                &id,
                host_bundle("rejected-host-access", Some("host-refresh"), None),
                None,
            )
            .await
            .is_err()
        );
        let gets = host.gets.load(Ordering::SeqCst);
        let top_level_calls = {
            let mut state = state.lock().unwrap();
            state.reject_top_level = false;
            state.top_level_calls
        };
        assert!(matches!(
            set.auth_state(&id),
            Some(ConnectionAuthState::AwaitingAuth {
                reason: ovstorage_plugin::AuthReason::CredentialsRotated,
                ..
            })
        ));
        assert!(driver.load_stored_credentials().await.unwrap().is_none());
        let lock_calls = host.lock_calls.load(Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(2), async {
            while host.lock_calls.load(Ordering::SeqCst) <= lock_calls + 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the parked timer observes the rejected host replacement");
        assert!(matches!(
            set.auth_state(&id),
            Some(ConnectionAuthState::AwaitingAuth {
                reason: ovstorage_plugin::AuthReason::CredentialsRotated,
                ..
            })
        ));
        assert_eq!(state.lock().unwrap().top_level_calls, top_level_calls);
        assert_eq!(host.gets.load(Ordering::SeqCst), gets);
        assert_eq!(count_token_posts(&oidc).await, 0);

        set.remove_connection(&id).await.unwrap();
        assert_eq!(host.gets.load(Ordering::SeqCst), gets);
        assert_eq!(host.puts.load(Ordering::SeqCst), puts);
        assert_eq!(host.deletes.load(Ordering::SeqCst), deletes);
        assert_eq!(*host.secrets.lock().unwrap(), snapshot);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn interactive_sign_in_after_host_bundle_persists() {
        if !in_child("interactive_sign_in_after_host_bundle_persists") {
            return;
        }
        let host = register_host();
        let (_oidc, discovery_url) = mock_oidc().await;
        let channel = spawn_capabilities(Arc::new(Mutex::new(CapState::default()))).await;
        let (driver, _, state) = build_driver(discovery_url, channel);
        *host.publication.lock().unwrap() = Some(state);
        let driver = Arc::new(driver);
        let stable = driver.stable_id().unwrap();
        let set = Arc::new(ConnectionSet::with_defaults());
        let id = ConnectionId("host-to-plugin".into());
        assert!(matches!(
            set.add_connection(
                conn(&id.0),
                driver.clone(),
                host_bundle("host-access", Some("host-refresh"), None),
                None,
            )
            .await
            .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        assert_eq!(host.puts.load(Ordering::SeqCst), 0);
        sign_in(&set, &id).await;
        let stored = oauth_secret_store::read_pair("test", driver.backend_kind(), &stable)
            .unwrap()
            .expect("interactive sign-in persists its pair");
        assert_eq!(stored.refresh_token, "rotated-refresh");
        assert!(host.puts.load(Ordering::SeqCst) >= 1);

        set.remove_connection(&id).await.unwrap();
        assert!(
            oauth_secret_store::read_pair("test", driver.backend_kind(), &stable)
                .unwrap()
                .is_none()
        );
        assert!(host.deletes.load(Ordering::SeqCst) >= 1);
        assert_eq!(
            *host.secrets.lock().unwrap(),
            HashMap::from([(
                (
                    driver.backend_kind().into(),
                    stable.0,
                    "oauth_pair_generation".into()
                ),
                SecretBytes(stored.generation.to_string().into_bytes()),
            )]),
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn first_sign_in_reconciles_a_failed_store_write_when_consumed() {
        if !in_child("first_sign_in_reconciles_a_failed_store_write_when_consumed") {
            return;
        }
        let host = register_host();
        let (oidc, discovery_url) = mock_oidc().await;
        let capabilities = Arc::new(Mutex::new(CapState::default()));
        let channel = spawn_capabilities(capabilities.clone()).await;
        let (driver, transport, state) = build_driver(discovery_url, channel);
        *host.publication.lock().unwrap() = Some(state.clone());
        let driver = Arc::new(driver);
        let set = Arc::new(ConnectionSet::with_defaults());
        let id = ConnectionId("unassigned-first-sign-in".into());
        assert!(matches!(
            set.add_connection(conn(&id.0), driver.clone(), SecretBundle::default(), None)
                .await
                .unwrap(),
            ConnectionAuthState::AwaitingAuth { .. }
        ));
        assert!(host.secrets.lock().unwrap().is_empty());

        host.fail_reads.store(true, Ordering::SeqCst);
        let stream = set
            .authenticate(&id, InteractiveAuthCapability::Headless, None)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            while host.failed_reads.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the first sign-in reaches its failing durable write");
        // Restore storage only after the flow's failed operation releases it.
        // Leave the event unread so set-side reconciliation sees the repair.
        tokio::task::spawn_blocking(move || {
            let _store = host.refresh.lock().unwrap();
            host.fail_reads.store(false, Ordering::SeqCst);
        })
        .await
        .unwrap();
        assert_eq!(host.failed_reads.load(Ordering::SeqCst), 1);
        assert!(host.secrets.lock().unwrap().is_empty());
        assert_eq!(state.access_token().await.as_deref(), Some("fresh-access"));

        let events = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>())
            .await
            .unwrap()
            .expect("an unassigned connection keeps its valid first sign-in");
        assert!(
            events
                .iter()
                .any(|event| matches!(event, AuthEvent::Succeeded { .. })),
            "set-side persistence reconciles the valid credential: {events:?}"
        );
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, AuthEvent::Failed { .. })),
            "ordinary first-sign-in storage failure is not a host transfer failure: {events:?}"
        );
        assert!(matches!(
            set.auth_state(&id),
            Some(ConnectionAuthState::Authenticated { .. })
        ));
        assert_eq!(set.persist_debt(&id), Some(false));
        let stored = driver.load_stored_credentials().await.unwrap().unwrap();
        assert_eq!(
            pair(&stored.credentials),
            pair(&set.credentials(&id).unwrap())
        );
        assert_eq!(pair(&stored.credentials).access_token, "fresh-access");
        assert_eq!(pair(&stored.credentials).refresh_token, "rotated-refresh");
        let snapshot = host.secrets.lock().unwrap().clone();
        let puts = host.puts.load(Ordering::SeqCst);
        let deletes = host.deletes.load(Ordering::SeqCst);

        cancel_supplied_update(
            &set,
            &id,
            &driver,
            &oidc,
            &state,
            &capabilities,
            CancelUpdatePhase::Grant,
        )
        .await;
        assert_eq!(*host.secrets.lock().unwrap(), snapshot);
        assert_eq!(host.puts.load(Ordering::SeqCst), puts);
        assert_eq!(host.deletes.load(Ordering::SeqCst), deletes);
        let after_cancel = driver.load_stored_credentials().await.unwrap().unwrap();
        assert_eq!(after_cancel.generation, stored.generation);
        assert_eq!(after_cancel.credentials, stored.credentials);

        Mock::given(method("POST"))
            .and(path("/token"))
            .and(wiremock::matchers::body_string_contains(
                "refresh_token=rotated-refresh",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "reconciled-access", "token_type": "Bearer",
                "expires_in": 3600, "refresh_token": "reconciled-refresh",
            })))
            .with_priority(1)
            .expect(1)
            .mount(&oidc)
            .await;
        capabilities.lock().unwrap().fail_first_list_services = true;
        set.with_recovery(&id, || {
            let transport = transport.clone();
            async move {
                let mut client = transport.capabilities_client().await?;
                client
                    .list_services(Request::new(cap::ListServicesRequest {}))
                    .await
                    .map(|response| response.into_inner())
                    .map_err(map_status)
            }
        })
        .await
        .unwrap();
        assert_eq!(capabilities.lock().unwrap().list_services_calls, 2);
        assert_eq!(count_grant_posts(&oidc, "refresh_token").await, 1);
        assert_eq!(count_grant_posts(&oidc, "client_credentials").await, 1);
        assert_eq!(
            state.access_token().await.as_deref(),
            Some("reconciled-access")
        );
        let recovered = driver.load_stored_credentials().await.unwrap().unwrap();
        assert!(recovered.generation > stored.generation);
        assert_eq!(
            pair(&recovered.credentials).access_token,
            "reconciled-access"
        );
        assert_eq!(
            pair(&recovered.credentials).refresh_token,
            "reconciled-refresh"
        );

        set.remove_connection(&id).await.unwrap();
        assert!(!host.secrets.lock().unwrap().contains_key(&row_key(&driver)));
        assert!(host.deletes.load(Ordering::SeqCst) > deletes);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn interactive_commit_retains_only_the_credential_fields() {
        if !in_child("interactive_commit_retains_only_the_credential_fields") {
            return;
        }
        let host = register_host();
        for refresh in [Some("signed-in-refresh"), None] {
            let (oidc, discovery_url) = mock_oidc().await;
            Mock::given(method("POST"))
                .and(path("/token"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "signed-in-access", "token_type": "Bearer",
                    "expires_in": 3600, "refresh_token": refresh,
                })))
                .with_priority(1)
                .expect(1)
                .mount(&oidc)
                .await;
            let channel = spawn_capabilities(Arc::new(Mutex::new(CapState::default()))).await;
            let (driver, _, state) = build_driver(discovery_url, channel);
            *host.publication.lock().unwrap() = Some(state);
            let set = Arc::new(ConnectionSet::with_defaults());
            let id = ConnectionId("interactive-held-fields".into());
            set.add_connection(
                conn(&id.0),
                Arc::new(driver),
                host_bundle("host-access", None, None),
                None,
            )
            .await
            .unwrap();

            sign_in(&set, &id).await;
            let Some(ConnectionAuthState::Authenticated { expires_at, .. }) = set.auth_state(&id)
            else {
                panic!("interactive sign-in authenticates the connection");
            };
            // Only a sign-in the plugin can renew carries an expiry, in the
            // reported state and in the held bundle alike.
            assert_eq!(
                expires_at.is_some_and(|at| at > SystemTime::now()),
                refresh.is_some(),
                "the expiry follows renewability"
            );
            assert_eq!(
                set.credentials(&id).unwrap(),
                oauth_secret_store::oauth_bundle("signed-in-access", refresh, expires_at),
                "the held bundle matches the sign-in credential without handoff metadata"
            );
            set.unregister_connection(&id).await.unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_in_flight_interactive_grant_keeps_the_newer_host_bearer() {
        if !in_child("an_in_flight_interactive_grant_keeps_the_newer_host_bearer") {
            return;
        }
        let host = register_host();
        let (oidc, discovery_url) = mock_oidc().await;
        let polling = Arc::new(tokio::sync::Notify::new());
        let allow_grant = Arc::new(AtomicBool::new(false));
        let granted = Arc::new(AtomicUsize::new(0));
        let notify = polling.clone();
        let allowed = allow_grant.clone();
        let grants = granted.clone();
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(wiremock::matchers::body_string_contains("device_code="))
            .respond_with(move |_: &wiremock::Request| {
                if !allowed.load(Ordering::SeqCst) {
                    notify.notify_one();
                    return ResponseTemplate::new(400).set_body_json(serde_json::json!({
                        "error": "authorization_pending"
                    }));
                }
                grants.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "fresh-access", "token_type": "Bearer",
                    "expires_in": 3600, "refresh_token": "rotated-refresh",
                }))
            })
            .with_priority(1)
            .mount(&oidc)
            .await;
        let capabilities = Arc::new(Mutex::new(CapState::default()));
        let channel = spawn_capabilities(capabilities.clone()).await;
        let (driver, transport, state) = build_driver(discovery_url, channel);
        *host.publication.lock().unwrap() = Some(state.clone());
        let driver = Arc::new(driver);
        let set = Arc::new(ConnectionSet::with_defaults());
        let id = ConnectionId("in-flight-sign-in-host-replacement".into());
        assert!(matches!(
            set.add_connection(
                conn(&id.0),
                driver.clone(),
                host_bundle("host-access", None, None),
                None,
            )
            .await
            .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        let identity = state.identity_generation();
        let stream = set
            .authenticate(&id, InteractiveAuthCapability::Headless, None)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), polling.notified())
            .await
            .expect("the earlier sign-in reaches the device-token poll");
        assert!(matches!(
            set.update_credentials(&id, host_bundle("host-access-2", None, None), None)
                .await
                .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        assert_eq!(state.identity_generation(), identity + 1);
        let held = set.credentials(&id).unwrap();
        let auth_state = set.auth_state(&id);
        let stored = host.secrets.lock().unwrap().clone();
        allow_grant.store(true, Ordering::SeqCst);
        let events = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::task::spawn_blocking(move || stream.collect::<Vec<_>>()),
        )
        .await
        .expect("the superseded sign-in finishes")
        .unwrap();
        assert_eq!(granted.load(Ordering::SeqCst), 1);
        assert!(events.iter().any(|event| matches!(
            event,
            Err(error) if error.code() == ErrorCode::AuthCancelled
        )));
        assert!(!events.iter().any(|event| matches!(
            event,
            Ok(AuthEvent::Succeeded { .. } | AuthEvent::Failed { .. })
        )));
        assert_eq!(state.identity_generation(), identity + 1);
        assert_eq!(state.access_token().await.as_deref(), Some("host-access-2"));
        assert!(state.refresh_token().await.is_none());
        assert_eq!(set.credentials(&id).unwrap(), held);
        assert_eq!(set.auth_state(&id), auth_state);
        assert_eq!(*host.secrets.lock().unwrap(), stored);
        assert_eq!(host.puts.load(Ordering::SeqCst), 0);
        transport
            .capabilities_client()
            .await
            .unwrap()
            .list_top_level_addresses(cap::ListTopLevelAddressesRequest {})
            .await
            .unwrap();
        assert_eq!(
            capabilities
                .lock()
                .unwrap()
                .last_top_level_bearer
                .as_deref(),
            Some("Bearer host-access-2")
        );
        assert_eq!(count_grant_posts(&oidc, "refresh_token").await, 0);
        set.unregister_connection(&id).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_queued_interactive_transfer_error_keeps_the_newer_host_bundle() {
        if !in_child("a_queued_interactive_transfer_error_keeps_the_newer_host_bundle") {
            return;
        }
        let host = register_host();
        let (oidc, discovery_url) = mock_oidc().await;
        let capabilities = Arc::new(Mutex::new(CapState::default()));
        let channel = spawn_capabilities(capabilities.clone()).await;
        let (driver, transport, state) = build_driver(discovery_url, channel);
        *host.publication.lock().unwrap() = Some(state.clone());
        let driver = Arc::new(driver);
        let set = Arc::new(ConnectionSet::with_defaults());
        let id = ConnectionId("queued-transfer-error-host-replacement".into());
        set.add_connection(
            conn(&id.0),
            driver,
            host_bundle("host-access", None, None),
            None,
        )
        .await
        .unwrap();

        host.fail_reads.store(true, Ordering::SeqCst);
        let stream = set
            .authenticate(&id, InteractiveAuthCapability::Headless, None)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            while host.failed_reads.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the interactive ownership transfer reaches its failing store operation");
        tokio::task::spawn_blocking(move || {
            let _store = host.refresh.lock().unwrap();
            host.fail_reads.store(false, Ordering::SeqCst);
        })
        .await
        .unwrap();
        assert_eq!(host.failed_reads.load(Ordering::SeqCst), 1);

        assert!(matches!(
            set.update_credentials(&id, host_bundle("host-access-2", None, None), None)
                .await
                .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        let held = set.credentials(&id).unwrap();
        let auth_state = set.auth_state(&id);
        let stored = host.secrets.lock().unwrap().clone();
        let puts = host.puts.load(Ordering::SeqCst);
        let deletes = host.deletes.load(Ordering::SeqCst);
        let events = tokio::task::spawn_blocking(move || stream.collect::<Vec<_>>())
            .await
            .unwrap();
        assert!(
            events.iter().any(|event| matches!(
                event,
                Err(error) if error.code() == ErrorCode::AuthCancelled
            )),
            "supersession takes precedence over the saved transfer error: {events:?}"
        );
        assert!(
            !events.iter().any(|event| matches!(
                event,
                Ok(AuthEvent::Succeeded { .. } | AuthEvent::Failed { .. })
            )),
            "the obsolete failure must not park the winner: {events:?}"
        );
        assert_eq!(set.credentials(&id).unwrap(), held);
        assert_eq!(set.auth_state(&id), auth_state);
        assert_eq!(state.access_token().await.as_deref(), Some("host-access-2"));
        transport
            .capabilities_client()
            .await
            .unwrap()
            .list_top_level_addresses(cap::ListTopLevelAddressesRequest {})
            .await
            .unwrap();
        assert_eq!(
            capabilities
                .lock()
                .unwrap()
                .last_top_level_bearer
                .as_deref(),
            Some("Bearer host-access-2")
        );
        assert_eq!(*host.secrets.lock().unwrap(), stored);
        assert_eq!(host.puts.load(Ordering::SeqCst), puts);
        assert_eq!(host.deletes.load(Ordering::SeqCst), deletes);
        assert_eq!(count_grant_posts(&oidc, "refresh_token").await, 0);
        set.unregister_connection(&id).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_queued_interactive_success_keeps_the_newer_host_bundle() {
        if !in_child("a_queued_interactive_success_keeps_the_newer_host_bundle") {
            return;
        }
        let host = register_host();
        let (oidc, discovery_url) = mock_oidc().await;
        let capabilities = Arc::new(Mutex::new(CapState::default()));
        let channel = spawn_capabilities(capabilities.clone()).await;
        let (driver, _, state) = build_driver(discovery_url, channel);
        *host.publication.lock().unwrap() = Some(state.clone());
        let driver = Arc::new(driver);
        let set = Arc::new(ConnectionSet::with_defaults());
        let id = ConnectionId("queued-sign-in-host-replacement".into());
        assert!(matches!(
            set.add_connection(
                conn(&id.0),
                driver.clone(),
                host_bundle("host-access", None, None),
                None,
            )
            .await
            .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        let stream = set
            .authenticate(&id, InteractiveAuthCapability::Headless, None)
            .await
            .unwrap();
        // The flow installs and persists before sending success. Leave its
        // stream unread while a later host replacement commits.
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let stored = host
                    .secrets
                    .lock()
                    .unwrap()
                    .get(&row_key(&driver))
                    .and_then(|bytes| StoredPair::decode(&bytes.0));
                if stored.is_some_and(|pair| {
                    pair.access_token == "fresh-access" && pair.refresh_token == "rotated-refresh"
                }) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the unread interactive flow persists its credential");
        assert!(matches!(
            set.update_credentials(
                &id,
                host_bundle("host-access-2", Some("host-refresh-2"), None),
                None,
            )
            .await
            .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        let held = set.credentials(&id).unwrap();
        let auth_state = set.auth_state(&id);
        let stored = host.secrets.lock().unwrap().clone();
        assert_eq!(state.access_token().await.as_deref(), Some("host-access-2"));
        let events = tokio::task::spawn_blocking(move || stream.collect::<Vec<_>>())
            .await
            .unwrap();
        assert!(
            events.iter().any(|event| matches!(
                event,
                Err(error) if error.code() == ErrorCode::AuthCancelled
            )),
            "the superseded flow is cancelled without parking the winner: {events:?}"
        );
        assert!(
            !events.iter().any(|event| matches!(
                event,
                Ok(AuthEvent::Succeeded { .. } | AuthEvent::Failed { .. })
            )),
            "the superseded flow must not transition the winning connection: {events:?}"
        );
        assert_eq!(
            set.credentials(&id).unwrap(),
            held,
            "delayed interactive success must not replace the newer host bundle"
        );
        assert_eq!(set.auth_state(&id), auth_state);
        assert_eq!(state.access_token().await.as_deref(), Some("host-access-2"));
        assert_eq!(*host.secrets.lock().unwrap(), stored);

        Mock::given(method("POST"))
            .and(path("/token"))
            .and(wiremock::matchers::body_string_contains("device_code="))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "invalid_grant"
            })))
            .with_priority(1)
            .expect(1)
            .mount(&oidc)
            .await;
        let failed = set
            .authenticate(&id, InteractiveAuthCapability::Headless, None)
            .await
            .unwrap();
        let events = tokio::task::spawn_blocking(move || failed.collect::<Result<Vec<_>>>())
            .await
            .unwrap()
            .unwrap();
        assert!(
            events
                .iter()
                .any(|event| matches!(event, AuthEvent::Failed { .. })),
            "the later sign-in fails: {events:?}"
        );
        assert!(matches!(
            set.auth_state(&id),
            Some(ConnectionAuthState::AwaitingAuth { .. })
        ));
        set.bring_up(&id, true, None).await.unwrap();
        assert!(matches!(
            set.auth_state(&id),
            Some(ConnectionAuthState::Authenticated { .. })
        ));
        assert_eq!(set.credentials(&id).unwrap(), held);
        assert_eq!(state.access_token().await.as_deref(), Some("host-access-2"));
        assert_eq!(
            capabilities
                .lock()
                .unwrap()
                .last_top_level_bearer
                .as_deref(),
            Some("Bearer host-access-2")
        );
        assert_eq!(count_grant_posts(&oidc, "refresh_token").await, 0);
        assert_eq!(*host.secrets.lock().unwrap(), stored);
        set.unregister_connection(&id).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_interactive_bundle_delivered_before_a_host_update_is_superseded() {
        if !in_child("an_interactive_bundle_delivered_before_a_host_update_is_superseded") {
            return;
        }
        let host = register_host();
        for refresh in [Some("signed-in-refresh"), None] {
            let (oidc, discovery_url) = mock_oidc().await;
            Mock::given(method("POST"))
                .and(path("/token"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "signed-in-access", "token_type": "Bearer",
                    "expires_in": 3600, "refresh_token": refresh,
                })))
                .with_priority(1)
                .expect(1)
                .mount(&oidc)
                .await;
            let channel = spawn_capabilities(Arc::new(Mutex::new(CapState::default()))).await;
            let (driver, _, state) = build_driver(discovery_url, channel);
            *host.publication.lock().unwrap() = Some(state.clone());
            let driver = Arc::new(driver);
            let set = Arc::new(ConnectionSet::with_defaults());
            let id = ConnectionId("delivered-sign-in-host-replacement".into());
            assert!(matches!(
                set.add_connection(
                    conn(&id.0),
                    driver.clone(),
                    host_bundle("host-access", None, None),
                    None,
                )
                .await
                .unwrap(),
                ConnectionAuthState::Authenticated { .. }
            ));
            let stream = driver
                .interactive(conn(&id.0), InteractiveAuthCapability::Headless, None)
                .await
                .unwrap();
            let events = tokio::task::spawn_blocking(move || stream.collect::<Result<Vec<_>>>())
                .await
                .unwrap()
                .unwrap();
            let credentials = events
                .into_iter()
                .find_map(|event| match event {
                    AuthEvent::Succeeded { credentials, .. } => credentials,
                    _ => None,
                })
                .expect("the driver hands the current interactive bundle to the set");
            assert!(driver.credentials_are_current(&credentials));
            let identity = driver.identity_gen();

            // Model the set waiting to commit after the driver has delivered
            // success. Consumption's check passes before this replacement.
            assert!(matches!(
                set.update_credentials(
                    &id,
                    host_bundle("host-access-2", Some("host-refresh-2"), None),
                    None,
                )
                .await
                .unwrap(),
                ConnectionAuthState::Authenticated { .. }
            ));
            assert_eq!(driver.identity_gen(), identity + 1);
            assert!(state.refresh_token().await.is_none());
            assert!(
                !driver.credentials_are_current(&credentials),
                "the commit check must reject the earlier interactive bundle after replacement"
            );
            assert_eq!(state.access_token().await.as_deref(), Some("host-access-2"));
            set.unregister_connection(&id).await.unwrap();
        }
    }

    /// The layer forwards `ConnectionRequest.persist` only into
    /// `ConnectionSource::Runtime { persisted }`; the two tests vary that flag.
    async fn host_bundle_writes_no_secret_rows(persisted: bool) {
        let host = register_host();
        let (oidc, discovery_url) = mock_oidc().await;
        let state = Arc::new(Mutex::new(CapState {
            fail_first_list_services: true,
            ..CapState::default()
        }));
        let channel = spawn_capabilities(state.clone()).await;
        let (driver, transport, _) = build_driver(discovery_url, channel);
        let set = Arc::new(ConnectionSet::with_defaults());
        let id = ConnectionId("host-no-store".into());
        assert!(matches!(
            set.add_connection(
                conn_with_source(&id.0, persisted),
                Arc::new(driver),
                host_bundle(
                    "host-access",
                    Some("host-refresh"),
                    Some(SystemTime::now() + Duration::from_secs(3600)),
                ),
                None,
            )
            .await
            .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        let result = set
            .with_recovery(&id, || {
                let transport = transport.clone();
                async move {
                    let mut client = transport.capabilities_client().await?;
                    client
                        .list_services(Request::new(cap::ListServicesRequest {}))
                        .await
                        .map(|response| response.into_inner())
                        .map_err(map_status)
                }
            })
            .await;
        assert_eq!(result.unwrap_err().code(), ErrorCode::AuthRequired);
        assert_eq!(state.lock().unwrap().list_services_calls, 1);
        assert!(matches!(
            set.update_credentials(
                &id,
                host_bundle("host-access-2", Some("host-refresh-2"), None),
                None,
            )
            .await
            .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        set.remove_connection(&id).await.unwrap();
        assert_eq!(host.puts.load(Ordering::SeqCst), 0);
        assert_eq!(host.deletes.load(Ordering::SeqCst), 0);
        assert!(host.secrets.lock().unwrap().is_empty());
        assert_eq!(count_grant_posts(&oidc, "refresh_token").await, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_bundle_writes_no_secret_rows_persist_false() {
        if !in_child("host_bundle_writes_no_secret_rows_persist_false") {
            return;
        }
        host_bundle_writes_no_secret_rows(false).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn host_bundle_writes_no_secret_rows_persist_true() {
        if !in_child("host_bundle_writes_no_secret_rows_persist_true") {
            return;
        }
        host_bundle_writes_no_secret_rows(true).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn oauth_replacement_by_the_host_leaves_the_stored_sign_in() {
        if !in_child("oauth_replacement_by_the_host_leaves_the_stored_sign_in") {
            return;
        }
        let host = register_host();
        let (oidc, discovery_url) = mock_oidc_client_credentials_no_refresh().await;
        let channel = spawn_capabilities(Arc::new(Mutex::new(CapState::default()))).await;
        let (driver, transport, state) = build_driver(discovery_url.clone(), channel);
        // A plugin-owned candidate shares the live identity fence. The active
        // driver's host ownership makes its own store verbs short-circuit.
        let pending_sign_in = OmniverseStorageDriver::new(
            Some(discovery_url),
            state.clone(),
            transport,
            reqwest::Client::new(),
            "",
            false,
        )
        .unwrap();
        *host.publication.lock().unwrap() = Some(state.clone());
        let driver = Arc::new(driver);
        let set = Arc::new(ConnectionSet::new(Default::default()));
        let id = ConnectionId("replace-oauth".into());
        let interactive = oauth_secret_store::oauth_bundle(
            "interactive-access",
            Some("interactive-refresh"),
            Some(SystemTime::now() + Duration::from_secs(3600)),
        );
        persist(&driver, &interactive, Expect::Absent, WriteKind::SignIn).unwrap();
        assert!(matches!(
            set.add_connection(conn(&id.0), driver.clone(), SecretBundle::default(), None)
                .await
                .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        let stored = driver.load_stored_credentials().await.unwrap().unwrap();
        assert_eq!(pair(&stored.credentials).access_token, "interactive-access");
        assert_eq!(
            pair(&stored.credentials).refresh_token,
            "interactive-refresh"
        );
        assert_eq!(count_token_posts(&oidc).await, 0);
        let stable = driver.stable_id().unwrap();
        let old_identity = pending_sign_in.identity_gen();
        let replacement = oauth_secret_store::oauth_bundle(
            "replacement-access",
            Some("replacement-refresh"),
            Some(SystemTime::now() + Duration::from_secs(3600)),
        );
        assert!(matches!(
            set.update_credentials(&id, replacement.clone(), None)
                .await
                .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        assert!(driver.load_stored_credentials().await.unwrap().is_none());
        let unchanged = oauth_secret_store::read_pair("test", driver.backend_kind(), &stable)
            .unwrap()
            .unwrap();
        assert_eq!(unchanged.generation, stored.generation);
        assert_eq!(unchanged.access_token, "interactive-access");
        assert_eq!(unchanged.refresh_token, "interactive-refresh");
        assert_eq!(unchanged.to_bundle(), stored.credentials);
        assert_eq!(set.persist_debt(&id), Some(false));
        assert_eq!(
            state.access_token().await.as_deref(),
            Some("replacement-access")
        );
        assert_ne!(
            state.refresh_token().await.as_deref(),
            Some("replacement-refresh")
        );
        assert_eq!(count_token_posts(&oidc).await, 0);
        // Publish a concurrent sign-in to advance the identity fence. The
        // staged candidate must then be rejected even when it knows the current
        // durable generation.
        state
            .replace_tokens("winner-access".into(), Some("winner-refresh".into()), None)
            .await;
        assert!(driver.identity_gen() > old_identity);
        assert_eq!(
            persist_at_generation(
                &pending_sign_in,
                &interactive,
                Expect::Generation(unchanged.generation),
                WriteKind::SignIn,
                old_identity
            )
            .unwrap_err()
            .code(),
            ErrorCode::AuthCancelled
        );
        assert_eq!(
            oauth_secret_store::read_pair("test", driver.backend_kind(), &stable)
                .unwrap()
                .unwrap(),
            unchanged
        );
        assert_eq!(count_token_posts(&oidc).await, 0);
        set.unregister_connection(&id).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn interactive_to_m2m_replacement_keeps_background_refreshing() {
        if !in_child("interactive_to_m2m_replacement_keeps_background_refreshing") {
            return;
        }
        let host = register_host();
        let (oidc, discovery_url) = mock_oidc_client_credentials_no_refresh().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "machine-access",
                "token_type": "Bearer",
                "expires_in": 1
            })))
            .with_priority(1)
            .mount(&oidc)
            .await;
        let channel = spawn_capabilities(Arc::new(Mutex::new(CapState::default()))).await;
        let (driver, _transport, state) = build_driver(discovery_url, channel);
        *host.publication.lock().unwrap() = Some(state.clone());
        let driver = Arc::new(driver);
        let set = Arc::new(ConnectionSet::new(
            ovstorage_plugin::connection::ConnectionSetConfig {
                min_refresh_delay: Duration::from_millis(50),
                ..Default::default()
            },
        ));
        let id = ConnectionId("switch-to-m2m".into());
        let interactive = oauth_secret_store::oauth_bundle(
            "interactive-access",
            Some("interactive-refresh"),
            Some(SystemTime::now() + Duration::from_secs(3600)),
        );
        persist(&driver, &interactive, Expect::Absent, WriteKind::SignIn).unwrap();
        assert!(matches!(
            set.add_connection(conn(&id.0), driver.clone(), SecretBundle::default(), None)
                .await
                .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        let stored = driver.load_stored_credentials().await.unwrap().unwrap();
        assert_eq!(pair(&stored.credentials).access_token, "interactive-access");
        assert_eq!(
            pair(&stored.credentials).refresh_token,
            "interactive-refresh"
        );
        assert_eq!(count_token_posts(&oidc).await, 0);

        assert!(matches!(
            set.update_credentials(&id, client_credentials_bundle("service", "secret"), None)
                .await
                .unwrap(),
            ConnectionAuthState::Authenticated { .. }
        ));
        assert!(driver.load_stored_credentials().await.unwrap().is_none());
        tokio::time::timeout(Duration::from_secs(3), async {
            while count_grant_posts(&oidc, "client_credentials").await < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the M2M replacement must run a background client-credentials grant");
        assert!(matches!(
            set.auth_state(&id),
            Some(ConnectionAuthState::Authenticated { .. })
        ));
        assert_eq!(
            state.access_token().await.as_deref(),
            Some("machine-access")
        );
        assert_eq!(
            state.client_credentials().await,
            Some(("service".into(), "secret".into()))
        );
        assert_eq!(count_grant_posts(&oidc, "refresh_token").await, 0);
        let durable = oauth_secret_store::read_pair(
            "test",
            driver.backend_kind(),
            &driver.stable_id().unwrap(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(durable.generation, stored.generation);
        assert_eq!(durable.to_bundle(), stored.credentials);
    }

    #[tokio::test]
    async fn pair_verbs_preserve_tokens_and_compare_generations() {
        if !in_child("pair_verbs_preserve_tokens_and_compare_generations") {
            return;
        }
        let host = register_host();
        let channel = Channel::balance_list(std::iter::once(
            tonic::transport::Endpoint::try_from("http://[::1]:1").unwrap(),
        ));
        let (driver, transport, state) = build_driver("https://pair.example".into(), channel);
        *host.publication.lock().unwrap() = Some(state.clone());
        let stable = driver.stable_id().unwrap();
        // Legacy fields cannot seed a credential lineage.
        host.secrets.lock().unwrap().insert(
            (
                driver.backend_kind().into(),
                stable.0.clone(),
                "refresh_token".into(),
            ),
            SecretBytes(b"legacy-refresh".to_vec()),
        );
        assert!(driver.load_stored_credentials().await.unwrap().is_none());
        let expires = Some(SystemTime::now() + Duration::from_secs(3600));
        let first = oauth_secret_store::oauth_bundle("stored-access", Some("rt-1"), expires);
        assert!(matches!(
            persist(&driver, &first, Expect::Absent, WriteKind::SignIn).unwrap(),
            PersistOutcome::Written { generation: 1 }
        ));
        let loaded = driver.load_stored_credentials().await.unwrap().unwrap();
        assert_eq!(loaded.generation, 1);
        assert_eq!(
            oauth_secret_store::sign_in_generation_of(&loaded.credentials),
            Some(1)
        );
        assert_eq!(pair(&loaded.credentials), pair(&first));
        assert!(matches!(
            persist(&driver, &first, Expect::Generation(1), WriteKind::Rotation).unwrap(),
            PersistOutcome::Unchanged { generation: 1 }
        ));

        let second = oauth_secret_store::oauth_bundle("next-access", Some("rt-2"), expires);
        for expected in [Expect::Absent, Expect::Generation(0)] {
            let PersistOutcome::Conflict {
                stored: Some(stored),
            } = persist(&driver, &second, expected, WriteKind::Rotation).unwrap()
            else {
                panic!("a mismatched expectation must conflict");
            };
            assert_eq!(stored.generation, 1);
            assert_eq!(pair(&stored.credentials), pair(&first));
        }
        assert!(matches!(
            persist(&driver, &second, Expect::Generation(1), WriteKind::Rotation).unwrap(),
            PersistOutcome::Written { generation: 2 }
        ));

        for refresh in [None, Some("")] {
            let bearer = oauth_secret_store::oauth_bundle("access-only", refresh, expires);
            assert!(matches!(
                persist(&driver, &bearer, Expect::Any, WriteKind::SignIn).unwrap(),
                PersistOutcome::NotPersistable
            ));
        }
        let mut m2m = second.clone();
        m2m.fields
            .extend(client_credentials_bundle("machine", "secret").fields);
        assert!(matches!(
            persist(&driver, &m2m, Expect::Any, WriteKind::SignIn).unwrap(),
            PersistOutcome::NotPersistable
        ));
        assert_eq!(
            driver
                .load_stored_credentials()
                .await
                .unwrap()
                .unwrap()
                .generation,
            2
        );

        with_store_lock(driver.backend_kind(), &stable, || {
            futures::executor::block_on(driver.persist_stored_credentials(
                &first,
                Expect::Any,
                WriteKind::SignIn,
                driver.identity_gen(),
            ))
        })
        .unwrap();
        assert_eq!(
            oauth_secret_store::sign_in_generation_of(
                &driver
                    .load_stored_credentials()
                    .await
                    .unwrap()
                    .unwrap()
                    .credentials
            ),
            Some(3)
        );
        assert_eq!(
            driver
                .load_stored_credentials()
                .await
                .unwrap()
                .unwrap()
                .generation,
            3
        );
        let superseded_generation = driver.identity_gen();
        state
            .replace_tokens_if_identity_unchanged(
                "winner".into(),
                Some("rt-winner".into()),
                None,
                state.identity_generation(),
            )
            .await
            .unwrap();
        assert_eq!(
            persist_at_generation(
                &driver,
                &second,
                Expect::Any,
                WriteKind::SignIn,
                superseded_generation
            )
            .unwrap_err()
            .code(),
            ErrorCode::AuthCancelled
        );
        assert_eq!(
            pair(
                &driver
                    .load_stored_credentials()
                    .await
                    .unwrap()
                    .unwrap()
                    .credentials
            ),
            pair(&first)
        );

        host.fail_reads.store(true, Ordering::SeqCst);
        assert_eq!(
            driver.load_stored_credentials().await.unwrap_err().code(),
            ErrorCode::CredentialUnavailable
        );
        let direct = OmniverseStorageDriver::new(
            None,
            state.clone(),
            transport,
            reqwest::Client::new(),
            "",
            false,
        )
        .unwrap();
        assert!(direct.load_stored_credentials().await.unwrap().is_none());
        assert!(matches!(
            direct
                .persist_stored_credentials(
                    &first,
                    Expect::Any,
                    WriteKind::SignIn,
                    direct.identity_gen()
                )
                .await
                .unwrap(),
            PersistOutcome::NotPersistable
        ));
        direct.delete_credentials().await.unwrap();
        host.fail_reads.store(false, Ordering::SeqCst);
        with_store_lock(driver.backend_kind(), &stable, || {
            futures::executor::block_on(driver.delete_credentials())
        })
        .unwrap();
        assert_eq!(
            *host.secrets.lock().unwrap(),
            HashMap::from([(
                (
                    driver.backend_kind().into(),
                    stable.0.clone(),
                    "oauth_pair_generation".into(),
                ),
                SecretBytes(b"3".to_vec()),
            )]),
        );
        assert!(driver.load_stored_credentials().await.unwrap().is_none());
        let winner = oauth_secret_store::oauth_bundle("winner", Some("rt-winner"), None);
        assert!(matches!(
            persist(&driver, &winner, Expect::Generation(3), WriteKind::Rotation).unwrap(),
            PersistOutcome::Conflict { stored: None }
        ));
    }

    #[tokio::test]
    async fn a_fresh_stored_pair_needs_no_grant() {
        if !in_child("a_fresh_stored_pair_needs_no_grant") {
            return;
        }
        register_host();
        let (oidc, url) = mock_oidc().await;
        let channel = spawn_capabilities(Arc::new(Mutex::new(CapState::default()))).await;
        let (driver, _, _) = build_driver(url, channel);
        let expires = Some(SystemTime::now() + Duration::from_secs(3600));
        let bundle =
            oauth_secret_store::oauth_bundle("stored-access", Some("stored-refresh"), expires);
        persist(&driver, &bundle, Expect::Absent, WriteKind::SignIn).unwrap();
        let stored = driver.load_stored_credentials().await.unwrap().unwrap();
        assert_eq!(pair(&stored.credentials).access_expires_at, expires);
        let Obtained::Bearer { credentials, .. } = driver
            .obtain(&stored.credentials, GrantPolicy::AllowConsuming, None)
            .await
            .unwrap()
        else {
            panic!("the stored access token must be usable");
        };
        assert_eq!(pair(&credentials).access_token, "stored-access");
        assert_eq!(pair(&credentials).refresh_token, "stored-refresh");
        assert!(
            oidc.received_requests()
                .await
                .unwrap()
                .iter()
                .all(|request| request.url.path() != "/token")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn interactive_pair_writes_hold_both_locks() {
        if !in_child("interactive_pair_writes_hold_both_locks") {
            return;
        }
        let host = register_host();
        let (oidc, url) = mock_oidc().await;
        let channel = spawn_capabilities(Arc::new(Mutex::new(CapState::default()))).await;
        let (driver, _, state) = build_driver(url, channel);
        *host.publication.lock().unwrap() = Some(state);
        for refresh in [Some("signed-in-refresh"), None, Some("")] {
            Mock::given(method("POST"))
                .and(path("/token"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "signed-in-access", "token_type": "Bearer",
                    "expires_in": 3600, "refresh_token": refresh,
                })))
                .up_to_n_times(1)
                .with_priority(1)
                .mount(&oidc)
                .await;
            // Keep a pair present so both forms of refresh omission must delete it.
            let stable = driver.stable_id().unwrap();
            host.secrets.lock().unwrap().insert(
                (driver.backend_kind().into(), stable.0, "oauth_pair".into()),
                SecretBytes(
                    pair(&oauth_secret_store::oauth_bundle(
                        "old-access",
                        Some("old-refresh"),
                        None,
                    ))
                    .encode(),
                ),
            );
            let calls = host.lock_calls.load(Ordering::SeqCst);
            let stream = driver
                .interactive(
                    conn("pair-sign-in"),
                    InteractiveAuthCapability::Headless,
                    None,
                )
                .await
                .unwrap();
            let bundle = tokio::task::spawn_blocking(move || {
                stream
                    .filter_map(std::result::Result::ok)
                    .find_map(|event| match event {
                        AuthEvent::Succeeded { credentials, .. } => credentials,
                        _ => None,
                    })
                    .expect("sign-in succeeds")
            })
            .await
            .unwrap();
            assert_eq!(host.lock_calls.load(Ordering::SeqCst), calls + 1);
            let stored = driver.load_stored_credentials().await.unwrap();
            if refresh.is_some_and(|rt| !rt.is_empty()) {
                let stored = stored.unwrap();
                assert_eq!(pair(&stored.credentials), pair(&bundle));
                assert!(pair(&stored.credentials).access_expires_at.unwrap() > SystemTime::now());
            } else {
                assert!(
                    stored.is_none(),
                    "sign-in without a refresh token deletes the pair"
                );
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn interactive_preserves_the_row_when_a_host_update_wins_the_store_lock() {
        if !in_child("interactive_preserves_the_row_when_a_host_update_wins_the_store_lock") {
            return;
        }
        let host = register_host();
        for rejected in [false, true] {
            for refresh in [Some("signed-in-refresh"), None, Some("")] {
                let (oidc, url) = mock_oidc().await;
                Mock::given(method("POST"))
                    .and(path("/token"))
                    .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "access_token": "signed-in-access", "token_type": "Bearer",
                        "expires_in": 3600, "refresh_token": refresh,
                    })))
                    .with_priority(1)
                    .expect(2)
                    .mount(&oidc)
                    .await;
                let channel = spawn_capabilities(Arc::new(Mutex::new(CapState::default()))).await;
                let (driver, _, state) = build_driver(url, channel);
                let driver = Arc::new(driver);
                *host.publication.lock().unwrap() = Some(state);
                let plugin = host_bundle("old-access", Some("old-refresh"), None);
                assert!(
                    driver
                        .activate(&plugin, driver.identity_gen())
                        .await
                        .unwrap()
                );
                seed_row(host, &driver, "old-access", "old-refresh", 1);
                let before = host.secrets.lock().unwrap().clone();
                let calls = (
                    host.gets.load(Ordering::SeqCst),
                    host.puts.load(Ordering::SeqCst),
                    host.deletes.load(Ordering::SeqCst),
                );
                let lock_calls = host.lock_calls.load(Ordering::SeqCst);
                let update: Arc<Mutex<Option<Box<dyn Send + Sync>>>> = Arc::default();
                let update_for_hook = update.clone();
                let driver_for_hook = driver.clone();
                // Enrollment happens after the interactive callback's initial
                // check, but before its locked durable operation. A rejected
                // update drops its guard while retaining the host candidate.
                *host.before_refresh.lock().unwrap() = Some(Box::new(move || {
                    let supplied = host_bundle("host-access", Some("host-refresh"), None);
                    let guard = futures::executor::block_on(
                        driver_for_hook.begin_supplied_update(&supplied),
                    )
                    .unwrap()
                    .expect("host update is enrolled");
                    if rejected {
                        assert!(
                            driver_for_hook
                                .note_supplied_rejected(&supplied, driver_for_hook.identity_gen())
                        );
                        drop(guard);
                    } else {
                        *update_for_hook.lock().unwrap() = Some(guard);
                    }
                }));
                let stream = driver
                    .interactive(
                        conn("racing-pair-sign-in"),
                        InteractiveAuthCapability::Headless,
                        None,
                    )
                    .await
                    .unwrap();
                let events = tokio::task::spawn_blocking(move || stream.collect::<Vec<_>>())
                    .await
                    .unwrap();
                assert!(
                    events.iter().any(|event| matches!(
                        event,
                        Err(error) if error.code() == ErrorCode::AuthCancelled
                    )),
                    "{events:?}"
                );
                assert!(!events.iter().any(|event| matches!(
                    event,
                    Ok(AuthEvent::Succeeded { .. } | AuthEvent::Failed { .. })
                )));
                assert_eq!(host.lock_calls.load(Ordering::SeqCst), lock_calls + 1);
                assert_eq!(
                    (
                        host.gets.load(Ordering::SeqCst),
                        host.puts.load(Ordering::SeqCst),
                        host.deletes.load(Ordering::SeqCst),
                    ),
                    calls,
                    "a racing sign-in must not touch the protected row",
                );
                assert_eq!(*host.secrets.lock().unwrap(), before);

                drop(update.lock().unwrap().take());
                // A new explicit sign-in can reclaim ownership once the update
                // settles, including when its rejected candidate is parked.
                let stream = driver
                    .interactive(
                        conn("new-pair-sign-in"),
                        InteractiveAuthCapability::Headless,
                        None,
                    )
                    .await
                    .unwrap();
                let events = tokio::task::spawn_blocking(move || stream.collect::<Vec<_>>())
                    .await
                    .unwrap();
                assert!(
                    events.iter().any(|event| matches!(
                        event,
                        Ok(AuthEvent::Succeeded {
                            credentials: Some(_),
                            ..
                        })
                    )),
                    "{events:?}"
                );
                let stored = driver.load_stored_credentials().await.unwrap();
                if refresh.is_some_and(|rt| !rt.is_empty()) {
                    let stored = pair(&stored.unwrap().credentials);
                    assert_eq!(stored.access_token, "signed-in-access");
                    assert_eq!(stored.refresh_token, refresh.unwrap());
                    with_store_lock(driver.backend_kind(), &driver.stable_id().unwrap(), || {
                        futures::executor::block_on(driver.delete_credentials())
                    })
                    .unwrap();
                    assert!(driver.load_stored_credentials().await.unwrap().is_none());
                } else {
                    assert!(
                        stored.is_none(),
                        "refresh-less sign-in deletes the prior row"
                    );
                    assert!(!host.secrets.lock().unwrap().contains_key(&row_key(&driver)));
                }
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn interactive_rechecks_its_lease_after_acquiring_the_store_lock() {
        if !in_child("interactive_rechecks_its_lease_after_acquiring_the_store_lock") {
            return;
        }
        let host = register_host();
        let (oidc, url) = mock_oidc().await;
        let channel = spawn_capabilities(Arc::new(Mutex::new(CapState::default()))).await;
        let (driver, _, state) = build_driver(url, channel);
        let driver = Arc::new(driver);
        *host.publication.lock().unwrap() = Some(state.clone());
        for refresh in [Some("losing-refresh"), None, Some("")] {
            Mock::given(method("POST"))
                .and(path("/token"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "access_token": "losing-access", "token_type": "Bearer",
                    "expires_in": 3600, "refresh_token": refresh,
                })))
                .up_to_n_times(1)
                .with_priority(1)
                .mount(&oidc)
                .await;
            let winner =
                oauth_secret_store::oauth_bundle("winning-access", Some("winning-refresh"), None);
            let winner_for_hook = winner.clone();
            let driver_for_hook = driver.clone();
            let state_for_hook = state.clone();
            // Model a store-lock owner publishing and persisting a newer identity
            // before the waiting interactive writer enters its locked callback.
            *host.before_refresh.lock().unwrap() = Some(Box::new(move || {
                futures::executor::block_on(async {
                    state_for_hook
                        .replace_tokens_if_identity_unchanged(
                            "winning-access".into(),
                            Some("winning-refresh".into()),
                            None,
                            state_for_hook.identity_generation(),
                        )
                        .await
                        .unwrap();
                    driver_for_hook
                        .persist_stored_credentials(
                            &winner_for_hook,
                            Expect::Any,
                            WriteKind::SignIn,
                            driver_for_hook.identity_gen(),
                        )
                        .await
                        .unwrap();
                });
            }));
            let stream = driver
                .interactive(
                    conn("superseded-pair-sign-in"),
                    InteractiveAuthCapability::Headless,
                    None,
                )
                .await
                .unwrap();
            let events = tokio::task::spawn_blocking(move || stream.collect::<Vec<_>>())
                .await
                .unwrap();
            assert!(events.iter().any(|event| matches!(
                event,
                Ok(AuthEvent::Succeeded {
                    credentials: None,
                    ..
                })
            )));
            assert!(!events.iter().any(|event| matches!(
                event,
                Ok(AuthEvent::Succeeded {
                    credentials: Some(_),
                    ..
                })
            )));
            let stored = driver.load_stored_credentials().await.unwrap().unwrap();
            assert_eq!(pair(&stored.credentials), pair(&winner));
            assert_eq!(
                state.access_token().await.as_deref(),
                Some("winning-access")
            );
        }
    }
}
