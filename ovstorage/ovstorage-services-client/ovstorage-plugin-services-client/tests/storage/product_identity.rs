// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The stack-wide product identity reaches every request this plugin makes.
//!
//! A host declares `ovstorage_product_name` / `ovstorage_product_version` once;
//! the layer separates the reserved keys from its connection settings and
//! carries the sanitized `name/version` token onto the wire:
//!
//! - as the `User-Agent` of every HTTP request a connection makes itself —
//!   `/api/v1/auth-config`, the OIDC discovery document, the token endpoint,
//!   and services discovery (`/api/v2/services`, then `/api/v1/services`);
//! - leading the `user-agent` of every gRPC channel, ahead of tonic's own
//!   identification, whether the endpoint was discovered or configured directly;
//! - on runtime connections and probes as well as a seeded static connection,
//!   with the stack declaration taking precedence over reserved keys a caller
//!   placed in a connection's own config.
//!
//! Both servers here are real listeners on loopback: a `wiremock` HTTP server
//! for discovery and OIDC, and a tonic server for the storage service. The
//! assertions read what those servers RECEIVED, not what a builder was told.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use ovstorage_plugin::product_identity::{PRODUCT_NAME_KEY, PRODUCT_VERSION_KEY};
use ovstorage_plugin::{
    BackendFactory, ConfigValue, ConnectionRequest, Extensions, LayerConnectionRequest,
    Request as LayerRequest, SecretBundle, SecretBytes, SecretValue,
};
use ovstorage_plugin_services_client::config;
use ovstorage_plugin_services_client::layer::OmniverseStorageLayerFactory;
use ovstorage_services_protos::nvidia::omniverse::storage::capabilities::v1alpha as cap;
use tonic::{Request, Response, Status};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ROOT: &str = "omni://identity/root/";
const TOKEN: &str = "Kit/107.1";

// ---- a real gRPC server that records every `user-agent` ---------------------

#[derive(Default)]
struct Seen {
    /// Every `user-agent` the storage service was sent, in order. Membership
    /// is asserted rather than "the last one": the layer's one-shot roots
    /// watcher lands its RPC on its own schedule.
    user_agents: Vec<Option<String>>,
}

struct RecordingCapabilities {
    seen: Arc<Mutex<Seen>>,
}

#[tonic::async_trait]
impl cap::capabilities_service_server::CapabilitiesService for RecordingCapabilities {
    async fn list_top_level_addresses(
        &self,
        req: Request<cap::ListTopLevelAddressesRequest>,
    ) -> std::result::Result<Response<cap::ListTopLevelAddressesResponse>, Status> {
        let agent = req
            .metadata()
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        self.seen.lock().unwrap().user_agents.push(agent);
        Ok(Response::new(cap::ListTopLevelAddressesResponse {
            items: vec![cap::TopLevelAddressEntry {
                top_level_address: ROOT.into(),
            }],
        }))
    }

    async fn list_routes(
        &self,
        _req: Request<cap::ListRoutesRequest>,
    ) -> std::result::Result<Response<cap::ListRoutesResponse>, Status> {
        Ok(Response::new(cap::ListRoutesResponse::default()))
    }

    async fn list_services(
        &self,
        _req: Request<cap::ListServicesRequest>,
    ) -> std::result::Result<Response<cap::ListServicesResponse>, Status> {
        Ok(Response::new(cap::ListServicesResponse::default()))
    }
}

/// Bind a real loopback port and serve the recording storage service on it.
async fn spawn_grpc_server() -> (String, Arc<Mutex<Seen>>) {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let service = RecordingCapabilities { seen: seen.clone() };
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(cap::capabilities_service_server::CapabilitiesServiceServer::new(service))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .ok();
    });
    (addr.to_string(), seen)
}

// ---- a real discovery + OIDC server ------------------------------------------

/// Discovery root publishing an OIDC auth-config, the OIDC document, a token
/// endpoint that mints for any grant, and a `storage` service at `grpc_authority`.
async fn spawn_discovery(grpc_authority: &str) -> MockServer {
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
    Mock::given(method("GET"))
        .and(path("/api/v1/services"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "services": [{
                "type": "storage",
                "name": "storage",
                "id": "storage-1",
                "grpc": format!("grpc://{grpc_authority}")
            }]
        })))
        .mount(&server)
        .await;
    server
}

fn client_credentials_bundle() -> SecretBundle {
    let mut creds = SecretBundle::default();
    creds.fields.insert(
        "client_id".into(),
        SecretValue::Bytes(SecretBytes(b"client-1".to_vec())),
    );
    creds.fields.insert(
        "client_secret".into(),
        SecretValue::Bytes(SecretBytes(b"secret".to_vec())),
    );
    creds
}

fn product_identity_config() -> HashMap<String, ConfigValue> {
    HashMap::from([
        (PRODUCT_NAME_KEY.into(), ConfigValue::String("Kit".into())),
        (
            PRODUCT_VERSION_KEY.into(),
            ConfigValue::String("107.1".into()),
        ),
    ])
}

fn address_config(address: &str) -> HashMap<String, ConfigValue> {
    HashMap::from([(
        config::ADDRESS_KEY.into(),
        ConfigValue::String(address.into()),
    )])
}

/// `(path, user-agent)` for every request the HTTP server received.
async fn http_user_agents(server: &MockServer) -> Vec<(String, Option<String>)> {
    server
        .received_requests()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|r| {
            let agent = r
                .headers
                .get("user-agent")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            (r.url.path().to_string(), agent)
        })
        .collect()
}

fn leads_with_token(agent: Option<&str>) -> bool {
    agent
        .and_then(|agent| agent.split_whitespace().next())
        .is_some_and(|first| first == TOKEN)
}

/// Wait until the storage service has seen `n` RPCs, so an assertion on the
/// roots watcher's own request is not racing it.
async fn wait_for_grpc_calls(seen: &Arc<Mutex<Seen>>, n: usize) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if seen.lock().unwrap().user_agents.len() >= n {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the storage service saw {} RPCs, expected at least {n}",
            seen.lock().unwrap().user_agents.len()
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// A layer whose config carries only the reserved keys seeds no connection and
/// retains the identity. A runtime connection with `client_credentials` then
/// drives auth-config, OIDC discovery, the token grant, services discovery and
/// the storage RPC — and every one of those requests leads with the token. A
/// probe of the same connection takes the same path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn product_identity_leads_every_discovery_auth_and_grpc_request() {
    let (authority, seen) = spawn_grpc_server().await;
    let discovery = spawn_discovery(&authority).await;

    let layer = OmniverseStorageLayerFactory::default()
        .create_backend("svc", &product_identity_config(), None)
        .await
        .expect("a config holding only the reserved keys builds an unseeded layer");
    let (snapshot, _) = layer
        .list_address_roots(&Extensions::default(), None)
        .await
        .expect("roots are queryable");
    assert!(
        snapshot.roots.is_empty(),
        "the reserved keys alone must seed no connection",
    );
    assert!(
        http_user_agents(&discovery).await.is_empty(),
        "an unseeded layer makes no request",
    );

    // A caller-supplied reserved key on the connection loses to the stack
    // declaration; the connection's real settings are read as usual.
    let mut connection_config = address_config(&discovery.uri());
    connection_config.insert(
        PRODUCT_NAME_KEY.into(),
        ConfigValue::String("CallerOverride".into()),
    );
    let request = || {
        LayerRequest::new(LayerConnectionRequest {
            target: "svc".into(),
            connection: ConnectionRequest {
                backend_kind: config::KIND.into(),
                config: connection_config.clone(),
                credentials: client_credentials_bundle(),
                persist: false,
                display_name: None,
            },
        })
    };

    let probed = layer
        .probe(request(), None)
        .await
        .expect("a probe with client credentials validates against the mock provider");
    assert!(
        matches!(
            probed.auth_state,
            ovstorage_plugin::ConnectionAuthState::Authenticated { .. }
        ),
        "the probe's grant succeeds, got {:?}",
        probed.auth_state,
    );

    let connection = layer
        .add_connection(request(), None)
        .await
        .expect("a runtime connection with client credentials comes up");
    assert!(
        matches!(
            connection.auth_state,
            ovstorage_plugin::ConnectionAuthState::Authenticated { .. }
        ),
        "client credentials authenticate the connection, got {:?}",
        connection.auth_state,
    );
    let (snapshot, _) = layer
        .list_address_roots(&Extensions::default(), None)
        .await
        .expect("roots are published");
    assert_eq!(snapshot.roots.len(), 1, "the discovered root is routable");
    assert_eq!(snapshot.roots[0].root.as_str(), ROOT);

    // Every HTTP request the connection made: auth-config, the OIDC document,
    // the token grant (from both the probe and the bring-up) and services
    // discovery (the v2 probe, then the v1 document this fixture serves). The set is asserted so a path that quietly built its own
    // client would be named here.
    let requests = http_user_agents(&discovery).await;
    let paths: std::collections::BTreeSet<&str> =
        requests.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/api/v1/auth-config",
            "/oidc",
            "/token",
            "/api/v2/services",
            "/api/v1/services",
        ]
        .into_iter()
        .collect(),
        "the connection must have exercised every HTTP path, got {requests:?}",
    );
    for (path, agent) in &requests {
        assert!(
            leads_with_token(agent.as_deref()),
            "{path} must carry the product token as User-Agent, got {agent:?}",
        );
    }

    // Bring-up's root discovery plus the one-shot roots watcher: both over the
    // discovered channel, both leading with the token ahead of tonic's own.
    wait_for_grpc_calls(&seen, 2).await;
    let agents = seen.lock().unwrap().user_agents.clone();
    for agent in &agents {
        assert!(
            leads_with_token(agent.as_deref()),
            "every storage RPC must lead its user-agent with the product token, got {agent:?}",
        );
        assert!(
            agent.as_deref().is_some_and(|a| a.contains("tonic/")),
            "tonic's own identification follows the token, got {agent:?}",
        );
    }
}

/// A seeded static connection to a direct gRPC endpoint carries the token too,
/// and without a declaration the channel sends only tonic's identification.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn product_identity_reaches_a_direct_grpc_endpoint() {
    let (authority, seen) = spawn_grpc_server().await;
    let mut cfg = product_identity_config();
    cfg.extend(address_config(&format!("grpc://{authority}")));
    let _layer = OmniverseStorageLayerFactory::default()
        .create_backend("direct", &cfg, None)
        .await
        .expect("a direct-endpoint config with the reserved keys seeds one connection");
    wait_for_grpc_calls(&seen, 1).await;
    let agents = seen.lock().unwrap().user_agents.clone();
    assert!(
        agents.iter().all(|a| leads_with_token(a.as_deref())),
        "the seeded direct connection leads every RPC with the token, got {agents:?}",
    );

    let (authority, seen) = spawn_grpc_server().await;
    let _layer = OmniverseStorageLayerFactory::default()
        .create_backend(
            "plain",
            &address_config(&format!("grpc://{authority}")),
            None,
        )
        .await
        .expect("a direct-endpoint config without a declaration seeds one connection");
    wait_for_grpc_calls(&seen, 1).await;
    let agents = seen.lock().unwrap().user_agents.clone();
    assert!(
        agents.iter().all(|a| !leads_with_token(a.as_deref())
            && a.as_deref().is_some_and(|a| a.starts_with("tonic/"))),
        "without a declaration the channel sends only tonic's identification, got {agents:?}",
    );
}
