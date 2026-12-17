// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The services a connection's roots carry, driven through the real layer
//! behind a `Stack` against a loopback deployment: a `wiremock` discovery
//! root (auth-config, OIDC, token endpoint and the services document) and a
//! TCP-bound `CapabilitiesService` whose top-level addresses a test can
//! change.
//!
//! A schema-version 2 document's services, less the storage service the
//! connection itself is, appear on every root the connection publishes:
//! through `root_info_for`, the `list_address_roots` snapshot, and the update
//! frame that re-lists the roots when they change. A schema-version 1
//! document and a direct gRPC endpoint publish none.

mod support;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use futures::StreamExt as _;
use ovstorage_plugin::{
    ConfigValue, ConnectionId, Extensions, Layer, Request, RootInfo, RootInfoChange, ServiceEntry,
    ServiceSource, Stack, TransportSecurity, UpdateConnectionCredentialsRequest, Url,
    normalize_realm,
};
use ovstorage_plugin_services_client::config;
use ovstorage_services_protos::nvidia::omniverse::storage::capabilities::v1alpha as cap;
use support::{
    DEADLINE, Deployment, Route, captured_events, client_credentials, connected_layer_with,
};
use tokio::time::timeout;
use tonic::{Request as GrpcRequest, Response, Status};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const LAYER: &str = "services";
const ROOT_A: &str = "omni://server/a/";
const ROOT_B: &str = "omni://server/b/";
const ROOT_C: &str = "omni://server/c/";
const LIVE: &str = "nvidia.omniverse.live.v1alpha.LiveService";
const EVENTS: &str = "nvidia.omniverse.notifications.consumer.v1beta.EventConsumerService";

/// A `CapabilitiesService` publishing whichever top-level addresses the test
/// sets.
#[derive(Clone)]
struct Roots(Arc<Mutex<Vec<&'static str>>>);

#[tonic::async_trait]
impl cap::capabilities_service_server::CapabilitiesService for Roots {
    async fn list_top_level_addresses(
        &self,
        _request: GrpcRequest<cap::ListTopLevelAddressesRequest>,
    ) -> Result<Response<cap::ListTopLevelAddressesResponse>, Status> {
        let items = self
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|root| cap::TopLevelAddressEntry {
                top_level_address: (*root).into(),
            })
            .collect();
        Ok(Response::new(cap::ListTopLevelAddressesResponse { items }))
    }

    async fn list_routes(
        &self,
        _request: GrpcRequest<cap::ListRoutesRequest>,
    ) -> Result<Response<cap::ListRoutesResponse>, Status> {
        Ok(Response::new(cap::ListRoutesResponse::default()))
    }

    async fn list_services(
        &self,
        _request: GrpcRequest<cap::ListServicesRequest>,
    ) -> Result<Response<cap::ListServicesResponse>, Status> {
        Ok(Response::new(cap::ListServicesResponse::default()))
    }
}

async fn spawn_roots(roots: &[&'static str]) -> (String, Roots) {
    let service = Roots(Arc::new(Mutex::new(roots.to_vec())));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let authority = listener.local_addr().unwrap().to_string();
    let served = service.clone();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(cap::capabilities_service_server::CapabilitiesServiceServer::new(served))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .ok();
    });
    (authority, service)
}

/// Which services document the deployment serves.
enum Document {
    /// `/api/v2/services` serves this body.
    V2(serde_json::Value),
    /// `/api/v2/services` is absent; `/api/v1/services` names the storage
    /// endpoint.
    V1,
}

/// The discovery root: auth-config, OIDC, a token endpoint answering every
/// `client_credentials` grant, and the services document.
async fn spawn_discovery(document: Document, storage_authority: &str) -> MockServer {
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
            "access_token": "m2m-bearer",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .mount(&server)
        .await;
    match document {
        Document::V2(body) => {
            Mock::given(method("GET"))
                .and(path("/api/v2/services"))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&server)
                .await;
        }
        Document::V1 => {
            Mock::given(method("GET"))
                .and(path("/api/v1/services"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "services": [
                        { "type": "storage", "grpc": format!("grpc://{storage_authority}") },
                        { "type": "live", "grpc": "grpcs://live.example:443" }
                    ]
                })))
                .mount(&server)
                .await;
        }
    }
    server
}

/// A schema-version 2 document: the storage service at `storage_authority`,
/// the Live Edit service, the event consumer, and a REST-only service.
/// `extra` entries are appended after them.
fn v2_document(storage_authority: &str, extra: &[serde_json::Value]) -> serde_json::Value {
    let mut services = vec![
        serde_json::json!({ "name": "storage-service", "grpc": {
            "url": format!("grpc://{storage_authority}"),
            "endpoints": [
                { "service": "nvidia.omniverse.storage.capabilities.v1beta.CapabilitiesService" },
                { "service": "nvidia.omniverse.storage.fileobject.v1beta.FileObjectService" },
                { "service": "nvidia.omniverse.storage.filefolder.v1beta.FileFolderService" },
                { "service": "nvidia.omniverse.storage.metadata.v1alpha.MetadataService" },
                { "service": "nvidia.omniverse.storage.versioning.v1beta.VersioningService" } ] } }),
        serde_json::json!({ "name": "live-edit-service", "grpc": {
            "url": "grpcs://live.example:443",
            "endpoints": [ { "service": LIVE } ] } }),
        serde_json::json!({ "name": "event-consumer-service", "grpc": {
            "url": "grpc://127.0.0.1:9",
            "endpoints": [ { "service": EVENTS } ] } }),
        serde_json::json!({ "name": "thumbnail-service", "rest": {
            "url": "https://thumbs.example/api" } }),
    ];
    services.extend(extra.iter().cloned());
    serde_json::json!({ "schema-version": 2, "services": services })
}

/// The entries `v2_document` publishes, as the provider reports them, before
/// the `Stack` stamps them with their connection and other host-owned fields.
fn expected_services() -> Vec<ServiceEntry> {
    [
        (
            LIVE,
            "grpcs://live.example:443",
            "grpc",
            TransportSecurity::Required,
        ),
        (
            EVENTS,
            "grpc://127.0.0.1:9",
            "grpc",
            TransportSecurity::Plaintext,
        ),
        (
            "thumbnail-service",
            "https://thumbs.example/api",
            "http",
            TransportSecurity::Required,
        ),
    ]
    .into_iter()
    .map(|(kind, endpoint, transport, tls)| ServiceEntry {
        kind: kind.into(),
        endpoint: endpoint.into(),
        transport: transport.into(),
        tls,
        source: ServiceSource::Discovered,
        ..ServiceEntry::default()
    })
    .collect()
}

/// The realm a connection to `discovery` signs in to: the deployment's
/// discovery URL, normalized as the plugin normalizes it.
fn discovery_realm(discovery: &MockServer) -> String {
    let realm = normalize_realm(&format!("discovery:{}", discovery.uri()))
        .expect("the mock deployment's URL is a valid discovery realm");
    assert!(
        realm.ends_with('/'),
        "a discovery realm's path ends in `/`: {realm}"
    );
    realm
}

/// `info` carries the `v2_document` services as a `Stack` reports them:
/// published by `connection`, which the root names, and stamped with that
/// connection and its realm `realm`. Lookups name the layer instance as owner.
/// Snapshots and update frames carry the published root with its owner unset.
fn assert_carries_discovered_services(
    info: &RootInfo,
    realm: &str,
    connection: &ConnectionId,
    expected_owner: Option<&str>,
) {
    assert_eq!(
        info.owning_target.as_deref(),
        expected_owner,
        "{}",
        info.root
    );
    assert_eq!(
        info.connection_id.as_ref(),
        Some(connection),
        "{} names its publishing connection",
        info.root
    );
    let expected: Vec<ServiceEntry> = expected_services()
        .into_iter()
        .map(|entry| ServiceEntry {
            auth_realm: Some(realm.into()),
            auth_connection_id: Some(connection.clone()),
            auth_owning_target: expected_owner.map(str::to_owned),
            provider: Some(expected_owner.unwrap_or(config::KIND).into()),
            ..entry
        })
        .collect();
    assert_eq!(info.services, expected, "{}", info.root);
}

fn unix_nanos_now() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    )
    .unwrap()
}

/// A layer with one `client_credentials` connection to `discovery`, behind a
/// `Stack`.
async fn connected_stack(discovery: &MockServer) -> (Stack, ovstorage_plugin::ConnectionKey) {
    let config = HashMap::from([("address".into(), ConfigValue::String(discovery.uri()))]);
    let (layer, key) =
        connected_layer_with(LAYER, config, client_credentials("first", "secret")).await;
    let stack = Stack::builder(LAYER)
        .attach(LAYER, layer)
        .build()
        .await
        .expect("a stack over the services layer builds");
    (stack, key)
}

async fn root_info(stack: &Stack, root: &str) -> RootInfo {
    stack
        .root_info_for(
            &Url::parse(&format!("{root}scene.usd")).unwrap(),
            &Extensions::new(),
            None,
        )
        .await
        .unwrap_or_else(|error| panic!("{root} routes: {error:?}"))
}

fn roots_of(roots: &[RootInfo]) -> Vec<&str> {
    roots.iter().map(|info| info.root.as_str()).collect()
}

/// Every root the connection publishes carries the document's services,
/// refreshed when the document was fetched, through `root_info_for` and the
/// `list_address_roots` snapshot. When the connection's roots change, the
/// update frame re-lists the new roots with the same services.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_root_carries_the_discovered_services_and_keeps_them_when_roots_change() {
    let (authority, roots) = spawn_roots(&[ROOT_A, ROOT_B]).await;
    let discovery = spawn_discovery(Document::V2(v2_document(&authority, &[])), &authority).await;
    let before = unix_nanos_now();
    let (stack, key) = connected_stack(&discovery).await;
    let connection = key.id.clone();
    let after = unix_nanos_now();

    let realm = discovery_realm(&discovery);
    let first = root_info(&stack, ROOT_A).await;
    assert_carries_discovered_services(&first, &realm, &connection, Some(LAYER));
    assert!(
        (before..=after).contains(&first.services_refreshed_at_unix_nanos),
        "the refresh time is when the document was fetched",
    );
    let refreshed_at = first.services_refreshed_at_unix_nanos;
    let second = root_info(&stack, ROOT_B).await;
    assert_carries_discovered_services(&second, &realm, &connection, Some(LAYER));
    assert_eq!(second.services_refreshed_at_unix_nanos, refreshed_at);

    let (snapshot, updates) = stack
        .list_address_roots(&Extensions::new(), None)
        .await
        .unwrap();
    assert_eq!(roots_of(&snapshot.roots), [ROOT_A, ROOT_B]);
    for info in &snapshot.roots {
        assert_carries_discovered_services(info, &realm, &connection, None);
        assert_eq!(info.services_refreshed_at_unix_nanos, refreshed_at);
    }

    // Another identity sees other roots; the credential update discovers them.
    *roots.0.lock().unwrap() = vec![ROOT_C];
    let mut updates = updates.expect("the services layer streams root changes");
    stack
        .update_connection_credentials(
            Request::new(UpdateConnectionCredentialsRequest {
                key,
                credentials: client_credentials("second", "secret"),
            }),
            None,
        )
        .await
        .expect("the credential update discovers the new identity's roots");
    let relisted = timeout(DEADLINE, async {
        while let Some(frame) = updates.next().await {
            let (RootInfoChange::Snapshot(roots)
            | RootInfoChange::Added(roots)
            | RootInfoChange::Updated(roots)
            | RootInfoChange::Removed(roots)) = frame.expect("the update stream stays healthy");
            if roots_of(&roots) == [ROOT_C] {
                return roots;
            }
        }
        panic!("the update stream ended before re-listing the roots");
    })
    .await
    .expect("the changed roots are re-listed within the deadline");
    assert_carries_discovered_services(&relisted[0], &realm, &connection, None);
    assert_eq!(relisted[0].services_refreshed_at_unix_nanos, refreshed_at);
    assert_carries_discovered_services(
        &root_info(&stack, ROOT_C).await,
        &realm,
        &connection,
        Some(LAYER),
    );
}

/// A schema-version 1 document is up-adapted into the names this plugin
/// dials, so it publishes no service, the Live Edit service included; the
/// refresh time still records the fetch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_v1_fallback_document_publishes_no_service() {
    let (authority, _roots) = spawn_roots(&[ROOT_A]).await;
    let discovery = spawn_discovery(Document::V1, &authority).await;
    let (stack, _key) = connected_stack(&discovery).await;

    let info = root_info(&stack, ROOT_A).await;
    assert!(info.services.is_empty(), "{:?}", info.services);
    assert_ne!(info.services_refreshed_at_unix_nanos, 0);
    let (snapshot, _) = stack
        .list_address_roots(&Extensions::new(), None)
        .await
        .unwrap();
    assert!(snapshot.roots.iter().all(|info| info.services.is_empty()));
}

/// A direct gRPC endpoint has no discovery, so its roots carry no services
/// and were never refreshed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_direct_endpoint_publishes_no_service() {
    let deployment = Deployment::start(Route::Direct, "direct-token").await;
    let stack = Stack::builder("watch-rotation")
        .attach("watch-rotation", deployment.layer.clone())
        .build()
        .await
        .expect("a stack over the services layer builds");
    let info = root_info(&stack, support::ROOT).await;
    assert!(info.services.is_empty(), "{:?}", info.services);
    assert_eq!(info.services_refreshed_at_unix_nanos, 0);
    let (snapshot, _) = stack
        .list_address_roots(&Extensions::new(), None)
        .await
        .unwrap();
    assert!(
        snapshot
            .roots
            .iter()
            .all(|info| info.services.is_empty() && info.services_refreshed_at_unix_nanos == 0)
    );
}

/// A second entry with a `(transport, kind)` already published is dropped
/// with a WARN; the first one wins.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeated_transport_and_kind_keeps_the_first_entry_and_warns() {
    const DUPLICATE: &str = "acme.duplicate.v1.DuplicateService";
    captured_events();
    let (authority, _roots) = spawn_roots(&[ROOT_A]).await;
    let extra = [
        serde_json::json!({ "name": "first", "grpc": {
            "url": "grpcs://first.example", "endpoints": [ { "service": DUPLICATE } ] } }),
        serde_json::json!({ "name": "second", "grpc": {
            "url": "grpcs://second.example", "endpoints": [ { "service": DUPLICATE } ] } }),
    ];
    let discovery =
        spawn_discovery(Document::V2(v2_document(&authority, &extra)), &authority).await;
    let (stack, _key) = connected_stack(&discovery).await;

    let info = root_info(&stack, ROOT_A).await;
    let duplicates: Vec<&str> = info
        .services
        .iter()
        .filter(|entry| entry.kind == DUPLICATE)
        .map(|entry| entry.endpoint.as_str())
        .collect();
    assert_eq!(duplicates, ["grpcs://first.example"]);
    let warnings = captured_events()
        .lines()
        .iter()
        .filter(|line| line.starts_with("WARN") && line.contains(DUPLICATE))
        .count();
    assert_eq!(warnings, 1, "one WARN for the one dropped entry");
}

/// Malformed entries are dropped with a WARN each, before they can claim
/// their `(transport, kind)`: the valid entry of the same kind that follows
/// is the one published.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_entries_are_dropped_with_a_warn_and_a_later_valid_one_is_published() {
    const MALFORMED: &str = "acme.malformed.v1.MalformedService";
    const MALFORMED_NAMES: [&str; 4] = [
        "malformed-hostless",
        "malformed-bad-port",
        "malformed-space",
        "malformed-rest-grpc-scheme",
    ];
    captured_events();
    let (authority, _roots) = spawn_roots(&[ROOT_A]).await;
    let extra = [
        serde_json::json!({ "name": MALFORMED_NAMES[0], "grpc": {
            "url": "grpcs://:443", "endpoints": [ { "service": MALFORMED } ] } }),
        serde_json::json!({ "name": MALFORMED_NAMES[1], "grpc": {
            "url": "grpcs://malformed.example:bad", "endpoints": [ { "service": MALFORMED } ] } }),
        serde_json::json!({ "name": MALFORMED_NAMES[2], "grpc": {
            "url": "grpcs://bad host:443", "endpoints": [ { "service": MALFORMED } ] } }),
        serde_json::json!({ "name": MALFORMED_NAMES[3], "rest": {
            "url": "grpcs://malformed.example:443" } }),
        serde_json::json!({ "name": "malformed-valid", "grpc": {
            "url": "grpcs://malformed.example:443", "endpoints": [ { "service": MALFORMED } ] } }),
    ];
    let discovery =
        spawn_discovery(Document::V2(v2_document(&authority, &extra)), &authority).await;
    let (stack, _key) = connected_stack(&discovery).await;

    let info = root_info(&stack, ROOT_A).await;
    let malformed: Vec<(&str, &str)> = info
        .services
        .iter()
        .filter(|entry| entry.kind.starts_with("malformed") || entry.kind == MALFORMED)
        .map(|entry| (entry.transport.as_str(), entry.endpoint.as_str()))
        .collect();
    assert_eq!(malformed, [("grpc", "grpcs://malformed.example:443")]);
    let events = captured_events().lines();
    for name in MALFORMED_NAMES {
        let warnings = events
            .iter()
            .filter(|line| {
                line.starts_with("WARN")
                    && line.contains("dropped a malformed discovered service")
                    && line.contains(&format!("name=\"{name}\""))
            })
            .count();
        assert_eq!(warnings, 1, "one WARN for {name}");
    }
}

/// The backend's dynamic-roots feed carries the discovered services on each
/// root of its snapshot, as the provider reports them (unstamped).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_dynamic_roots_snapshot_carries_the_discovered_services() {
    use ovstorage_plugin::{AddressRootsChange, Capabilities};
    use ovstorage_plugin_services_client::OmniverseStorageBackend;
    use ovstorage_plugin_services_client::auth::DiscoveryState;
    use ovstorage_plugin_services_client::config::ServiceLocation;
    use ovstorage_plugin_services_client::transport::OmniverseStorageTransport;

    let (authority, _roots) = spawn_roots(&[ROOT_A, ROOT_B]).await;
    let discovery = spawn_discovery(Document::V2(v2_document(&authority, &[])), &authority).await;
    let state = DiscoveryState::new("default");
    state.install_tokens("m2m-bearer".into(), None, None).await;
    let transport =
        OmniverseStorageTransport::new(ServiceLocation::Discovery(discovery.uri()), state, None)
            .unwrap();
    let backend = OmniverseStorageBackend::new(discovery.uri(), Capabilities::empty(), transport);

    let mut stream = timeout(DEADLINE, backend.watch_address_roots(None))
        .await
        .expect("the watch opens within the deadline")
        .expect("the watch opens");
    let Some(Ok(AddressRootsChange::Snapshot(snapshot))) = stream.next().await else {
        panic!("the watch starts with a snapshot");
    };
    let roots: Vec<&str> = snapshot.iter().map(|root| root.address.as_str()).collect();
    assert_eq!(roots, [ROOT_A, ROOT_B]);
    let expected = expected_services();
    for root in &snapshot {
        assert_eq!(root.services, expected, "{}", root.address);
        assert_ne!(root.services_refreshed_at_unix_nanos, 0, "{}", root.address);
    }
}
