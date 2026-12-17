// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The two discovery RPCs run concurrently, and credential changes while
//! they are in flight.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ovstorage_plugin::{AddressVisibility, ConfigValue, ErrorCode, Url};
use ovstorage_services_protos::nvidia::omniverse::storage::capabilities::v1alpha as cap;
use tokio::sync::Semaphore;
use tonic::{Request, Response, Status};

use super::discover_address_space;
use crate::auth::DiscoveryState;
use crate::transport::OmniverseStorageTransport;

const DEADLINE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiscoveryCall {
    Browse,
    Routes,
}

/// Answers each discovery call by the bearer it carries. The next call of
/// each kind listed in `pause` is held until the test releases it, and
/// reports its arrival first.
#[derive(Clone)]
struct PausedRoutes {
    pause: Arc<Mutex<Vec<DiscoveryCall>>>,
    arrived: Arc<Semaphore>,
    release: Arc<Semaphore>,
    bearers: Arc<Mutex<Vec<Option<String>>>>,
}

impl PausedRoutes {
    async fn pause(&self, call: DiscoveryCall) {
        let held = {
            let mut pause = self.pause.lock().unwrap();
            match pause.iter().position(|paused| *paused == call) {
                Some(index) => {
                    pause.remove(index);
                    true
                }
                None => false,
            }
        };
        if held {
            self.arrived.add_permits(1);
            self.release.acquire().await.unwrap().forget();
        }
    }

    fn record<T>(&self, request: &Request<T>) {
        self.bearers.lock().unwrap().push(
            request
                .metadata()
                .get("authorization")
                .map(|value| value.to_str().unwrap().to_owned()),
        );
    }
}

#[tonic::async_trait]
impl cap::capabilities_service_server::CapabilitiesService for PausedRoutes {
    async fn list_top_level_addresses(
        &self,
        request: Request<cap::ListTopLevelAddressesRequest>,
    ) -> Result<Response<cap::ListTopLevelAddressesResponse>, Status> {
        self.record(&request);
        self.pause(DiscoveryCall::Browse).await;
        let root = if is_replacement(&request) {
            "https://other-storage.example/bob/"
        } else {
            "https://storage.example/alice/"
        };
        Ok(Response::new(cap::ListTopLevelAddressesResponse {
            items: vec![cap::TopLevelAddressEntry {
                top_level_address: root.into(),
            }],
        }))
    }

    async fn list_routes(
        &self,
        request: Request<cap::ListRoutesRequest>,
    ) -> Result<Response<cap::ListRoutesResponse>, Status> {
        self.record(&request);
        self.pause(DiscoveryCall::Routes).await;
        let route = if is_replacement(&request) {
            "https://other-storage.example/**"
        } else {
            "https://storage.example/**"
        };
        Ok(Response::new(cap::ListRoutesResponse {
            items: vec![cap::Route {
                route_type: Some(cap::route::RouteType::WildcardPattern(route.into())),
            }],
        }))
    }

    async fn list_services(
        &self,
        _request: Request<cap::ListServicesRequest>,
    ) -> Result<Response<cap::ListServicesResponse>, Status> {
        Ok(Response::new(cap::ListServicesResponse::default()))
    }
}

fn is_replacement<T>(request: &Request<T>) -> bool {
    request
        .metadata()
        .get("authorization")
        .is_some_and(|value| value.to_str().unwrap() == "Bearer replacement-bearer")
}

async fn fixture(direct: bool) -> (OmniverseStorageTransport, PausedRoutes) {
    let service = PausedRoutes {
        pause: Arc::new(Mutex::new(vec![DiscoveryCall::Routes])),
        arrived: Arc::new(Semaphore::new(0)),
        release: Arc::new(Semaphore::new(0)),
        bearers: Arc::new(Mutex::new(Vec::new())),
    };
    let server_service = service.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let authority = listener.local_addr().unwrap();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(
                cap::capabilities_service_server::CapabilitiesServiceServer::new(server_service),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .unwrap();
    });
    let state = DiscoveryState::new("default");
    state
        .install_tokens("initial-bearer".into(), None, None)
        .await;
    let transport = if direct {
        let config = std::collections::HashMap::from([(
            "address".into(),
            ConfigValue::String(format!("grpc://{authority}")),
        )]);
        OmniverseStorageTransport::new(
            crate::config::service_location(&config).unwrap(),
            state,
            None,
        )
        .unwrap()
    } else {
        let channel = tonic::transport::Endpoint::from_shared(format!("http://{authority}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        OmniverseStorageTransport::with_channel(channel, state)
    };
    (transport, service)
}

/// Wait, bounded, until `n` held calls have arrived. A held call answers
/// nothing until released, so with sequential calls the second never arrives
/// and this fails at its deadline.
async fn arrivals(service: &PausedRoutes, n: u32) {
    tokio::time::timeout(DEADLINE, service.arrived.acquire_many(n))
        .await
        .expect("every held discovery call arrives while the others are held")
        .unwrap()
        .forget();
}

/// Both listings are in flight at once: each is held at the service until
/// the other has arrived, which a discovery that awaited one before sending
/// the other could never satisfy.
#[tokio::test]
async fn discovery_sends_both_listings_at_once() {
    let (transport, service) = fixture(false).await;
    *service.pause.lock().unwrap() = vec![DiscoveryCall::Browse, DiscoveryCall::Routes];
    let in_flight = tokio::spawn({
        let transport = transport.clone();
        async move { discover_address_space(&transport).await }
    });
    arrivals(&service, 2).await;
    service.release.add_permits(2);
    let roots = tokio::time::timeout(DEADLINE, in_flight)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        roots,
        vec![
            (
                Url::parse("https://storage.example/alice/").unwrap(),
                AddressVisibility::Visible
            ),
            (
                Url::parse("https://storage.example/").unwrap(),
                AddressVisibility::Hidden
            ),
        ]
    );
}

/// Both calls are held, so both have left with the initial bearer before the
/// refresh lands; with the calls concurrent, holding only `ListRoutes` would
/// not order `ListTopLevelAddresses` before the refresh.
#[tokio::test]
async fn discovery_accepts_a_same_identity_refresh_during_list_routes() {
    let (transport, service) = fixture(false).await;
    *service.pause.lock().unwrap() = vec![DiscoveryCall::Browse, DiscoveryCall::Routes];
    let in_flight = tokio::spawn({
        let transport = transport.clone();
        async move { discover_address_space(&transport).await }
    });
    arrivals(&service, 2).await;
    let state = transport.auth_state();
    let identity = state.identity_generation();
    let bearer = state.generation();
    assert!(
        state
            .install_tokens_if_identity_unchanged("refreshed-bearer".into(), None, None, identity)
            .await
    );
    assert_eq!(state.identity_generation(), identity);
    assert_ne!(state.generation(), bearer);
    service.release.add_permits(2);
    let roots = tokio::time::timeout(DEADLINE, in_flight)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        roots,
        vec![
            (
                Url::parse("https://storage.example/alice/").unwrap(),
                AddressVisibility::Visible
            ),
            (
                Url::parse("https://storage.example/").unwrap(),
                AddressVisibility::Hidden
            ),
        ]
    );
    assert_eq!(
        *service.bearers.lock().unwrap(),
        vec![Some("Bearer initial-bearer".into()); 2]
    );
}

#[tokio::test]
async fn discovery_rejects_an_identity_change_during_list_routes() {
    assert_superseded_discovery(false).await;
}

#[tokio::test]
async fn discovery_rejects_an_opaque_direct_bearer_change_during_list_routes() {
    assert_superseded_discovery(true).await;
}

async fn assert_superseded_discovery(direct: bool) {
    let (transport, service) = fixture(direct).await;
    let in_flight = tokio::spawn({
        let transport = transport.clone();
        async move { discover_address_space(&transport).await }
    });
    tokio::time::timeout(DEADLINE, service.arrived.acquire())
        .await
        .unwrap()
        .unwrap()
        .forget();
    let state = transport.auth_state();
    let identity = state.identity_generation();
    if direct {
        state
            .install_tokens("replacement-bearer".into(), None, None)
            .await;
        assert_eq!(state.identity_generation(), identity);
    } else {
        state
            .replace_tokens("other-account".into(), None, None)
            .await;
        assert_ne!(state.identity_generation(), identity);
    }
    service.release.add_permits(1);
    let error = tokio::time::timeout(DEADLINE, in_flight)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Transient);
    assert!(error.message().contains("address discovery was superseded"));
}

/// An explicit credential update lands while both listings of a discovery are
/// held at the service. The discovery fails rather than publish the previous
/// account's roots. Before the calls were concurrent this test held the first
/// call and let the update land between the two, so the second carried the
/// new bearer; both now leave together with the old one.
#[tokio::test]
async fn discovery_rejects_an_explicit_credential_update_while_in_flight() {
    use ovstorage_plugin::connection::ConnectionSet;
    use ovstorage_plugin::oauth_secret_store::oauth_bundle;
    use ovstorage_plugin::{
        AuthReason, Capabilities, Connection, ConnectionAuthState, ConnectionId, ConnectionSource,
        UserMetadata,
    };
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let (transport, service) = fixture(false).await;
    service.pause.lock().unwrap().clear();
    let http = MockServer::start().await;
    let base = http.uri();
    Mock::given(method("GET"))
        .and(path("/api/v1/auth-config"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "openid_configuration": format!("{base}/openid"),
            "clients": { "default": { "client_id": "test-client" } }
        })))
        .mount(&http)
        .await;
    Mock::given(method("GET"))
        .and(path("/openid"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "issuer": base,
            "token_endpoint": format!("{base}/token")
        })))
        .mount(&http)
        .await;
    let driver = Arc::new(
        crate::driver::OmniverseStorageDriver::new(
            Some(base),
            transport.auth_state().clone(),
            transport.clone(),
            reqwest::Client::new(),
            "",
            false,
        )
        .unwrap(),
    );
    let id = ConnectionId("discovery-credential-update".into());
    let connection = Connection {
        id: id.clone(),
        backend_kind: crate::config::KIND.into(),
        display_name: "test".into(),
        source: ConnectionSource::Runtime { persisted: false },
        capabilities: Capabilities::empty(),
        current_addresses: Vec::new(),
        auth_state: ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::NeverAuthenticated,
            last_attempt: None,
        },
        last_probed: None,
        user_metadata: UserMetadata::new(),
        owning_target: None,
        access_mode: None,
        visible: None,
        realm: None,
    };
    let set = Arc::new(ConnectionSet::new(Default::default()));
    let state = set
        .add_connection(
            connection,
            driver,
            oauth_bundle("initial-bearer", None, None),
            None,
        )
        .await
        .unwrap();
    assert!(matches!(state, ConnectionAuthState::Authenticated { .. }));
    service.bearers.lock().unwrap().clear();
    *service.pause.lock().unwrap() = vec![DiscoveryCall::Browse, DiscoveryCall::Routes];
    let in_flight = tokio::spawn({
        let transport = transport.clone();
        async move { discover_address_space(&transport).await }
    });
    arrivals(&service, 2).await;
    let identity = transport.auth_state().identity_generation();
    let state = set
        .update_credentials(&id, oauth_bundle("replacement-bearer", None, None), None)
        .await
        .unwrap();
    assert!(matches!(state, ConnectionAuthState::Authenticated { .. }));
    service.release.add_permits(2);
    let result = tokio::time::timeout(DEADLINE, in_flight)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        result
            .expect_err("the previous account's roots must not be published")
            .code(),
        ErrorCode::Transient
    );
    assert_ne!(transport.auth_state().identity_generation(), identity);
    assert_eq!(
        *service.bearers.lock().unwrap(),
        vec![
            Some("Bearer initial-bearer".into()),
            Some("Bearer initial-bearer".into()),
            Some("Bearer replacement-bearer".into()),
            Some("Bearer replacement-bearer".into()),
        ]
    );
    assert_eq!(
        discover_address_space(&transport).await.unwrap(),
        vec![
            (
                Url::parse("https://other-storage.example/bob/").unwrap(),
                AddressVisibility::Visible
            ),
            (
                Url::parse("https://other-storage.example/").unwrap(),
                AddressVisibility::Hidden
            ),
        ]
    );
}

/// Fails both listings, `ListTopLevelAddresses` with `Unauthenticated` and
/// `ListRoutes` with `Internal`, each only once the test releases it.
#[derive(Clone)]
struct FailingListings {
    arrived: Arc<Semaphore>,
    release_browse: Arc<Semaphore>,
    release_routes: Arc<Semaphore>,
}

#[tonic::async_trait]
impl cap::capabilities_service_server::CapabilitiesService for FailingListings {
    async fn list_top_level_addresses(
        &self,
        _request: Request<cap::ListTopLevelAddressesRequest>,
    ) -> Result<Response<cap::ListTopLevelAddressesResponse>, Status> {
        self.arrived.add_permits(1);
        self.release_browse.acquire().await.unwrap().forget();
        Err(Status::unauthenticated("browse refused"))
    }

    async fn list_routes(
        &self,
        _request: Request<cap::ListRoutesRequest>,
    ) -> Result<Response<cap::ListRoutesResponse>, Status> {
        self.arrived.add_permits(1);
        self.release_routes.acquire().await.unwrap().forget();
        Err(Status::internal("routes broke"))
    }

    async fn list_services(
        &self,
        _request: Request<cap::ListServicesRequest>,
    ) -> Result<Response<cap::ListServicesResponse>, Status> {
        Ok(Response::new(cap::ListServicesResponse::default()))
    }
}

/// Run one discovery against [`FailingListings`], answering `first` and,
/// after a pause long enough for its reply to reach the discovery, the other.
async fn both_listings_fail(first: DiscoveryCall) -> ErrorCode {
    let service = FailingListings {
        arrived: Arc::new(Semaphore::new(0)),
        release_browse: Arc::new(Semaphore::new(0)),
        release_routes: Arc::new(Semaphore::new(0)),
    };
    let server_service = service.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let authority = listener.local_addr().unwrap();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(
                cap::capabilities_service_server::CapabilitiesServiceServer::new(server_service),
            )
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .unwrap();
    });
    let state = DiscoveryState::new("default");
    state
        .install_tokens("initial-bearer".into(), None, None)
        .await;
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{authority}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let transport = OmniverseStorageTransport::with_channel(channel, state);
    let in_flight = tokio::spawn(async move { discover_address_space(&transport).await });
    tokio::time::timeout(DEADLINE, service.arrived.acquire_many(2))
        .await
        .expect("both listings arrive")
        .unwrap()
        .forget();
    let (first, second) = match first {
        DiscoveryCall::Browse => (&service.release_browse, &service.release_routes),
        DiscoveryCall::Routes => (&service.release_routes, &service.release_browse),
    };
    first.add_permits(1);
    // Let the first failure reach the discovery before the other is sent: a
    // discovery that reported whichever failure came first reports it here.
    tokio::time::sleep(Duration::from_millis(200)).await;
    second.add_permits(1);
    tokio::time::timeout(DEADLINE, in_flight)
        .await
        .unwrap()
        .unwrap()
        .expect_err("both listings failed")
        .code()
}

/// When both listings fail, `ListTopLevelAddresses`'s error is the one the
/// discovery reports, whichever reply arrives first: an `Unauthenticated`
/// browse parks validation as needing sign-in rather than failing it on the
/// routes call's `Internal`.
#[tokio::test]
async fn discovery_reports_the_top_level_error_when_both_listings_fail() {
    for first in [DiscoveryCall::Routes, DiscoveryCall::Browse] {
        assert_eq!(both_listings_fail(first).await, ErrorCode::AuthRequired);
    }
}
