// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Discovery HTTP failures retain their auth classification through the layer.

use std::collections::HashMap;

use ovstorage_plugin::oauth_secret_store::oauth_bundle;
use ovstorage_plugin::{
    AuthReason, BackendFactory, ConfigValue, Connection, ConnectionAuthState, ConnectionKey,
    ConnectionRequest, Error, ErrorCode, Extensions, LayerConnectionRequest, LayerHandle, Request,
    RouterFactory, StatOptions, StatRequest, UpdateConnectionCredentialsRequest, Url,
    WatchDirectoryOptions, WatchDirectoryRequest,
};
use ovstorage_plugin_core::RouterFactoryImpl;
use ovstorage_plugin_services_client::config;
use ovstorage_plugin_services_client::layer::OmniverseStorageLayerFactory;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TARGET: &str = "discovery-auth-status";

async fn spawn_discovery(services_status: u16) -> (MockServer, String) {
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
    Mock::given(method("GET"))
        .and(path("/api/v1/services"))
        .respond_with(ResponseTemplate::new(services_status))
        .mount(&server)
        .await;
    (server, base)
}

async fn layer() -> LayerHandle {
    OmniverseStorageLayerFactory::default()
        .create_backend(TARGET, &HashMap::new(), None)
        .await
        .expect("an empty config builds an unseeded layer")
}

async fn add_with_token(layer: &LayerHandle, address: &str, token: &str) -> ConnectionKey {
    let connection = layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: TARGET.into(),
                connection: ConnectionRequest {
                    backend_kind: config::KIND.into(),
                    config: HashMap::from([(
                        config::ADDRESS_KEY.into(),
                        ConfigValue::String(address.into()),
                    )]),
                    credentials: oauth_bundle(token, None, None),
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .expect("a discovery failure parks the connection without failing add_connection");
    assert!(connection.current_addresses.is_empty());
    ConnectionKey {
        target: TARGET.into(),
        id: connection.id,
    }
}

async fn rotate(
    layer: &LayerHandle,
    key: &ConnectionKey,
    token: &str,
) -> ovstorage_plugin::Result<Connection> {
    layer
        .update_connection_credentials(
            Request::new(UpdateConnectionCredentialsRequest {
                key: key.clone(),
                credentials: oauth_bundle(token, None, None),
            }),
            None,
        )
        .await
}

async fn published(layer: &LayerHandle, key: &ConnectionKey) -> Connection {
    layer
        .list_connections(&Extensions::new(), None)
        .await
        .expect("connections list")
        .0
        .connections
        .into_iter()
        .find(|connection| connection.id == key.id)
        .expect("the connection is still registered")
}

fn last_attempt_error(connection: &Connection) -> &Error {
    let ConnectionAuthState::AwaitingAuth { last_attempt, .. } = &connection.auth_state else {
        panic!("expected AwaitingAuth, got {:?}", connection.auth_state);
    };
    last_attempt
        .as_ref()
        .expect("verification recorded an attempt")
        .error
        .as_ref()
        .expect("verification recorded its error")
}

async fn services_authorization_headers(server: &MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .expect("request recording is enabled")
        .into_iter()
        .filter(|request| request.url.path() == "/api/v1/services")
        .map(|request| {
            request
                .headers
                .get("authorization")
                .expect("services discovery carries authorization")
                .to_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

fn assert_no_tokens(error: &Error) {
    for token in ["bad-token", "second-bad-token"] {
        assert!(
            !error.message().contains(token),
            "token leaked in error message"
        );
        assert!(
            !error.to_string().contains(token),
            "token leaked in displayed error"
        );
    }
}

fn assert_private_noroute(error: &Error, key: &ConnectionKey, address: &str) {
    assert_eq!(error.code(), ErrorCode::NoRoute);
    assert!(error.message().starts_with("no route matches address;"));
    let service_url = Url::parse(address).unwrap();
    for detail in [
        key.id.0.as_str(),
        address,
        service_url.host_str().unwrap(),
        "/api/v1/services",
        "services discovery",
        "HTTP ",
        "last attempt",
    ] {
        assert!(!error.message().contains(detail), "{error}");
        assert!(!error.to_string().contains(detail), "{error}");
    }
    assert_no_tokens(error);
}

fn assert_discovery_error(error: &Error, code: ErrorCode, status: u16) {
    assert_eq!(error.code(), code, "{error}");
    assert!(
        error.message().contains(&format!("HTTP {status}")),
        "{error}"
    );
    assert_no_tokens(error);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_401_parks_auth_required() {
    let (server, address) = spawn_discovery(401).await;
    let layer = layer().await;
    let key = add_with_token(&layer, &address, "bad-token").await;
    let connection = published(&layer, &key).await;
    assert!(matches!(
        connection.auth_state,
        ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::NeverAuthenticated,
            ..
        }
    ));
    assert!(connection.current_addresses.is_empty());
    assert_discovery_error(
        last_attempt_error(&connection),
        ErrorCode::AuthRequired,
        401,
    );
    assert!(
        services_authorization_headers(&server)
            .await
            .contains(&"Bearer bad-token".into())
    );

    let error = rotate(&layer, &key, "second-bad-token")
        .await
        .expect_err("rotation verifies and rejects the candidate token");
    assert_discovery_error(&error, ErrorCode::AuthRequired, 401);
    let connection = published(&layer, &key).await;
    assert!(matches!(
        connection.auth_state,
        ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::CredentialsRotated,
            ..
        }
    ));
    assert!(connection.current_addresses.is_empty());
    assert_discovery_error(
        last_attempt_error(&connection),
        ErrorCode::AuthRequired,
        401,
    );
    assert!(
        services_authorization_headers(&server)
            .await
            .contains(&"Bearer second-bad-token".into())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_403_parks_with_permission_denied() {
    let (server, address) = spawn_discovery(403).await;
    let layer = layer().await;
    let key = add_with_token(&layer, &address, "bad-token").await;
    let connection = published(&layer, &key).await;
    assert!(matches!(
        connection.auth_state,
        ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::NeverAuthenticated,
            ..
        }
    ));
    assert!(connection.current_addresses.is_empty());
    assert_discovery_error(
        last_attempt_error(&connection),
        ErrorCode::PermissionDenied,
        403,
    );
    for error in noroute_errors(&layer, "omni://discovered/root/file.usd").await {
        assert_eq!(
            error.message(),
            "no route matches address; a connection with no roots has permission denied",
        );
        assert_private_noroute(&error, &key, &address);
    }
    assert!(
        services_authorization_headers(&server)
            .await
            .contains(&"Bearer bad-token".into())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_5xx_stays_transient() {
    for status in [500, 502, 503] {
        let (server, address) = spawn_discovery(status).await;
        let layer = layer().await;
        let key = add_with_token(&layer, &address, "bad-token").await;
        let connection = published(&layer, &key).await;
        assert!(matches!(
            connection.auth_state,
            ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::BackendUnreachable,
                ..
            }
        ));
        assert!(connection.current_addresses.is_empty());
        assert_discovery_error(
            last_attempt_error(&connection),
            ErrorCode::Transient,
            status,
        );
        assert!(
            services_authorization_headers(&server)
                .await
                .contains(&"Bearer bad-token".into())
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn discovery_connect_failure_parks_backend_unreachable() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let unreachable = format!("http://{}/api/v1/services", listener.local_addr().unwrap());

    let (server, address) = spawn_discovery(500).await;
    // Keep auth bootstrap reachable so the connection failure occurs during
    // services discovery, where validation records the park reason.
    Mock::given(method("GET"))
        .and(path("/api/v1/services"))
        .respond_with(ResponseTemplate::new(307).insert_header("Location", unreachable))
        .with_priority(1)
        .mount(&server)
        .await;

    drop(listener);
    let layer = layer().await;
    let key = add_with_token(&layer, &address, "bad-token").await;
    let connection = published(&layer, &key).await;
    assert!(matches!(
        connection.auth_state,
        ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::BackendUnreachable,
            ..
        }
    ));
    assert!(connection.current_addresses.is_empty());
    let error = last_attempt_error(&connection);
    assert_eq!(error.code(), ErrorCode::Transient);
    assert!(
        error.message().contains("services discovery fetch failed"),
        "{error}"
    );
    assert_no_tokens(error);
}

async fn stat_error(layer: &LayerHandle, address: &str) -> Error {
    layer
        .stat(
            Request::new(StatRequest {
                address: Url::parse(address).unwrap(),
                options: StatOptions::default(),
            }),
            None,
        )
        .await
        .expect_err("an unpublished root cannot route")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn noroute_on_auth_parked_names_auth_state() {
    let (_server, address) = spawn_discovery(401).await;
    let root = Url::parse("omni://discovered/root/").unwrap();
    let object = root.join("file.usd").unwrap();
    let layer = layer().await;
    let error = stat_error(&layer, object.as_str()).await;
    assert_eq!(error.code(), ErrorCode::NoRoute);
    assert_eq!(error.message(), "no route matches address");

    let key = add_with_token(&layer, &address, "bad-token").await;
    assert!(matches!(
        published(&layer, &key).await.auth_state,
        ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::NeverAuthenticated,
            ..
        }
    ));
    let unrelated = Url::parse("omni://other-server/root/file.usd").unwrap();
    let unrelated_stat = stat_error(&layer, unrelated.as_str()).await;
    let unrelated_root = layer
        .root_info_for(&unrelated, &Extensions::new(), None)
        .await
        .expect_err("an unrelated host cannot route through a parked connection");
    for error in [unrelated_stat, unrelated_root] {
        assert_eq!(error.code(), ErrorCode::NoRoute);
        assert!(error.message().contains("never authenticated"), "{error}");
        assert_private_noroute(&error, &key, &address);
    }

    let stat_failure = stat_error(&layer, object.as_str()).await;
    let watch_error = layer
        .watch_directory(
            Request::new(WatchDirectoryRequest {
                prefix: root,
                options: WatchDirectoryOptions::default(),
            }),
            None,
        )
        .await
        .expect_err("a parked connection cannot establish a watch");
    let root_error = layer
        .root_info_for(&object, &Extensions::new(), None)
        .await
        .expect_err("a parked connection publishes no roots");
    for error in [stat_failure, watch_error, root_error] {
        assert_eq!(error.code(), ErrorCode::NoRoute);
        assert!(
            error.message().starts_with("no route matches address;"),
            "{error}"
        );
        assert!(error.message().contains("never authenticated"), "{error}");
        assert_private_noroute(&error, &key, &address);
    }

    layer
        .remove_connection(Request::new(key), None)
        .await
        .unwrap();
    let error = stat_error(&layer, object.as_str()).await;
    assert_eq!(error.code(), ErrorCode::NoRoute);
    assert_eq!(error.message(), "no route matches address");
}

async fn noroute_errors(layer: &LayerHandle, address: &str) -> [Error; 3] {
    let url = Url::parse(address).unwrap();
    let stat_error = stat_error(layer, address).await;
    let watch_error = layer
        .watch_directory(
            Request::new(WatchDirectoryRequest {
                prefix: url.clone(),
                options: WatchDirectoryOptions::default(),
            }),
            None,
        )
        .await
        .expect_err("an unpublished root cannot establish a watch");
    let root_error = layer
        .root_info_for(&url, &Extensions::new(), None)
        .await
        .expect_err("an unpublished root cannot resolve");
    [stat_error, watch_error, root_error]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn noroute_omits_other_connections_identity_and_discovery_errors() {
    let (_first_server, first_address) = spawn_discovery(401).await;
    let (_second_server, second_address) = spawn_discovery(401).await;
    let (_third_server, third_address) = spawn_discovery(403).await;
    let layer = layer().await;
    let first = add_with_token(&layer, &first_address, "bad-token").await;
    let second = add_with_token(&layer, &second_address, "second-bad-token").await;
    let third = add_with_token(&layer, &third_address, "bad-token").await;

    for error in noroute_errors(&layer, "omni://other-server/root/file.usd").await {
        assert_eq!(
            error.message().matches("awaiting authentication").count(),
            1
        );
        assert_eq!(error.message().matches("permission denied").count(), 1);
        assert!(error.message().contains("never authenticated"), "{error}");
        for (key, address) in [
            (&first, first_address.as_str()),
            (&second, second_address.as_str()),
            (&third, third_address.as_str()),
        ] {
            assert_private_noroute(&error, key, address);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn noroute_auth_state_reaches_callers_through_nested_routers() {
    let (_server, address) = spawn_discovery(401).await;
    let child = layer().await;
    let inner = RouterFactoryImpl
        .create_router("inner", &HashMap::new(), vec![child], None)
        .await
        .unwrap();
    let root = RouterFactoryImpl
        .create_router("root", &HashMap::new(), vec![inner], None)
        .await
        .unwrap();
    let object = "omni://discovered/root/file.usd";
    for error in noroute_errors(&root, object).await {
        assert_eq!(error.code(), ErrorCode::NoRoute);
        assert_eq!(error.message(), "no route matches address");
    }

    let key = add_with_token(&root, &address, "bad-token").await;
    assert!(matches!(
        published(&root, &key).await.auth_state,
        ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::NeverAuthenticated,
            ..
        }
    ));
    for requested in [object, "omni://other-server/root/file.usd"] {
        for error in noroute_errors(&root, requested).await {
            assert_eq!(
                error.message(),
                "no route matches address; a connection with no roots is awaiting authentication (never authenticated)",
            );
            assert_private_noroute(&error, &key, &address);
        }
    }

    root.remove_connection(Request::new(key), None)
        .await
        .unwrap();
    for error in noroute_errors(&root, object).await {
        assert_eq!(error.code(), ErrorCode::NoRoute);
        assert_eq!(error.message(), "no route matches address");
    }
}
