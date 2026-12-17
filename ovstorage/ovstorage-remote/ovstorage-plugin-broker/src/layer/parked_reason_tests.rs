// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A connection whose bring-up fails parks with no roots, and the layer's
//! `NoRoute` names the reason its last attempt recorded, one test per failure
//! kind, each through the real `add_connection` against local fixtures. The
//! reason is the error code and a fixed phrase; no fixture's address, port or
//! credential reaches the message.

use std::collections::HashMap;

use ovstorage_plugin::oauth_secret_store::oauth_bundle;
use ovstorage_plugin_test::{CannedHttpResponse, ProxyMode, ScriptedForwardProxy};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;

const TARGET: &str = "broker";
const TOKEN: &str = "private-bearer-token";
const CLIENT_SECRET: &str = "private-client-secret";

async fn layer() -> LayerHandle {
    BrokerClientLayerFactory::default()
        .create_backend(TARGET, &HashMap::new(), None)
        .await
        .expect("an empty config builds a layer with no connection")
}

async fn serve(server: &MockServer, verb: &str, route: &str, response: ResponseTemplate) {
    Mock::given(method(verb))
        .and(path(route))
        .respond_with(response)
        .mount(server)
        .await;
}

/// A discovery address publishing an auth-config whose OpenID configuration
/// is at `issuer`, which defaults to the server's own `/oidc` (with a token
/// endpoint at `/token`).
async fn discovery(issuer: Option<String>) -> MockServer {
    discovery_with_token_endpoint(issuer, None).await
}

/// [`discovery`] whose OpenID configuration names `token_endpoint` in place
/// of the server's own `/token`.
async fn discovery_with_token_endpoint(
    issuer: Option<String>,
    token_endpoint: Option<String>,
) -> MockServer {
    let server = MockServer::start().await;
    let base = server.uri();
    let issuer = issuer.unwrap_or_else(|| format!("{base}/oidc"));
    serve(
        &server,
        "GET",
        "/api/v1/auth-config",
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "openid_configuration": issuer,
            "clients": { "default": { "client_id": "broker-client", "scope": "openid" } }
        })),
    )
    .await;
    serve(
        &server,
        "GET",
        "/oidc",
        ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "issuer": base,
            "token_endpoint": token_endpoint.unwrap_or_else(|| format!("{base}/token")),
        })),
    )
    .await;
    server
}

async fn add(layer: &LayerHandle, address: &str, credentials: SecretBundle) -> Connection {
    let connection = layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: TARGET.into(),
                connection: ConnectionRequest {
                    backend_kind: KIND.into(),
                    config: HashMap::from([(
                        "address".to_string(),
                        ConfigValue::String(address.into()),
                    )]),
                    credentials,
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .expect("a failed bring-up parks the connection without failing add_connection");
    assert!(
        connection.current_addresses.is_empty(),
        "a parked connection publishes no roots"
    );
    connection
}

fn client_pair() -> SecretBundle {
    let mut bundle = SecretBundle::default();
    for (key, value) in [
        ("client_id", "broker-client"),
        ("client_secret", CLIENT_SECRET),
    ] {
        bundle.fields.insert(
            key.into(),
            SecretValue::Bytes(SecretBytes(value.as_bytes().to_vec())),
        );
    }
    bundle
}

/// The port of a `scheme://host:port` endpoint, so the assertion can prove
/// the fixture's address is absent from the message.
fn port_of(endpoint: &str) -> String {
    Url::parse(endpoint)
        .expect("fixture endpoint is a URL")
        .port()
        .expect("fixture endpoint has a port")
        .to_string()
}

/// Assert both `NoRoute` exits name `phrase` and `code` and nothing private.
async fn assert_parked_because(layer: &LayerHandle, phrase: &str, code: &str, private: &[&str]) {
    let expected = format!(
        "no route matches address; a connection with no roots is parked: {phrase} ({code})"
    );
    let address = Url::parse("s3://bucket/key").unwrap();
    let stat = layer
        .stat(
            Request::new(StatRequest {
                address: address.clone(),
                options: StatOptions::default(),
            }),
            None,
        )
        .await
        .expect_err("a parked connection routes nothing");
    let root = layer
        .root_info_for(&address, &Extensions::new(), None)
        .await
        .expect_err("a parked connection publishes no root");
    for error in [stat, root] {
        assert_eq!(error.code(), ErrorCode::NoRoute, "{error}");
        assert_eq!(error.message(), expected);
        for detail in private
            .iter()
            .chain(&["127.0.0.1", "localhost", TOKEN, CLIENT_SECRET])
        {
            assert!(
                !error.message().contains(detail),
                "`{detail}` leaked into {:?}",
                error.message()
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unparseable_services_document_is_named() {
    let server = discovery(None).await;
    for route in ["/api/v2/services", "/api/v1/services"] {
        serve(
            &server,
            "GET",
            route,
            ResponseTemplate::new(200).set_body_string("{ not a services document"),
        )
        .await;
    }
    let layer = layer().await;
    add(&layer, &server.uri(), oauth_bundle(TOKEN, None, None)).await;
    assert_parked_because(
        &layer,
        "the broker services document could not be used",
        "NotConfigured",
        &[&port_of(&server.uri())],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_untrusted_certificate_is_named() {
    let proxy = ScriptedForwardProxy::spawn_https(ProxyMode::Canned(CannedHttpResponse::json(
        "200 OK", "{}",
    )));
    let layer = layer().await;
    add(&layer, proxy.endpoint(), oauth_bundle(TOKEN, None, None)).await;
    assert_parked_because(
        &layer,
        "a server's TLS certificate was not trusted",
        "Transient",
        &[&port_of(proxy.endpoint())],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreachable_issuer_is_named() {
    let issuer = ScriptedForwardProxy::spawn_down();
    let server = discovery(Some(format!("{issuer}/oidc"))).await;
    let layer = layer().await;
    add(&layer, &server.uri(), oauth_bundle(TOKEN, None, None)).await;
    assert_parked_because(
        &layer,
        "the identity provider could not be reached or used",
        "Transient",
        &[&port_of(&issuer), &port_of(&server.uri())],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dead_broker_endpoint_is_named() {
    let dead = ScriptedForwardProxy::spawn_down();
    let dead_port = port_of(&dead);
    let server = discovery(None).await;
    serve(
        &server,
        "GET",
        "/api/v2/services",
        ResponseTemplate::new(200).set_body_string(format!(
            r#"{{ "schema-version": 2, "services": [
            {{ "name": "broker", "grpc": {{ "url": "grpc+tcp://127.0.0.1:{dead_port}",
              "endpoints": [ {{ "service": "ovstorage.v2.BrokerService" }} ] }} }} ] }}"#
        )),
    )
    .await;
    let layer = layer().await;
    add(&layer, &server.uri(), oauth_bundle(TOKEN, None, None)).await;
    assert_parked_because(
        &layer,
        "the broker endpoint could not be reached",
        "BrokerUnavailable",
        &[&dead_port, &port_of(&server.uri())],
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_credential_is_named() {
    let server = discovery(None).await;
    serve(
        &server,
        "POST",
        "/token",
        ResponseTemplate::new(401).set_body_json(serde_json::json!({
            "error": "invalid_client",
            "error_description": "private-idp-description",
        })),
    )
    .await;
    let layer = layer().await;
    add(&layer, &server.uri(), client_pair()).await;
    assert_parked_because(
        &layer,
        "the credential was refused",
        "AuthExpired",
        &[&port_of(&server.uri()), "private-idp-description"],
    )
    .await;
}

/// A supplied token that has expired is refreshed during bring-up. When the
/// refresh fails, the connection parks awaiting sign-in without a recorded
/// error, and the `NoRoute` names the refresh failure from the connection's
/// failure report: here the token endpoint's untrusted certificate.
#[tokio::test(flavor = "multi_thread")]
async fn an_untrusted_token_endpoint_certificate_during_refresh_is_named() {
    let proxy = ScriptedForwardProxy::spawn_https(ProxyMode::Canned(CannedHttpResponse::json(
        "200 OK", "{}",
    )));
    let server =
        discovery_with_token_endpoint(None, Some(format!("{}/token", proxy.endpoint()))).await;
    let layer = layer().await;
    add(&layer, &server.uri(), expired_bundle()).await;
    assert_parked_because(
        &layer,
        "a server's TLS certificate was not trusted",
        "Transient",
        &[&port_of(proxy.endpoint()), &port_of(&server.uri())],
    )
    .await;
}

/// A refresh the identity provider refuses during bring-up is named as a
/// refused credential.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_refresh_during_bring_up_is_named() {
    let server = discovery(None).await;
    serve(
        &server,
        "POST",
        "/token",
        ResponseTemplate::new(400).set_body_json(serde_json::json!({
            "error": "invalid_grant",
            "error_description": "private-idp-description",
        })),
    )
    .await;
    let layer = layer().await;
    add(&layer, &server.uri(), expired_bundle()).await;
    assert_parked_because(
        &layer,
        "the credential was refused",
        "AuthExpired",
        &[&port_of(&server.uri()), "private-idp-description"],
    )
    .await;
}

/// A refused `client_credentials` grant parks the connection awaiting sign-in
/// without recording an attempt, so it does not count toward the `AuthFailed`
/// latch; the reason reaches `NoRoute` through the failure report.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_grant_does_not_count_toward_auth_failed() {
    let server = discovery(None).await;
    serve(
        &server,
        "POST",
        "/token",
        ResponseTemplate::new(401).set_body_json(serde_json::json!({ "error": "invalid_client" })),
    )
    .await;
    let layer = layer().await;
    let connection = add(&layer, &server.uri(), client_pair()).await;
    assert!(
        matches!(
            connection.auth_state,
            ConnectionAuthState::AwaitingAuth {
                reason: AuthReason::RefreshTokenExpired,
                last_attempt: None,
            }
        ),
        "{:?}",
        connection.auth_state
    );
}

/// A credential update cancelled during its attempt leaves the connection
/// parked as it was, and leaves the reason its `NoRoute` names.
#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_update_keeps_the_parked_reason() {
    let server = discovery(None).await;
    serve(
        &server,
        "POST",
        "/token",
        ResponseTemplate::new(401).set_body_json(serde_json::json!({ "error": "invalid_client" })),
    )
    .await;
    let layer = layer().await;
    let connection = add(&layer, &server.uri(), client_pair()).await;
    let cancel = CancellationToken::new();
    cancel.cancel();
    let update = layer
        .update_connection_credentials(
            Request::new(UpdateConnectionCredentialsRequest {
                key: ConnectionKey {
                    target: TARGET.into(),
                    id: connection.id,
                },
                credentials: client_pair(),
            }),
            Some(cancel),
        )
        .await
        .expect_err("a cancelled update does not apply");
    assert_eq!(update.code(), ErrorCode::Cancelled, "{update}");
    assert_parked_because(
        &layer,
        "the credential was refused",
        "AuthExpired",
        &[&port_of(&server.uri())],
    )
    .await;
}

/// The services document's request keeps a certificate rejection typed, so a
/// services host with an untrusted certificate is named as such.
#[tokio::test(flavor = "multi_thread")]
async fn an_untrusted_services_document_certificate_is_marked() {
    let proxy = ScriptedForwardProxy::spawn_https(ProxyMode::Canned(CannedHttpResponse::json(
        "200 OK", "{}",
    )));
    let error = crate::fetch_discovery(proxy.endpoint(), crate::PlaintextPolicy::default())
        .await
        .expect_err("the services host's certificate is not trusted");
    assert_eq!(
        bring_up::BringUpFailure::of(&bring_up::at_stage(error, bring_up::Stage::Discovery)),
        bring_up::BringUpFailure::UntrustedCertificate
    );
}

fn expired_bundle() -> SecretBundle {
    oauth_bundle(
        TOKEN,
        Some("private-refresh-token"),
        Some(std::time::SystemTime::now() - std::time::Duration::from_secs(60)),
    )
}

/// An address no root matches, with no parked connection, keeps the plain
/// message.
#[tokio::test]
async fn a_miss_with_no_parked_connection_keeps_the_plain_message() {
    let layer = layer().await;
    let error = layer
        .root_info_for(
            &Url::parse("s3://bucket/key").unwrap(),
            &Extensions::new(),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::NoRoute);
    assert_eq!(error.message(), "no route matches address");
}
