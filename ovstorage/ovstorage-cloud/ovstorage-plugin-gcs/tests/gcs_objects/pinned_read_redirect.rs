// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Pinned GCS reads against origins that return a fixed generation regardless
//! of the request precondition. XML redirects enforce the producer's Strong
//! validator; bearer reads bind their media request to JSON metadata.

use std::collections::HashMap;
use std::sync::Arc;

use futures::StreamExt as _;
use ovstorage::ext::LayerExt as _;
use ovstorage::layers::REDIRECT_FOLLOWER_KIND;
use ovstorage::{
    BackendId, ConfigValue, ConnectionRequest, ErrorCode, LayerConnectionRequest, LayerSpec,
    ReadOptions, ReadResult, ResolvedTarget, Result, SecretBundle, SecretBytes, SecretValue, Stack,
    address,
};
use ovstorage_plugin_gcs::{GcsBackend, GcsLayerFactory};
use ovstorage_plugin_http::{
    RedirectFollowerWrapperFactory, StreamedReadRedirect, follow_read_redirect_streaming,
};
use ovstorage_plugin_test::scripted_http::{
    CannedHttpResponse, ScriptedHttpServer, request_has_header, request_header_names,
    request_target,
};

const GENERATION_HEADER: &str = "x-goog-if-generation-match";

fn config(endpoint: &str) -> HashMap<String, ConfigValue> {
    HashMap::from([
        ("bucket".into(), ConfigValue::String("bkt".into())),
        ("endpoint".into(), ConfigValue::String(endpoint.into())),
    ])
}

async fn anonymous_stack(endpoint: &str) -> Stack {
    Stack::builder("redirect_follower")
        .wrapper_factory(Arc::new(RedirectFollowerWrapperFactory))
        .backend_factory(Arc::new(GcsLayerFactory::default()))
        .layer(LayerSpec::wrapper(
            "redirect_follower",
            REDIRECT_FOLLOWER_KIND,
            "gcs",
        ))
        .layer(LayerSpec::backend("gcs", "gcs"))
        .connection(LayerConnectionRequest {
            target: "gcs".into(),
            connection: ConnectionRequest {
                backend_kind: "gcs".into(),
                config: config(endpoint),
                credentials: SecretBundle::default(),
                persist: false,
                display_name: None,
            },
        })
        .build()
        .await
        .expect("build anonymous GCS Stack")
}

fn backend(endpoint: &str, credentials: serde_json::Value) -> GcsBackend {
    let config = ovstorage_plugin_gcs::__test_only_parse_config(&config(endpoint))
        .expect("parse GCS config");
    let mut bundle = SecretBundle::default();
    bundle.fields.insert(
        "service_account_key".into(),
        SecretValue::Bytes(SecretBytes(credentials.to_string().into_bytes())),
    );
    ovstorage_plugin_gcs::__test_only_backend(config, bundle).expect("build GCS backend")
}

fn service_account_backend(endpoint: &str) -> GcsBackend {
    backend(
        endpoint,
        serde_json::json!({
            "type": "service_account",
            "client_email": "tester@example.iam.gserviceaccount.com",
            "private_key": include_str!("../synthetic_rsa_pkcs8.pem"),
            "token_uri": "https://oauth2.example/token",
            "private_key_id": "kid-1",
        }),
    )
}

fn target(key: &str) -> ResolvedTarget {
    ResolvedTarget {
        backend_id: BackendId("gcs:gs://bkt/".into()),
        resolved_address: address::parse(&format!("gs://bkt/{key}")).unwrap(),
    }
}

fn options(pin: Option<&str>) -> ReadOptions {
    ReadOptions {
        if_match: pin.map(str::to_owned),
        ..Default::default()
    }
}

fn current_generation() -> CannedHttpResponse {
    CannedHttpResponse::new("200 OK", "v2").with_header("x-goog-generation", "2")
}

fn assert_xml_request(raw: &str, pin: Option<&str>, generation: Option<&str>) {
    let target = request_target(raw).expect("request target");
    assert!(!target.contains("ifGenerationMatch"), "{target}");
    if let Some(generation) = generation {
        assert!(
            target.contains(&format!("generation={generation}")),
            "{target}"
        );
    } else {
        assert!(!target.contains("generation="), "{target}");
    }
    if let Some(pin) = pin {
        assert!(request_has_header(raw, GENERATION_HEADER, pin), "{raw}");
    } else {
        assert!(
            !request_header_names(raw)
                .iter()
                .any(|name| name.eq_ignore_ascii_case(GENERATION_HEADER))
        );
    }
}

async fn signed_read(
    backend: &GcsBackend,
    key: &str,
    pin: Option<&str>,
) -> Result<StreamedReadRedirect> {
    let target = target(key);
    let result = backend.read(target.clone(), options(pin), None).await?;
    let ReadResult::Redirect(redirect) = result else {
        panic!("service-account read must return a redirect: {result:?}");
    };
    assert!(!redirect.request.url.contains("ifGenerationMatch"));
    let url = url::Url::parse(&redirect.request.url).unwrap();
    let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(
        query["X-Goog-SignedHeaders"],
        if pin.is_some() {
            "host;x-goog-if-generation-match"
        } else {
            "host"
        },
    );
    if pin.is_some() {
        assert!(
            redirect
                .request
                .url
                .contains("X-Goog-SignedHeaders=host%3Bx-goog-if-generation-match")
        );
    }
    follow_read_redirect_streaming(
        target.resolved_address,
        &redirect,
        pin,
        None,
        &Default::default(),
        None,
    )
    .await
}

async fn assert_stream_bytes(mut read: StreamedReadRedirect) {
    let mut bytes = Vec::new();
    while let Some(chunk) = read.stream.next().await {
        bytes.extend_from_slice(&chunk.expect("read body chunk"));
    }
    assert_eq!(bytes, b"v2");
}

#[tokio::test]
async fn anonymous_stale_pin_is_rejected_and_matching_pin_reads_current_bytes() {
    let server = ScriptedHttpServer::spawn(current_generation());
    let stack = anonymous_stack(server.endpoint()).await;
    let object = target("x").resolved_address;
    let error = stack
        .read_bytes(object.clone(), options(Some("1")), None)
        .await
        .expect_err("newer generation must be refused");
    assert_eq!(error.code(), ErrorCode::PreconditionFailed);
    let (bytes, _) = stack
        .read_bytes(object, options(Some("2")), None)
        .await
        .expect("matching generation must be served");
    assert_eq!(bytes, b"v2");
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert_xml_request(&requests[0], Some("1"), None);
    assert_xml_request(&requests[1], Some("2"), None);
}

#[tokio::test]
async fn signed_stale_pin_is_rejected_before_stream_and_matching_pin_reads_current_bytes() {
    let server = ScriptedHttpServer::spawn(current_generation());
    let backend = service_account_backend(server.endpoint());
    let error = signed_read(&backend, "x", Some("1"))
        .await
        .err()
        .expect("newer generation must be refused before returning a stream");
    assert_eq!(error.code(), ErrorCode::PreconditionFailed);
    assert_stream_bytes(signed_read(&backend, "x", Some("2")).await.unwrap()).await;
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    assert_xml_request(&requests[0], Some("1"), None);
    assert_xml_request(&requests[1], Some("2"), None);
}

#[tokio::test]
async fn origin_precondition_refusal_is_precondition_failed_for_both_redirect_shapes() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::new(
        "412 Precondition Failed",
        "generation precondition failed",
    ));
    let stack = anonymous_stack(server.endpoint()).await;
    let error = stack
        .read_bytes(target("x").resolved_address, options(Some("1")), None)
        .await
        .expect_err("origin refuses stale pin");
    assert_eq!(error.code(), ErrorCode::PreconditionFailed);
    let backend = service_account_backend(server.endpoint());
    let error = signed_read(&backend, "x", Some("1"))
        .await
        .err()
        .expect("origin refuses signed stale pin");
    assert_eq!(error.code(), ErrorCode::PreconditionFailed);
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    for raw in requests {
        assert_xml_request(&raw, Some("1"), None);
    }
}

#[tokio::test]
async fn version_address_conflict_is_local_and_agreement_reads_selected_generation() {
    let server = ScriptedHttpServer::spawn(current_generation());
    let stack = anonymous_stack(server.endpoint()).await;
    let backend = service_account_backend(server.endpoint());
    let key = "x?generation=2";
    let error = stack
        .read_bytes(target(key).resolved_address, options(Some("1")), None)
        .await
        .expect_err("address and pin disagree");
    assert_eq!(error.code(), ErrorCode::PreconditionFailed);
    let error = signed_read(&backend, key, Some("1"))
        .await
        .err()
        .expect("signed address and pin disagree");
    assert_eq!(error.code(), ErrorCode::PreconditionFailed);
    assert_eq!(server.hits(), 0, "conflicting pins are refused locally");

    let (bytes, _) = stack
        .read_bytes(target(key).resolved_address, options(Some("2")), None)
        .await
        .expect("address and pin agree");
    assert_eq!(bytes, b"v2");
    assert_stream_bytes(signed_read(&backend, key, Some("2")).await.unwrap()).await;
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    for raw in requests {
        assert_xml_request(&raw, Some("2"), Some("2"));
    }
}

#[tokio::test]
async fn missing_version_is_not_found_with_or_without_pin_for_both_redirect_shapes() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("404 Not Found", "missing"));
    let stack = anonymous_stack(server.endpoint()).await;
    let backend = service_account_backend(server.endpoint());
    for pin in [None, Some("5")] {
        let error = stack
            .read_bytes(
                target("x?generation=5").resolved_address,
                options(pin),
                None,
            )
            .await
            .expect_err("missing version is not found");
        assert_eq!(error.code(), ErrorCode::NotFound);
        let error = signed_read(&backend, "x?generation=5", pin)
            .await
            .err()
            .expect("missing signed version is not found");
        assert_eq!(error.code(), ErrorCode::NotFound);
    }
    let requests = server.requests();
    assert_eq!(requests.len(), 4);
    for (raw, pin) in requests.iter().zip([None, None, Some("5"), Some("5")]) {
        assert_xml_request(raw, pin, Some("5"));
    }
}

#[tokio::test]
async fn unpinned_reads_have_no_generation_precondition_for_both_redirect_shapes() {
    let server = ScriptedHttpServer::spawn(current_generation());
    let stack = anonymous_stack(server.endpoint()).await;
    let (bytes, _) = stack
        .read_bytes(target("x").resolved_address, options(None), None)
        .await
        .expect("unpinned read succeeds");
    assert_eq!(bytes, b"v2");
    let backend = service_account_backend(server.endpoint());
    assert_stream_bytes(signed_read(&backend, "x", None).await.unwrap()).await;
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    for raw in requests {
        assert_xml_request(&raw, None, None);
    }
}

#[tokio::test]
async fn bearer_read_checks_metadata_pin_and_preserves_json_media_precondition() {
    for pin in ["1", "2"] {
        let token = ScriptedHttpServer::spawn(CannedHttpResponse::json(
            "200 OK",
            r#"{"access_token":"synthetic-token","token_type":"Bearer","expires_in":3600}"#,
        ));
        let server = ScriptedHttpServer::spawn_sequence(vec![
            Some(CannedHttpResponse::json(
                "200 OK",
                r#"{"bucket":"bkt","name":"x","size":"2","generation":"2","etag":"opaque-http-etag"}"#,
            )),
            Some(current_generation()),
        ]);
        let backend = backend(
            server.endpoint(),
            serde_json::json!({
                "type": "authorized_user",
                "client_id": "synthetic-client",
                "client_secret": "synthetic-secret",
                "refresh_token": "synthetic-refresh",
                "token_uri": format!("{}/token", token.endpoint()),
            }),
        );
        let result = backend.read(target("x"), options(Some(pin)), None).await;
        if pin == "1" {
            assert_eq!(
                result.expect_err("metadata pin mismatch").code(),
                ErrorCode::PreconditionFailed
            );
            assert_eq!(server.hits(), 1, "stale pin must not fetch media");
        } else {
            let ReadResult::Stream { mut stream, .. } = result.expect("matching bearer read")
            else {
                panic!("bearer read must stream through the backend");
            };
            let mut bytes = Vec::new();
            while let Some(chunk) = stream.next().await {
                bytes.extend_from_slice(&chunk.expect("bearer body chunk"));
            }
            assert_eq!(bytes, b"v2");
            let requests = server.requests();
            assert_eq!(requests.len(), 2);
            let media_target = request_target(&requests[1]).unwrap();
            assert!(media_target.contains("alt=media"), "{media_target}");
            assert!(media_target.contains("generation=2"), "{media_target}");
            assert!(
                media_target.contains("ifGenerationMatch=2"),
                "{media_target}"
            );
            assert!(request_has_header(
                &requests[1],
                "Authorization",
                "Bearer synthetic-token"
            ));
        }
        assert_eq!(token.hits(), 1, "exchange synthetic refresh token locally");
    }
}
