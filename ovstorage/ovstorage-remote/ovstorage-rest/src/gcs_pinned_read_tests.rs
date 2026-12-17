// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! GCS redirects through the REST read handler and its host-stamped follower.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use http_body_util::BodyExt;
use ovstorage::{
    BackendFactory, BackendId, CancellationToken, ConfigValue, Layer, LayerKindDescriptor,
    LayerSpec, ReadRequest, ReadResult, Request, ResolvedTarget, Result, SecretBundle, SecretBytes,
    SecretValue, Stack, StackConfig, config_value_from_toml,
};
use ovstorage_plugin_gcs::{GcsBackend, GcsLayerFactory};
use ovstorage_plugin_http::RedirectFollowerWrapperFactory;
use ovstorage_plugin_test::scripted_http::{
    CannedHttpResponse, ScriptedHttpServer, request_has_header, request_target,
};

const GENERATION_HEADER: &str = "x-goog-if-generation-match";

// Construct the production read path without credential-probe network calls.
// Service-account redirects still use the production V4 signer.
struct GcsReadLayer(GcsBackend);

#[async_trait::async_trait]
impl Layer for GcsReadLayer {
    fn name(&self) -> &str {
        "gcs"
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        GcsLayerFactory::default().descriptor()
    }

    async fn read(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        self.0
            .read(
                ResolvedTarget {
                    backend_id: BackendId("gcs:gs://bkt/".into()),
                    resolved_address: request.input.address,
                },
                request.input.options,
                cancel,
            )
            .await
    }
}

async fn gcs_stack(endpoint: &str, signed: bool, follower: bool, size_cap: bool) -> Arc<Stack> {
    let config = HashMap::from([
        ("bucket".into(), ConfigValue::String("bkt".into())),
        ("endpoint".into(), ConfigValue::String(endpoint.into())),
    ]);
    let mut credentials = SecretBundle::default();
    if signed {
        let key = serde_json::json!({
            "type": "service_account",
            "client_email": "tester@example.iam.gserviceaccount.com",
            "private_key": include_str!("../../../ovstorage-cloud/ovstorage-plugin-gcs/tests/synthetic_rsa_pkcs8.pem"),
            "private_key_id": "kid-1",
            "token_uri": "https://oauth2.example/token",
        });
        credentials.fields.insert(
            "service_account_key".into(),
            SecretValue::Bytes(SecretBytes(key.to_string().into_bytes())),
        );
    }
    let backend = ovstorage_plugin_gcs::__test_only_backend(
        ovstorage_plugin_gcs::__test_only_parse_config(&config).unwrap(),
        credentials,
    )
    .unwrap();
    let mut builder = Stack::builder(if follower { "renamed" } else { "gcs" })
        .attach("gcs", Arc::new(GcsReadLayer(backend)));
    if follower {
        let config = StackConfig::from_toml_str(
            r#"
[ovstorage]
root = "renamed"
[ovstorage.layers.renamed]
kind = "redirect_follower"
inner = "gcs"
follow_reads = false
"#,
        )
        .unwrap();
        let stamped = super::stamp_gateway_host_config(config, false).unwrap();
        let mut layer = LayerSpec::wrapper("renamed", "redirect_follower", "gcs");
        layer.config = stamped.layers["renamed"]
            .config
            .iter()
            .map(|(key, value)| (key.clone(), config_value_from_toml(key, value).unwrap()))
            .collect();
        if size_cap {
            layer
                .config
                .insert("follow_reads".into(), ConfigValue::Bool(true));
            layer
                .config
                .insert("follow_reads_max_bytes".into(), ConfigValue::Int(1));
        }
        builder = builder
            .wrapper_factory(Arc::new(RedirectFollowerWrapperFactory))
            .layer(layer);
    }
    Arc::new(builder.build().await.unwrap())
}

async fn read(stack: Arc<Stack>, pin: Option<&str>) -> axum::response::Response {
    let mut headers = HeaderMap::new();
    if let Some(pin) = pin {
        headers.insert("if-match", format!("\"{pin}\"").parse().unwrap());
    }
    crate::objects::read_object(
        State(stack),
        State(crate::RedirectDisclosure(false)),
        crate::CallCx {
            stamped: Default::default(),
        },
        Query(HashMap::from([(
            "address".into(),
            "gs://bkt/object".into(),
        )])),
        headers,
    )
    .await
}

fn assert_origin_request(raw: &str, signed: bool, pin: &str) {
    assert!(request_has_header(raw, GENERATION_HEADER, pin));
    let target = request_target(raw).unwrap();
    assert!(!target.contains("ifGenerationMatch"));
    assert!(!target.contains("generation="));
    if signed {
        let url = ovstorage::Url::parse(&format!("http://origin{target}")).unwrap();
        let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
        assert_eq!(
            query["X-Goog-SignedHeaders"],
            "host;x-goog-if-generation-match"
        );
        assert!(!query["X-Goog-Signature"].is_empty());
    } else {
        assert!(!target.contains("X-Goog-Signature"));
    }
}

#[tokio::test]
async fn matching_gcs_pin_is_streamed_with_its_required_header() {
    for signed in [false, true] {
        for size_cap in [false, true] {
            let origin = ScriptedHttpServer::spawn(
                CannedHttpResponse::new("200 OK", "v2").with_header("x-goog-generation", "2"),
            );
            let stack = gcs_stack(origin.endpoint(), signed, true, size_cap).await;
            let response = read(stack, Some("2")).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert!(!response.headers().contains_key("location"));
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body.as_ref(), b"v2");
            let requests = origin.requests();
            assert_eq!(requests.len(), 1);
            assert_origin_request(&requests[0], signed, "2");
        }
    }
}

#[tokio::test]
async fn stale_gcs_pin_is_rejected_before_the_rest_body_and_status_mapping_is_preserved() {
    for signed in [false, true] {
        for (status, expected_status, code) in [
            (
                "200 OK",
                StatusCode::PRECONDITION_FAILED,
                "PreconditionFailed",
            ),
            (
                "412 Precondition Failed",
                StatusCode::PRECONDITION_FAILED,
                "PreconditionFailed",
            ),
            ("404 Not Found", StatusCode::NOT_FOUND, "NotFound"),
        ] {
            let origin = ScriptedHttpServer::spawn(
                CannedHttpResponse::new(status, "v2").with_header("x-goog-generation", "2"),
            );
            let stack = gcs_stack(origin.endpoint(), signed, true, false).await;
            let response = read(stack, Some("1")).await;
            assert_eq!(response.status(), expected_status);
            assert!(!response.headers().contains_key("location"));
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(error["error"]["code"], code);
            let requests = origin.requests();
            assert_eq!(requests.len(), 1);
            assert_origin_request(&requests[0], signed, "1");
        }
    }
}

#[tokio::test]
async fn unpinned_gcs_reads_keep_the_rest_redirect() {
    for signed in [false, true] {
        let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "v2"));
        let stack = gcs_stack(origin.endpoint(), signed, true, false).await;
        let response = read(stack, None).await;
        assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
        assert!(response.headers().contains_key("location"));
        assert_eq!(origin.hits(), 0);
    }
}

#[tokio::test]
async fn a_graph_without_a_follower_cannot_emit_a_gcs_pin_as_a_bare_location() {
    for signed in [false, true] {
        let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "v2"));
        let stack = gcs_stack(origin.endpoint(), signed, false, false).await;
        let response = read(stack, Some("2")).await;
        assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
        assert!(!response.headers().contains_key("location"));
        assert_eq!(origin.hits(), 0);
    }
}
