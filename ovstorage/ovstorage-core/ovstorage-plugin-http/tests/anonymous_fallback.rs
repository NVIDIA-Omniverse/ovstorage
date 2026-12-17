// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The anonymous `http://` / `https://` scheme fallback, driven the way a host
//! drives the layer.
//!
//! A layer granted `anonymous_fallback = ["http"]` publishes one hidden,
//! marked placeholder root per granted scheme and serves an address no
//! connection routes through an anonymous backend minted for the address's
//! origin. Loopback origins record the request target and headers, including
//! caller-supplied signed queries.

mod support;

use std::collections::HashMap;
use std::io::Read as _;
use std::sync::{Arc, Mutex};

use futures::StreamExt;
use ovstorage_plugin::content_cache::reqwest::MAX_REDIRECT_HOPS;
use ovstorage_plugin::content_cache::reqwest::parallel::{
    DEFAULT_PART_BYTES, MAX_IN_FLIGHT_KEY, PART_BYTES_KEY,
};
use ovstorage_plugin::fallback::is_scheme_fallback_root;
use ovstorage_plugin::{
    BackendFactory, Body, ConfigValue, ConnectionRequest, ContinueWriteRequest, CopyRequest,
    CreateDirectoryRequest, DeleteDirectoryRequest, DeleteRequest, Error, ErrorCode, Extensions,
    LayerConfig, LayerConnectionRequest, LayerHandle, ObjectInfo, ReadOptions, ReadRequest,
    ReadResult, RedirectResultBatch, RenameRequest, Request, SecretBundle, StatOptions,
    StatRequest, UpdateMetadataRequest, Url, WatchDirectoryRequest, WriteRedirectBatch,
    WriteRequest, address,
};
use ovstorage_plugin_http::HttpBackendLayerFactory;
use ovstorage_plugin_test::{
    CannedHttpResponse, RangeOrigin, RangeOriginConfig, ScriptedHttpServer, request_has_header,
    request_header_names, request_target,
};
use ovstorage_test_log::ThreadLogs;

const FALLBACK_KEY: &str = "anonymous_fallback";

/// The host's wrapper shape for an array-valued layer key: the array
/// reserialized under its own key.
fn fallback_grant(schemes: &[&str]) -> ConfigValue {
    let list = schemes
        .iter()
        .map(|scheme| format!("\"{scheme}\""))
        .collect::<Vec<_>>()
        .join(", ");
    ConfigValue::Toml(format!("{FALLBACK_KEY} = [{list}]\n"))
}

fn granted(schemes: &[&str]) -> LayerConfig {
    LayerConfig::from([(FALLBACK_KEY.to_string(), fallback_grant(schemes))])
}

async fn create_layer(config: LayerConfig) -> ovstorage_plugin::Result<LayerHandle> {
    HttpBackendLayerFactory::default()
        .create_backend("http", &config, None)
        .await
}

async fn create_layer_error(config: LayerConfig) -> ovstorage_plugin::Error {
    match create_layer(config).await {
        Err(error) => error,
        Ok(_) => panic!("create_backend must refuse this layer config"),
    }
}

fn object_server(body: &str) -> ScriptedHttpServer {
    ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", body).with_header("ETag", "\"e\""))
}

fn url(raw: &str) -> Url {
    address::parse(raw).unwrap_or_else(|error| panic!("`{raw}`: {error:?}"))
}

async fn stat(layer: &LayerHandle, address: Url) -> ovstorage_plugin::Result<ObjectInfo> {
    layer
        .stat(
            Request::new(StatRequest {
                address,
                options: StatOptions::default(),
            }),
            None,
        )
        .await
}

async fn read_request(
    layer: &LayerHandle,
    request: Request<ReadRequest>,
) -> ovstorage_plugin::Result<Vec<u8>> {
    match layer.read(request, None).await? {
        ReadResult::Stream { mut stream, .. } => {
            let mut bytes = Vec::new();
            while let Some(chunk) = stream.next().await {
                bytes.extend_from_slice(&chunk?);
            }
            Ok(bytes)
        }
        _ => panic!("the http backend streams its reads"),
    }
}

async fn read(layer: &LayerHandle, address: Url) -> ovstorage_plugin::Result<Vec<u8>> {
    read_request(
        layer,
        Request::new(ReadRequest {
            address,
            options: ReadOptions::default(),
        }),
    )
    .await
}

fn connection(root_url: &str, extra: &[(&str, &str)]) -> LayerConnectionRequest {
    let mut config = HashMap::from([(
        "root_url".to_string(),
        ConfigValue::String(root_url.to_string()),
    )]);
    for (key, value) in extra {
        config.insert(
            (*key).to_string(),
            ConfigValue::String((*value).to_string()),
        );
    }
    LayerConnectionRequest {
        target: "http".into(),
        connection: ConnectionRequest {
            backend_kind: "http".into(),
            config,
            credentials: SecretBundle::default(),
            persist: false,
            display_name: None,
        },
    }
}

/// The off switch is the default: an ungranted layer answers an unrouted
/// address exactly as it always has, and publishes nothing new.
#[tokio::test]
async fn without_a_grant_an_unrouted_address_is_no_route() {
    let origin = object_server("payload");
    for config in [LayerConfig::new(), granted(&[])] {
        let layer = create_layer(config).await.unwrap();
        let error = read(&layer, url(&format!("{}/a.usd", origin.endpoint())))
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::NoRoute);
        assert_eq!(error.message(), "no route matches address");
        let (roots, _) = layer
            .list_address_roots(&Extensions::new(), None)
            .await
            .unwrap();
        assert!(roots.roots.is_empty());
    }
    assert_eq!(origin.hits(), 0);
}

/// The grant alone seeds no connection, and the unrouted address is served
/// anonymously from its own origin: stat and read both reach the wire with no
/// `Authorization` header.
#[tokio::test]
async fn a_granted_layer_serves_an_unrouted_address_anonymously() {
    let origin = object_server("payload");
    let layer = create_layer(granted(&["http"])).await.unwrap();
    let (connections, _) = layer
        .list_connections(&Extensions::new(), None)
        .await
        .unwrap();
    assert!(
        connections.connections.is_empty(),
        "the grant is policy, not a connection"
    );

    let address = url(&format!("{}/scenes/a.usd", origin.endpoint()));
    stat(&layer, address.clone()).await.unwrap();
    assert_eq!(read(&layer, address).await.unwrap(), b"payload");

    let requests = origin.requests();
    assert_eq!(requests.len(), 2);
    assert!(
        requests[0].starts_with("HEAD /scenes/a.usd "),
        "{}",
        requests[0]
    );
    assert!(
        requests[1].starts_with("GET /scenes/a.usd "),
        "{}",
        requests[1]
    );
    for raw in &requests {
        assert!(
            !raw.to_ascii_lowercase().contains("\nauthorization:"),
            "the fallback sends no credential: {raw}"
        );
    }
    let (connections, _) = layer
        .list_connections(&Extensions::new(), None)
        .await
        .unwrap();
    assert!(
        connections.connections.is_empty(),
        "a fallback-served origin registers no connection"
    );
}

#[tokio::test]
async fn fallback_only_layer_applies_parallel_read_settings() {
    for (key, value, size, expected_ranges) in [
        (MAX_IN_FLIGHT_KEY, 0, DEFAULT_PART_BYTES as usize + 1, 0),
        (PART_BYTES_KEY, 8, 24, 2),
    ] {
        let object = Arc::new(vec![b'a'; size]);
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            object: object.clone(),
            etag: Some("v1".into()),
            ..Default::default()
        })
        .await;
        let mut config = granted(&["http"]);
        config.insert(key.into(), ConfigValue::Int(value));
        let layer = create_layer(config).await.unwrap();
        assert_eq!(
            read(&layer, url(&origin.url("object"))).await.unwrap(),
            *object
        );
        assert_eq!(origin.requests().len(), 1 + expected_ranges);
        assert_eq!(origin.ranged_request_count(), expected_ranges);
    }
}

/// The fallback is per scheme: granting `https` alone leaves `http` unrouted.
#[tokio::test]
async fn only_a_granted_scheme_takes_the_fallback() {
    let origin = object_server("payload");
    let layer = create_layer(granted(&["https"])).await.unwrap();
    let error = read(&layer, url(&format!("{}/a.usd", origin.endpoint())))
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::NoRoute);
    assert_eq!(origin.hits(), 0);
}

/// Introspection publishes the hidden placeholder roots and answers them
/// verbatim for a fallback-served address, minting nothing.
#[tokio::test]
async fn introspection_names_the_placeholder_root_and_mints_nothing() {
    let origin = object_server("payload");
    let other = object_server("other");
    // A budget of one mint: if introspection minted a backend for `origin`,
    // the read of `other` below would be refused as over budget.
    let mut config = granted(&["http", "https"]);
    config.insert(
        "anonymous_fallback_mints_per_minute".into(),
        ConfigValue::Int(1),
    );
    let layer = create_layer(config).await.unwrap();
    let (roots, _) = layer
        .list_address_roots(&Extensions::new(), None)
        .await
        .unwrap();
    let spellings: Vec<&str> = roots.roots.iter().map(|root| root.root.as_str()).collect();
    assert_eq!(
        spellings,
        [
            "http://anonymous-fallback.invalid/",
            "https://anonymous-fallback.invalid/"
        ]
    );
    assert!(roots.roots.iter().all(is_scheme_fallback_root));

    let address = url(&format!("{}/a.usd", origin.endpoint()));
    let root = layer
        .root_info_for(&address, &Extensions::new(), None)
        .await
        .unwrap();
    assert_eq!(root.root.as_str(), "http://anonymous-fallback.invalid/");
    assert!(root.connection_id.is_none());
    assert_eq!(origin.hits(), 0, "introspection never reaches the origin");
    assert_eq!(
        read(&layer, url(&format!("{}/b.usd", other.endpoint())))
            .await
            .expect("introspection spent no mint, so the one budgeted mint is still free"),
        b"other"
    );
}

/// A configured connection outranks the fallback for the prefix it serves,
/// and the rest of the same origin still takes the fallback, without the
/// connection's configured headers.
#[tokio::test]
async fn a_configured_prefix_outranks_the_fallback_on_its_own_origin() {
    let origin = object_server("payload");
    let layer = create_layer(granted(&["http"])).await.unwrap();
    layer
        .add_connection(
            Request::new(connection(
                &format!("{}/configured/", origin.endpoint()),
                &[("default_headers", "X-Configured=yes")],
            )),
            None,
        )
        .await
        .unwrap();

    read(
        &layer,
        url(&format!("{}/configured/a.usd", origin.endpoint())),
    )
    .await
    .unwrap();
    read(&layer, url(&format!("{}/public/b.usd", origin.endpoint())))
        .await
        .unwrap();
    let requests = origin.requests();
    assert_eq!(requests.len(), 2);
    assert!(
        requests[0]
            .to_ascii_lowercase()
            .contains("x-configured: yes"),
        "the first tier serves the configured prefix: {}",
        requests[0]
    );
    assert!(
        !requests[1].to_ascii_lowercase().contains("x-configured"),
        "the fallback carries none of the connection's configuration: {}",
        requests[1]
    );
}

fn assert_no_authorization(requests: &[String]) {
    for raw in requests {
        assert!(
            !request_header_names(raw)
                .iter()
                .any(|name| name.eq_ignore_ascii_case("authorization")),
            "unexpected Authorization header on {:?}",
            request_target(raw)
        );
    }
}

#[tokio::test]
async fn a_fallback_fetch_follows_a_redirect_to_another_origin_without_credentials() {
    let destination = object_server("elsewhere");
    let origin = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("302 Found", "")
            .with_header("Location", format!("{}/moved.usd", destination.endpoint())),
    );
    let layer = create_layer(granted(&["http"])).await.unwrap();
    let bytes = read(&layer, url(&format!("{}/a.usd", origin.endpoint())))
        .await
        .unwrap();
    assert_eq!(bytes, b"elsewhere");
    assert_eq!(origin.hits(), 1);
    assert_eq!(destination.hits(), 1);
    let requests = destination.requests();
    assert_eq!(request_target(&requests[0]), Some("/moved.usd"));
    assert_no_authorization(&origin.requests());
    assert_no_authorization(&requests);
}

#[tokio::test]
async fn a_signed_url_redirected_to_another_origin_sends_only_the_location() {
    let layer = create_layer(granted(&["http"])).await.unwrap();
    let signed_target = "/a.usd?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=deadbeef";
    for target in ["/moved.usd", "/moved.usd?token=next"] {
        let destination = object_server("elsewhere");
        let origin = ScriptedHttpServer::spawn(
            CannedHttpResponse::new("302 Found", "")
                .with_header("Location", format!("{}{target}", destination.endpoint())),
        );
        let address = url(&format!("{}{signed_target}", origin.endpoint()));
        assert_eq!(read(&layer, address).await.unwrap(), b"elsewhere");

        let requests = origin.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(request_target(&requests[0]), Some(signed_target));

        let requests = destination.requests();
        assert_eq!(requests.len(), 1);
        let raw = &requests[0];
        assert_eq!(request_target(raw), Some(target));
        let lower = raw.to_ascii_lowercase();
        assert!(
            !lower.contains("deadbeef") && !lower.contains("x-amz"),
            "{raw}"
        );
        for name in request_header_names(raw) {
            assert!(!name.eq_ignore_ascii_case("referer"), "{raw}");
            assert!(!name.eq_ignore_ascii_case("authorization"), "{raw}");
        }
    }
}

#[tokio::test]
async fn a_fallback_fetch_follows_a_same_origin_redirect() {
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("302 Found", "").with_header("Location", "/moved/a.usd")),
        Some(CannedHttpResponse::new("200 OK", "moved").with_header("ETag", "\"moved\"")),
    ]);
    let layer = create_layer(granted(&["http"])).await.unwrap();
    let bytes = read(&layer, url(&format!("{}/a.usd", origin.endpoint())))
        .await
        .unwrap();
    assert_eq!(bytes, b"moved");
    assert_eq!(origin.hits(), 2);
    let requests = origin.requests();
    assert_eq!(request_target(&requests[1]), Some("/moved/a.usd"));
    assert_no_authorization(&requests);
}

#[tokio::test]
async fn a_fallback_redirect_chain_is_capped() {
    let origin = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("302 Found", "").with_header("Location", "/again"),
    );
    let layer = create_layer(granted(&["http"])).await.unwrap();
    let error = read(&layer, url(&format!("{}/a.usd", origin.endpoint())))
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unsupported);
    assert_eq!(origin.hits(), MAX_REDIRECT_HOPS + 1);
}

#[tokio::test]
async fn a_fallback_redirect_to_an_instance_metadata_host_is_refused() {
    let layer = create_layer(granted(&["http"])).await.unwrap();
    for destination in [
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[fd00:ec2::254]/",
    ] {
        let origin = ScriptedHttpServer::spawn(
            CannedHttpResponse::new("302 Found", "").with_header("Location", destination),
        );
        let error = read(&layer, url(&format!("{}/a.usd", origin.endpoint())))
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::PermissionDenied, "{destination}");
        let message = error.message();
        assert!(message.contains("instance-metadata"), "{message}");
        assert!(!message.contains("meta-data"), "{message}");
        assert!(!message.contains("computeMetadata"), "{message}");
        assert_eq!(origin.hits(), 1);
    }
}

#[tokio::test]
async fn a_hugging_face_resolve_url_reads_anonymously_through_the_fallback() {
    let resolve = "/datasets/acme/splats/resolve/main/scene.ply";
    let cache = "/api/resolve-cache/datasets/acme/splats/0123abcd/scene.ply";
    let signed = "/xet-bridge-us/621f/63be?X-Xet-Cas-Uid=public&Expires=1&Signature=sig";
    let cdn = object_server("splat bytes");
    let hub = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("307 Temporary Redirect", "").with_header("Location", cache)),
        Some(
            CannedHttpResponse::new("302 Found", "")
                .with_header("Location", format!("{}{signed}", cdn.endpoint()))
                .with_header("x-linked-etag", "\"248dfc39\"")
                .with_header("x-linked-size", "11"),
        ),
    ]);
    let layer = create_layer(granted(&["http"])).await.unwrap();
    let bytes = read(&layer, url(&format!("{}{resolve}", hub.endpoint())))
        .await
        .unwrap();
    assert_eq!(bytes, b"splat bytes");

    let hub_requests = hub.requests();
    let targets: Vec<_> = hub_requests.iter().map(|raw| request_target(raw)).collect();
    assert_eq!(targets, [Some(resolve), Some(cache)]);
    let cdn_requests = cdn.requests();
    assert_eq!(cdn_requests.len(), 1);
    assert_eq!(request_target(&cdn_requests[0]), Some(signed));
    assert_no_authorization(&hub_requests);
    assert_no_authorization(&cdn_requests);

    let (connections, _) = layer
        .list_connections(&Extensions::new(), None)
        .await
        .unwrap();
    assert!(connections.connections.is_empty());
}

/// The refusals that precede any client build: an instance-metadata origin,
/// userinfo, and the placeholder host itself.
#[tokio::test]
async fn refused_addresses_never_reach_the_wire() {
    let layer = create_layer(granted(&["http", "https"])).await.unwrap();
    for (spelling, code) in [
        (
            "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            ErrorCode::PermissionDenied,
        ),
        (
            "http://metadata.google.internal/computeMetadata/v1/",
            ErrorCode::PermissionDenied,
        ),
        // The Azure wireserver and the Alibaba Cloud ECS metadata service,
        // both outside 169.254.0.0/16.
        ("http://168.63.129.16/machine/", ErrorCode::PermissionDenied),
        (
            "http://100.100.100.200/latest/meta-data/",
            ErrorCode::PermissionDenied,
        ),
        (
            "http://[fd00:ec2::254]/latest/meta-data/",
            ErrorCode::PermissionDenied,
        ),
        (
            "https://reader:hunter2@assets.example.invalid/a.usd",
            ErrorCode::InvalidArgument,
        ),
        (
            "https://anonymous-fallback.invalid/a.usd",
            ErrorCode::InvalidArgument,
        ),
    ] {
        let error = read(&layer, url(spelling)).await.unwrap_err();
        assert_eq!(error.code(), code, "{spelling}: {error:?}");
        assert!(!error.message().contains("hunter2"), "{}", error.message());
        let error = stat(&layer, url(spelling)).await.unwrap_err();
        assert_eq!(error.code(), code, "{spelling}: {error:?}");
    }
}

const ERROR_PATH_SIGNATURE: &str = "deadcafe0123456789abcdef";
const ERROR_PATH_TOKEN: &str = "opaque-edge-token-7d1943";

fn assert_no_query_text(text: &str) {
    let lower = text.to_ascii_lowercase();
    for marker in [
        "x-amz-signature",
        ERROR_PATH_SIGNATURE,
        "hdnts",
        ERROR_PATH_TOKEN,
    ] {
        assert!(!lower.contains(marker), "query text in {text}");
    }
}

fn assert_redacted_error(error: Error, code: ErrorCode, operation: &str) {
    assert_eq!(error.code(), code, "{operation}: {error:?}");
    assert_no_query_text(error.message());
    assert_no_query_text(&format!("{error}"));
    assert_no_query_text(&format!("{error:?}"));
    if let Some(action) = error.next_action() {
        assert_no_query_text(action);
    }
}

async fn assert_stat_and_read_errors(layer: &LayerHandle, address: Url, code: ErrorCode) {
    assert_redacted_error(
        stat(layer, address.clone()).await.unwrap_err(),
        code,
        "stat",
    );
    assert_redacted_error(read(layer, address).await.unwrap_err(), code, "read");
}

#[tokio::test]
async fn no_error_or_log_on_a_fallback_error_path_contains_the_signature() {
    let logs = ThreadLogs::start();
    let layer = create_layer(granted(&["http"])).await.unwrap();

    let first = object_server("first");
    let second = object_server("second");
    let mut config = granted(&["http"]);
    config.insert(
        "anonymous_fallback_mints_per_minute".into(),
        ConfigValue::Int(1),
    );
    let limited = create_layer(config).await.unwrap();
    read(&limited, url(&format!("{}/a.usd", first.endpoint())))
        .await
        .unwrap();

    for query in [
        format!("X-Amz-Signature={ERROR_PATH_SIGNATURE}"),
        format!("hdnts={ERROR_PATH_TOKEN}"),
    ] {
        let signed = |origin: &str| url(&format!("{origin}/a.usd?{query}"));
        // A refused HEAD retries once with GET before stat surfaces the 403.
        for (response, code, hits) in [
            (
                CannedHttpResponse::new("403 Forbidden", ""),
                ErrorCode::PermissionDenied,
                3,
            ),
            (
                CannedHttpResponse::new("404 Not Found", ""),
                ErrorCode::NotFound,
                2,
            ),
            (
                CannedHttpResponse::new("500 Internal Server Error", ""),
                ErrorCode::Transient,
                2,
            ),
            (
                CannedHttpResponse::new("302 Found", "")
                    .with_header("Location", "http://169.254.169.254/latest/"),
                ErrorCode::PermissionDenied,
                2,
            ),
            (
                CannedHttpResponse::new("302 Found", "")
                    .with_header("Location", format!("/again?{query}")),
                ErrorCode::Unsupported,
                2 * (MAX_REDIRECT_HOPS + 1),
            ),
        ] {
            let origin = ScriptedHttpServer::spawn(response);
            assert_stat_and_read_errors(&layer, signed(origin.endpoint()), code).await;
            assert_eq!(origin.hits(), hits, "{code:?}");
        }

        let ignores_range = ScriptedHttpServer::spawn_sequence(vec![
            Some(CannedHttpResponse::new("403 Forbidden", "")),
            Some(CannedHttpResponse::new("200 OK", "x")),
        ]);
        let error = stat(&layer, signed(ignores_range.endpoint()))
            .await
            .unwrap_err();
        assert_redacted_error(error, ErrorCode::Unsupported, "ranged stat");
        let requests = ignores_range.requests();
        assert_eq!(requests.len(), 2);
        assert!(requests[1].starts_with("GET "));
        assert!(request_has_header(&requests[1], "Range", "bytes=0-0"));

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = signed(&format!("http://{}", listener.local_addr().unwrap()));
        drop(listener);
        assert_stat_and_read_errors(&layer, closed, ErrorCode::Transient).await;

        assert_stat_and_read_errors(
            &limited,
            signed(second.endpoint()),
            ErrorCode::ResourceExhausted,
        )
        .await;
        assert_stat_and_read_errors(
            &layer,
            signed("http://reader:password@127.0.0.1"),
            ErrorCode::InvalidArgument,
        )
        .await;

        for (slot, error) in every_mutation(
            &layer,
            &signed(first.endpoint()),
            &signed(second.endpoint()),
        )
        .await
        {
            assert_redacted_error(error, ErrorCode::Unsupported, slot);
        }
    }
    assert_eq!(second.hits(), 0);
    let lines = logs.lines();
    assert!(!lines.is_empty(), "expected fallback logs");
    for line in lines {
        assert_no_query_text(&line);
    }
}

const SIGNING_KEY: &[u8] = b"fallback-origin-signing-key";
const SIGNING_DATE: &str = "20300101T000000Z";

#[tokio::test]
async fn s3_presigned_get_serves_stat_and_read() {
    let path = "/scenes/a.usd";
    let query = support::mint_sigv4_presign(SIGNING_KEY, path, SIGNING_DATE);
    assert_signed_stat_and_read(path, query, false, |path, query| {
        support::verify_sigv4_presign(SIGNING_KEY, path, query)
    })
    .await;
}

#[tokio::test]
async fn gcs_v4_signed_get_serves_stat_and_read() {
    let path = "/bucket/scenes/a.usd";
    let query = support::mint_gcs_v4_signed(SIGNING_KEY, path, SIGNING_DATE);
    assert_signed_stat_and_read(path, query, false, |path, query| {
        support::verify_gcs_v4_signed(SIGNING_KEY, path, query)
    })
    .await;
}

#[tokio::test]
async fn azure_container_sas_serves_stat_and_read() {
    let path = "/media/scenes/a.usd";
    let query = support::mint_container_sas(SIGNING_KEY, "media", "2030-01-01T00:00:00Z");
    assert_signed_stat_and_read(path, query, true, |path, query| {
        support::verify_container_sas(SIGNING_KEY, "media", path, query)
    })
    .await;
}

async fn assert_signed_stat_and_read(
    path: &str,
    query: String,
    accepts_head: bool,
    verify: impl Fn(&str, &str) -> bool + Send + Sync + 'static,
) {
    let body = b"payload";
    // Each fixture emits the signature last. Change one byte inside its value.
    let (params, signature) = query.rsplit_once('=').unwrap();
    let mut bad_signature = urlencoding::decode(signature).unwrap().into_owned();
    let i = bad_signature
        .find(|c: char| c.is_ascii_alphanumeric())
        .unwrap();
    let replacement = if bad_signature.as_bytes()[i] == b'a' {
        "b"
    } else {
        "a"
    };
    bad_signature.replace_range(i..i + 1, replacement);
    let bad_wire_signature = urlencoding::encode(&bad_signature);
    let bad_query = format!("{params}={bad_wire_signature}");
    assert!(!verify(path, &bad_query));

    let minted = query.clone();
    let origin = support::VerifyingOrigin::spawn_ranged(body.to_vec(), move |request| {
        (request.method == "GET" || (accepts_head && request.method == "HEAD"))
            && request.query == minted
            && verify(&request.path, &request.query)
    });
    let layer = create_layer(granted(&["http"])).await.unwrap();
    let address = url(&format!("{}{path}?{query}", origin.endpoint()));
    let info = stat(&layer, address.clone()).await.unwrap();
    assert_eq!(info.size, Some(body.len() as u64));
    // VerifyingOrigin uses the first 16 hex digits of the object's SHA-256.
    assert_eq!(info.etag.as_deref(), Some("239f59ed55e737c7"));
    assert_eq!(read(&layer, address).await.unwrap(), body);

    let requests = origin.requests();
    let sequence: Vec<_> = requests
        .iter()
        .map(|request| (request.method.as_str(), request.header("Range")))
        .collect();
    if accepts_head {
        assert_eq!(sequence, [("HEAD", None), ("GET", None)]);
    } else {
        assert_eq!(
            sequence,
            [("HEAD", None), ("GET", Some("bytes=0-0")), ("GET", None)]
        );
    }
    for request in requests {
        assert_eq!(request.path, path);
        assert_eq!(request.query, query);
        assert_eq!(request.header("Authorization"), None);
        assert_eq!(request.header("Referer"), None);
    }

    let address = url(&format!("{}{path}?{bad_query}", origin.endpoint()));
    for error in [
        read(&layer, address.clone()).await.unwrap_err(),
        stat(&layer, address).await.unwrap_err(),
    ] {
        assert_eq!(error.code(), ErrorCode::PermissionDenied);
        assert!(!error.message().contains(&bad_signature));
        assert!(!error.message().contains(bad_wire_signature.as_ref()));
    }
}

/// A broker's per-principal OAuth reference on a fallback-served request is
/// never consulted: read on a configured connection it would need the host
/// secret store, which this process does not have, and here the read succeeds
/// anonymously instead. That the reference is also removed from the request
/// is pinned by the unit test on `dispatch`.
#[tokio::test]
async fn an_upstream_oauth_reference_never_attaches_to_a_fallback_fetch() {
    let origin = object_server("payload");
    let layer = create_layer(granted(&["http"])).await.unwrap();
    let mut request = Request::new(ReadRequest {
        address: url(&format!("{}/a.usd", origin.endpoint())),
        options: ReadOptions::default(),
    });
    ovstorage_plugin::ext::insert_resolved_oauth_credential(
        &mut request.extensions,
        &ovstorage_plugin::ext::ResolvedOAuthCredentialRef {
            backend_kind: "http".into(),
            keyring_handle: "access_token".into(),
        },
    )
    .unwrap();
    assert_eq!(read_request(&layer, request).await.unwrap(), b"payload");
    assert!(
        !origin.requests()[0]
            .to_ascii_lowercase()
            .contains("\nauthorization:")
    );
}

/// `anonymous_fallback_mints_per_minute` bounds how many origins a caller can
/// make the layer build a client for; a resident origin keeps answering.
#[tokio::test]
async fn the_mint_budget_bounds_new_origins() {
    let first = object_server("one");
    let second = object_server("two");
    let mut config = granted(&["http"]);
    config.insert(
        "anonymous_fallback_mints_per_minute".into(),
        ConfigValue::Int(1),
    );
    let layer = create_layer(config).await.unwrap();
    assert_eq!(
        read(&layer, url(&format!("{}/a", first.endpoint())))
            .await
            .unwrap(),
        b"one"
    );
    let error = read(&layer, url(&format!("{}/a", second.endpoint())))
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::ResourceExhausted);
    assert_eq!(second.hits(), 0);
    assert_eq!(
        read(&layer, url(&format!("{}/b", first.endpoint())))
            .await
            .unwrap(),
        b"one"
    );
}

/// The grant names only schemes this kind serves, and the tunables are
/// validated whether or not a scheme is granted.
#[tokio::test]
async fn a_bad_grant_or_tunable_is_refused_at_create_backend() {
    let error = create_layer_error(granted(&["https", "s3"])).await;
    assert_eq!(error.code(), ErrorCode::InvalidArgument);
    assert!(
        error.message().contains("names scheme `s3`")
            && error.message().contains("it serves http, https"),
        "{}",
        error.message()
    );

    let error = create_layer_error(LayerConfig::from([(
        FALLBACK_KEY.to_string(),
        ConfigValue::String("https".into()),
    )]))
    .await;
    assert_eq!(
        error.message(),
        "`anonymous_fallback` must be a TOML array of scheme strings"
    );

    let error = create_layer_error(LayerConfig::from([(
        "anonymous_fallback_max_backends".to_string(),
        ConfigValue::Int(0),
    )]))
    .await;
    assert_eq!(error.code(), ErrorCode::InvalidArgument);
    assert!(
        error.message().contains("anonymous_fallback_max_backends"),
        "{}",
        error.message()
    );

    let error = create_layer_error(LayerConfig::from([(
        "anonymous_fallback_endpoint".to_string(),
        ConfigValue::String("https://example.invalid".into()),
    )]))
    .await;
    assert!(
        error
            .message()
            .contains("`anonymous_fallback_endpoint` on layer `http`"),
        "{}",
        error.message()
    );
}

/// Fallback keys belong to the layer table; on a connection request they are
/// refused with guidance and nothing is registered.
#[tokio::test]
async fn a_connection_request_carrying_a_fallback_key_is_refused() {
    let origin = object_server("payload");
    let layer = create_layer(LayerConfig::new()).await.unwrap();
    for key in [FALLBACK_KEY, "anonymous_fallback_max_backends"] {
        let mut request = connection(&format!("{}/", origin.endpoint()), &[]);
        request
            .connection
            .config
            .insert(key.into(), fallback_grant(&["http"]));
        let expected = format!(
            "`{key}` is a layer key, not connection config; set it on [ovstorage.layers.http]"
        );
        let error = layer
            .add_connection(Request::new(request.clone()), None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        assert_eq!(error.message(), expected);
        let error = layer.probe(Request::new(request), None).await.unwrap_err();
        assert_eq!(error.message(), expected);
    }
    let (connections, _) = layer
        .list_connections(&Extensions::new(), None)
        .await
        .unwrap();
    assert!(connections.connections.is_empty());
}

/// The stack's product identity reaches a fallback fetch as it reaches a
/// configured connection's: leading the `User-Agent`.
#[tokio::test]
async fn a_fallback_fetch_carries_the_product_token() {
    let origin = object_server("payload");
    let mut config = granted(&["http"]);
    config.insert(
        ovstorage_plugin::product_identity::PRODUCT_NAME_KEY.into(),
        ConfigValue::String("Kit".into()),
    );
    config.insert(
        ovstorage_plugin::product_identity::PRODUCT_VERSION_KEY.into(),
        ConfigValue::String("111.0".into()),
    );
    let layer = create_layer(config).await.unwrap();
    read(&layer, url(&format!("{}/a.usd", origin.endpoint())))
        .await
        .unwrap();
    assert!(
        origin.requests()[0]
            .to_ascii_lowercase()
            .contains("\nuser-agent: kit/111.0"),
        "{}",
        origin.requests()[0]
    );
}

/// An `https` fallback is served through a content cache configured on the
/// layer, as a configured connection's reads are: both the stat and the read
/// succeed, the cache receives the origin in its cleartext absolute form, and
/// the origin itself is never dialed directly.
#[tokio::test]
async fn an_https_fallback_is_served_through_the_layers_content_cache() {
    let cache = object_server("cached");
    let (origin, first_bytes) = spawn_tls_origin_stub();
    let mut config = granted(&["https"]);
    config.insert(
        ovstorage_plugin::content_cache::URL_KEY.into(),
        ConfigValue::String(cache.endpoint().into()),
    );
    let layer = create_layer(config).await.unwrap();
    let address = url(&format!("{origin}a.usd"));
    stat(&layer, address.clone()).await.unwrap();
    assert_eq!(read(&layer, address.clone()).await.unwrap(), b"cached");
    let authority = address.authority().to_string();
    let requests = cache.requests();
    assert_eq!(requests.len(), 2, "{requests:?}");
    for raw in &requests {
        assert!(
            raw.contains(&format!(" http://{authority}/a.usd ")),
            "the cache carried the fetch: {raw}"
        );
    }
    assert!(
        first_bytes.lock().unwrap().is_empty(),
        "the origin was reached through the cache, not dialed"
    );
}

/// Every slot the read-only tier refuses, driven against `address` (and
/// `other` as the second end of a copy or rename), each paired with its name.
async fn every_mutation(
    layer: &LayerHandle,
    address: &Url,
    other: &Url,
) -> Vec<(&'static str, Error)> {
    let write = || WriteRequest {
        address: address.clone(),
        body: Body::Bytes(b"body".to_vec()),
        options: Default::default(),
    };
    let mut refusals = Vec::new();
    let mut record = |slot: &'static str, result: Result<(), Error>| match result {
        Err(error) => refusals.push((slot, error)),
        Ok(()) => panic!("{slot} on a fallback-served address must be refused"),
    };
    record(
        "write",
        layer.write(Request::new(write()), None).await.map(|_| ()),
    );
    record(
        "write_stream",
        layer
            .write_stream(Request::new(write()), None)
            .await
            .map(|_| ()),
    );
    record(
        "write_redirect",
        layer
            .write_redirect(Request::new(write()), None)
            .await
            .map(|_| ()),
    );
    record(
        "continue_write",
        layer
            .continue_write(
                Request::new(ContinueWriteRequest {
                    address: address.clone(),
                    redirects: WriteRedirectBatch {
                        continuation: Vec::new(),
                        redirects: Vec::new(),
                    },
                    results: RedirectResultBatch {
                        results: Vec::new(),
                    },
                }),
                None,
            )
            .await
            .map(|_| ()),
    );
    record(
        "delete",
        layer
            .delete(
                Request::new(DeleteRequest {
                    address: address.clone(),
                    options: Default::default(),
                }),
                None,
            )
            .await,
    );
    record(
        "copy",
        layer
            .copy(
                Request::new(CopyRequest {
                    source: address.clone(),
                    destination: other.clone(),
                    options: Default::default(),
                }),
                None,
            )
            .await
            .map(|_| ()),
    );
    record(
        "rename",
        layer
            .rename(
                Request::new(RenameRequest {
                    source: other.clone(),
                    destination: address.clone(),
                    options: Default::default(),
                }),
                None,
            )
            .await,
    );
    record(
        "update_metadata",
        layer
            .update_metadata(
                Request::new(UpdateMetadataRequest {
                    address: address.clone(),
                    options: Default::default(),
                }),
                None,
            )
            .await
            .map(|_| ()),
    );
    record(
        "watch_directory",
        layer
            .watch_directory(
                Request::new(WatchDirectoryRequest {
                    prefix: address.clone(),
                    options: Default::default(),
                }),
                None,
            )
            .await
            .map(|_| ()),
    );
    record(
        "create_directory",
        layer
            .create_directory(
                Request::new(CreateDirectoryRequest {
                    address: address.clone(),
                    options: Default::default(),
                }),
                None,
            )
            .await
            .map(|_| ()),
    );
    record(
        "delete_directory",
        layer
            .delete_directory(
                Request::new(DeleteDirectoryRequest {
                    address: address.clone(),
                    options: Default::default(),
                }),
                None,
            )
            .await,
    );
    refusals
}

/// The tier is read-only: every mutating slot and `watch_directory` on a
/// fallback-served address answers `Unsupported` with a next action naming
/// the origin a connection would be added for, and nothing reaches the
/// origin. A copy or rename names the fallback-served end even when the
/// other end is a configured connection; an address only a connection serves
/// keeps the plain refusal; and a metadata host is refused as such.
#[tokio::test]
async fn every_mutation_and_watch_on_a_fallback_address_is_refused_naming_its_origin() {
    let origin = object_server("payload");
    let layer = create_layer(granted(&["http"])).await.unwrap();
    layer
        .add_connection(
            Request::new(connection(
                &format!("{}/configured/", origin.endpoint()),
                &[],
            )),
            None,
        )
        .await
        .unwrap();
    let served = url(&format!("{}/public/a.usd", origin.endpoint()));
    let configured = url(&format!("{}/configured/b.usd", origin.endpoint()));

    let refusals = every_mutation(&layer, &served, &configured).await;
    assert_eq!(refusals.len(), 11);
    for (slot, error) in refusals {
        assert_eq!(error.code(), ErrorCode::Unsupported, "{slot}");
        assert_eq!(
            error.message(),
            "this address is reached through the anonymous http:// fallback, which is read-only",
            "{slot}"
        );
        assert_eq!(
            error.next_action(),
            Some(
                format!(
                    "add a connection for {}/ with credentials to modify it",
                    origin.endpoint()
                )
                .as_str()
            ),
            "{slot}"
        );
    }

    // Only a connection serves this pair, so the plain refusal stands.
    let error = layer
        .delete(
            Request::new(DeleteRequest {
                address: configured.clone(),
                options: Default::default(),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Unsupported);
    assert_eq!(error.message(), "layer does not support delete");
    assert_eq!(error.next_action(), None);

    // A literal metadata host is refused as one, by mutations too.
    let metadata = url("http://169.254.169.254/latest/meta-data/");
    for (slot, error) in every_mutation(&layer, &metadata, &metadata).await {
        assert_eq!(error.code(), ErrorCode::PermissionDenied, "{slot}");
    }
    assert_eq!(origin.hits(), 0, "no refusal reached the origin");
}

/// `anonymous_fallback_max_backends` bounds the resident set. With a bound of
/// one and a budget of two mints, touching a second origin evicts the first,
/// which then needs a third mint the budget refuses, while the resident
/// second origin is still served.
#[tokio::test]
async fn the_resident_bound_evicts_the_least_recently_used_origin() {
    let first = object_server("one");
    let second = object_server("two");
    let mut config = granted(&["http"]);
    config.insert(
        "anonymous_fallback_max_backends".into(),
        ConfigValue::Int(1),
    );
    config.insert(
        "anonymous_fallback_mints_per_minute".into(),
        ConfigValue::Int(2),
    );
    let layer = create_layer(config).await.unwrap();
    let at = |server: &ScriptedHttpServer| url(&format!("{}/a.usd", server.endpoint()));
    assert_eq!(read(&layer, at(&first)).await.unwrap(), b"one");
    assert_eq!(read(&layer, at(&second)).await.unwrap(), b"two");
    let error = read(&layer, at(&first)).await.unwrap_err();
    assert_eq!(
        error.code(),
        ErrorCode::ResourceExhausted,
        "the first origin was evicted, so serving it again needs a new mint"
    );
    assert_eq!(read(&layer, at(&second)).await.unwrap(), b"two");
    assert_eq!(first.hits(), 1);
}

/// A connection added after the fallback has already served an origin takes
/// that origin's addresses over from then on: the next read carries the
/// connection's configuration.
#[tokio::test]
async fn a_connection_added_after_the_fallback_served_its_origin_wins() {
    let origin = object_server("payload");
    let layer = create_layer(granted(&["http"])).await.unwrap();
    let address = url(&format!("{}/scenes/a.usd", origin.endpoint()));
    read(&layer, address.clone()).await.unwrap();
    layer
        .add_connection(
            Request::new(connection(
                &format!("{}/", origin.endpoint()),
                &[("default_headers", "X-Configured=yes")],
            )),
            None,
        )
        .await
        .unwrap();
    read(&layer, address).await.unwrap();
    let requests = origin.requests();
    assert_eq!(requests.len(), 2);
    assert!(
        !requests[0].to_ascii_lowercase().contains("x-configured"),
        "{}",
        requests[0]
    );
    assert!(
        requests[1]
            .to_ascii_lowercase()
            .contains("x-configured: yes"),
        "the connection serves the origin once it exists: {}",
        requests[1]
    );
}

/// The reverse of `only_a_granted_scheme_takes_the_fallback`: an `http`-only
/// grant leaves `https` unrouted.
#[tokio::test]
async fn an_http_grant_leaves_https_unrouted() {
    let (origin, first_bytes) = spawn_tls_origin_stub();
    let layer = create_layer(granted(&["http"])).await.unwrap();
    let error = read(&layer, url(&format!("{origin}a.usd")))
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::NoRoute);
    assert!(first_bytes.lock().unwrap().is_empty(), "nothing was dialed");
}

/// An `https`-only grant serves `https` addresses: both a stat and a read
/// open a TLS handshake (first byte `0x16`) to the origin the address names.
/// The stub answers no TLS — the minted client trusts only the public web
/// PKI roots and no loopback certificate is in them — so the operations end
/// in a transport error, never `NoRoute`.
#[tokio::test]
async fn an_https_grant_reaches_the_https_origin_over_tls() {
    let (origin, first_bytes) = spawn_tls_origin_stub();
    let layer = create_layer(granted(&["https"])).await.unwrap();
    let address = url(&format!("{origin}a.usd"));
    let stat_error = stat(&layer, address.clone()).await.unwrap_err();
    assert_ne!(stat_error.code(), ErrorCode::NoRoute, "{stat_error:?}");
    let read_error = read(&layer, address).await.unwrap_err();
    assert_ne!(read_error.code(), ErrorCode::NoRoute, "{read_error:?}");
    let first_bytes = first_bytes.lock().unwrap().clone();
    assert!(
        first_bytes.len() >= 2 && first_bytes.iter().all(|byte| *byte == 0x16),
        "stat and read each opened a TLS handshake to the origin: {first_bytes:?}"
    );
}

/// A loopback stand-in for an `https://` origin, returned as its root URL.
/// It records the first byte of every connection it accepts — `0x16` opens
/// a TLS handshake — and closes the connection unanswered.
fn spawn_tls_origin_stub() -> (String, Arc<Mutex<Vec<u8>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let root = format!("https://{}/", listener.local_addr().unwrap());
    let first_bytes = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&first_bytes);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut first = [0_u8; 1];
            if stream.read_exact(&mut first).is_ok() {
                recorded.lock().unwrap().push(first[0]);
            }
        }
    });
    (root, first_bytes)
}

/// Set in the child process the ambient-credential test re-runs itself in,
/// carrying the origin the child reads from.
const AMBIENT_CREDENTIALS_CHILD: &str = "OVSTORAGE_HTTP_FALLBACK_AMBIENT_CREDENTIALS_ORIGIN";

/// Ambient credentials never reach a fallback fetch: with the AWS, Google
/// and Azure credential variables set in the process, the origin still
/// receives no `Authorization` header, no `X-Amz-*` or `X-Ms-*` header and no
/// credential in the query. The variables are set only in a child process
/// so no other test shares them.
#[test]
fn ambient_credentials_never_reach_a_fallback_fetch() {
    if let Some(origin) = std::env::var_os(AMBIENT_CREDENTIALS_CHILD) {
        let origin = origin.into_string().unwrap();
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let layer = create_layer(granted(&["http"])).await.unwrap();
                let address = url(&format!("{origin}/a.usd"));
                stat(&layer, address.clone()).await.unwrap();
                assert_eq!(read(&layer, address).await.unwrap(), b"payload");
            });
        return;
    }

    let origin = object_server("payload");
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "ambient_credentials_never_reach_a_fallback_fetch",
            "--exact",
            "--nocapture",
        ])
        .env(AMBIENT_CREDENTIALS_CHILD, origin.endpoint())
        .env("AWS_ACCESS_KEY_ID", "AKIAAMBIENTEXAMPLE")
        .env("AWS_SECRET_ACCESS_KEY", "ambient-secret")
        .env("AWS_SESSION_TOKEN", "ambient-session")
        .env(
            "GOOGLE_APPLICATION_CREDENTIALS",
            "/nonexistent/ambient.json",
        )
        .env("AZURE_STORAGE_KEY", "ambient-azure-key")
        .env("AZURE_STORAGE_SAS_TOKEN", "sig=ambient")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let requests = origin.requests();
    assert_eq!(requests.len(), 2);
    for raw in requests {
        let lowered = raw.to_ascii_lowercase();
        let first_line = lowered.lines().next().unwrap_or_default().to_string();
        assert!(!lowered.contains("\nauthorization:"), "{raw}");
        assert!(!lowered.contains("\nx-amz-"), "{raw}");
        assert!(!lowered.contains("\nx-ms-"), "{raw}");
        assert!(!first_line.contains('?'), "no query was added: {raw}");
        assert!(!lowered.contains("ambient"), "{raw}");
    }
}
