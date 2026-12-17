// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Hermetic coverage for GCS content-cache routing: the wire shape of each
//! request class, and the cache-routing contract against the nginx-like store.

use crate::support;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use ovstorage_plugin::connection::promotion::OperationEvidence;
use ovstorage_plugin::content_cache::header_name_survives_proxy;
use ovstorage_plugin::{
    AccessOps, BackendFactory, BackendId, BodyStream, ByteRange, CancellationToken, ConfigValue,
    ConnectionAuthState, ConnectionRequest, DeleteOptions, ErrorCode, LayerConfig,
    LayerConnectionRequest, LayerHandle, ListOptions, ObjectInfo, ReadOptions, ReadRequest,
    ReadResult, Request, ResolvedTarget, SecretBundle, SecretBytes, SecretValue, StatOptions,
    WatchDirectoryOptions, WrapperFactory, WriteOptions, address,
};
use ovstorage_plugin_gcs::{GcsBackend, GcsLayerFactory};
use ovstorage_plugin_http::RedirectFollowerWrapperFactory;
use ovstorage_plugin_test::UpstreamCacheStatus::Bypass;
use ovstorage_plugin_test::{
    CannedHttpResponse, ProxyMode, RefusingProxy, ScriptedForwardProxy, ScriptedHttpServer,
    request_has_header, request_header_names, request_target,
};
use ovstorage_test_log::ThreadLogs;
use support::GatedPubsubFixture;

const BUCKET: &str = "assets";
const OBJECT: &str = "models/scene.usd";
const OBJECT_BODY: &str = r#"{
  "bucket": "assets",
  "name": "models/scene.usd",
  "size": "9",
  "etag": "object-etag",
  "generation": "42",
  "updated": "2026-01-02T03:04:05.000Z"
}"#;
const TOKEN_BODY: &str =
    r#"{"access_token":"bearer-survives","token_type":"Bearer","expires_in":3600}"#;
const SYNTHETIC_PEM: &str = include_str!("../synthetic_rsa_pkcs8.pem");

fn configured_backend(
    endpoint: &str,
    proxy_endpoint: &str,
    credentials: SecretBundle,
    extra_config: &[(&str, ConfigValue)],
) -> GcsBackend {
    configured_backend_with_tls_verify(endpoint, proxy_endpoint, true, credentials, extra_config)
}

fn configured_backend_with_tls_verify(
    endpoint: &str,
    proxy_endpoint: &str,
    tls_verify: bool,
    credentials: SecretBundle,
    extra_config: &[(&str, ConfigValue)],
) -> GcsBackend {
    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String(BUCKET.into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint.into()));
    config.insert(
        ovstorage_plugin::content_cache::URL_KEY.into(),
        ConfigValue::String(proxy_endpoint.into()),
    );
    config.insert(
        ovstorage_plugin::content_cache::TLS_VERIFY_KEY.into(),
        ConfigValue::Bool(tls_verify),
    );
    for (key, value) in extra_config {
        config.insert((*key).into(), value.clone());
    }
    let config =
        ovstorage_plugin_gcs::__test_only_parse_config(&config).expect("GCS config parses");
    ovstorage_plugin_gcs::__test_only_backend(config, credentials).expect("GCS backend builds")
}

fn target(key: &str) -> ResolvedTarget {
    ResolvedTarget {
        backend_id: BackendId(format!("gcs:gs://{BUCKET}/")),
        resolved_address: address::parse(&format!("gs://{BUCKET}/{key}"))
            .expect("GCS address parses"),
    }
}

fn spawn_mock_token_endpoint() -> ScriptedHttpServer {
    ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", TOKEN_BODY))
}

fn user_bundle(token_endpoint: &str) -> SecretBundle {
    credentials_bundle(serde_json::json!({
        "type": "authorized_user",
        "client_id": "synthetic-client",
        "client_secret": "synthetic-secret",
        "refresh_token": "synthetic-refresh",
        "token_uri": format!("{token_endpoint}/token"),
    }))
}

fn service_account_bundle(token_endpoint: &str) -> SecretBundle {
    credentials_bundle(serde_json::json!({
        "type": "service_account",
        "client_email": "tester@example.iam.gserviceaccount.com",
        "private_key": SYNTHETIC_PEM,
        "token_uri": format!("{token_endpoint}/token"),
        "private_key_id": "kid-1",
    }))
}

fn credentials_bundle(json: serde_json::Value) -> SecretBundle {
    let mut bundle = SecretBundle::default();
    bundle.fields.insert(
        "service_account_key".into(),
        SecretValue::Bytes(SecretBytes(json.to_string().into_bytes())),
    );
    bundle
}

fn has_header(raw: &str, name: &str) -> bool {
    request_header_names(raw)
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(name))
}

/// The `https` form of a fixture's loopback endpoint. Only an `https` origin
/// takes the cache route (`RequestClass::route_to`), and a relay delivers to
/// its own upstream whatever authority a request names, so a backend
/// configured with this reaches the fixture through the cache. Flipped back
/// for the proxy hop, the URL is the fixture's endpoint again.
fn https_form(endpoint: &str) -> String {
    endpoint.replacen("http://", "https://", 1)
}

/// A logical `https` origin no request reaches directly: its port accepts each
/// connection and closes it unread, so a request sent direct fails at once and
/// [`RefusingProxy::accepts`] counts it, while a cache-routed one reaches the
/// fixture origin through the relay. No test origin is one the plugin's direct
/// client would trust, so a test that sends some requests through the cache
/// and some direct sees the direct ones only here.
fn direct_sink() -> RefusingProxy {
    ScriptedForwardProxy::spawn_refusing()
}

#[tokio::test]
async fn anonymous_stat_is_absolute_form_metadata_with_strict_headers() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", OBJECT_BODY));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    })
    .strip_unsafe_header_names(true);
    let backend = configured_backend(
        &https_form(origin.endpoint()),
        proxy.endpoint(),
        SecretBundle::default(),
        &[],
    );

    backend
        .stat(target(OBJECT), StatOptions::default(), None)
        .await
        .expect("anonymous metadata request succeeds through the proxy");

    let proxied = proxy.requests();
    assert_eq!(proxied.len(), 1, "one metadata request reaches the proxy");
    let request = &proxied[0];
    let request_target = request_target(request).expect("request has a target");
    assert!(
        request_target.starts_with(&format!(
            "{}/storage/v1/b/{BUCKET}/o/models%2Fscene.usd?",
            origin.endpoint()
        )),
        "the proxy receives a cleartext absolute-form target: {request_target}"
    );
    assert!(request_has_header(
        request,
        "Cache-Control",
        "no-cache, no-store"
    ));
    assert!(!has_header(request, "Authorization"));
    assert!(
        request_header_names(request)
            .iter()
            .all(|name| header_name_survives_proxy(name)),
        "metadata request contains a proxy-unsafe header name: {request}"
    );
    assert_eq!(
        origin.hits(),
        1,
        "strict filtering still permits the request"
    );
}

#[tokio::test]
async fn absolute_https_redirect_is_rewritten_and_reenters_the_cache() {
    let logical_origin = "https://storage.example.invalid";
    let token = spawn_mock_token_endpoint();
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(
            CannedHttpResponse::new("302 Found", "")
                .with_header("Location", "https://download.example.invalid/redirected"),
        ),
        Some(CannedHttpResponse::json("200 OK", OBJECT_BODY)),
    ]);
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    });
    let backend = configured_backend(
        logical_origin,
        proxy.endpoint(),
        user_bundle(token.endpoint()),
        &[],
    );

    backend
        .stat(target(OBJECT), StatOptions::default(), None)
        .await
        .expect("the redirected GCS metadata response is accepted");

    let proxied = proxy.requests();
    assert_eq!(proxied.len(), 2, "both redirect hops reach the cache");
    assert!(proxied.iter().all(|request| {
        request_target(request).is_some_and(|target| target.starts_with("http://"))
    }));
    assert_eq!(
        request_target(&proxied[1]),
        Some("http://download.example.invalid/redirected")
    );
    assert!(request_has_header(
        &proxied[0],
        "Authorization",
        "Bearer bearer-survives"
    ));
    assert!(
        !has_header(&proxied[1], "Authorization"),
        "cross-origin redirect drops the OAuth bearer"
    );
    assert!(request_has_header(
        &proxied[1],
        "Cache-Control",
        "no-cache, no-store"
    ));
    assert_eq!(origin.hits(), 2, "the proxy relays both requests");
    assert_eq!(token.hits(), 1, "the token exchange stays direct");
}

#[tokio::test]
async fn tls_verify_toggle_is_scoped_to_the_https_proxy_hop() {
    let permissive_proxy = ScriptedForwardProxy::spawn_https(ProxyMode::Canned(
        CannedHttpResponse::json("200 OK", OBJECT_BODY),
    ));
    let backend = configured_backend_with_tls_verify(
        permissive_proxy.endpoint(),
        permissive_proxy.endpoint(),
        false,
        SecretBundle::default(),
        &[],
    );

    backend
        .stat(target(OBJECT), StatOptions::default(), None)
        .await
        .expect("disabled proxy-hop verification accepts the fixture certificate");
    assert_eq!(
        permissive_proxy.hits(),
        1,
        "the cache client completes one request"
    );

    let direct_error = backend
        .write(
            target(OBJECT),
            b"usd-bytes".to_vec(),
            WriteOptions::default(),
            None,
        )
        .await
        .expect_err("the direct control client still verifies origin certificates");
    assert_eq!(direct_error.code(), ErrorCode::Transient);
    assert_eq!(
        permissive_proxy.hits(),
        1,
        "the rejected direct TLS handshake emits no HTTP request"
    );

    let strict_proxy = ScriptedForwardProxy::spawn_https(ProxyMode::Canned(
        CannedHttpResponse::json("200 OK", OBJECT_BODY),
    ));
    let strict_backend = configured_backend(
        "https://storage.example.invalid",
        strict_proxy.endpoint(),
        SecretBundle::default(),
        &[],
    );
    let strict_error = strict_backend
        .stat(target(OBJECT), StatOptions::default(), None)
        .await
        .expect_err("default proxy-hop verification rejects the fixture certificate");
    assert_eq!(strict_error.code(), ErrorCode::Transient);
    assert_eq!(
        strict_proxy.hits(),
        0,
        "verification fails before an HTTP request reaches the proxy"
    );
}

/// A keyless credential's read sends its metadata through the cache with the
/// bearer attached, `no-store` by class. Its media download goes straight to
/// the origin: the grant travels in `Authorization`, which the cache key
/// leaves out, so no cache could ever store the body, and routing it through
/// one would only hand the bearer to the proxy hop. The download is seen
/// where it lands, on the [`direct_sink`] the logical origin names, so the
/// read itself fails; the fixtures that answer a direct download are the
/// plain-http generation tests below.
#[tokio::test]
async fn bearer_read_routes_metadata_through_the_cache_and_media_direct() {
    let token = spawn_mock_token_endpoint();
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", OBJECT_BODY));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    });
    let direct = direct_sink();
    let backend = configured_backend(
        &direct.https_endpoint(),
        proxy.endpoint(),
        user_bundle(token.endpoint()),
        &[],
    );

    let error = backend
        .read(target(OBJECT), ReadOptions::default(), None)
        .await
        .expect_err("the media download goes direct, where nothing answers");
    assert_eq!(error.code(), ErrorCode::Transient);

    assert_eq!(token.hits(), 1, "the token exchange stays direct");
    let proxied = proxy.requests();
    assert_eq!(proxied.len(), 1, "only the metadata reaches the proxy");
    let metadata = &proxied[0];
    assert!(
        request_target(metadata).is_some_and(
            |target| target.starts_with(direct.endpoint()) && !target.contains("alt=media")
        ),
        "the metadata request arrives in absolute form: {metadata}"
    );
    assert!(
        request_has_header(metadata, "Authorization", "Bearer bearer-survives"),
        "the bearer survives proxy routing: {metadata}"
    );
    assert!(request_has_header(
        metadata,
        "Cache-Control",
        "no-cache, no-store"
    ));
    assert_eq!(origin.hits(), 1, "the relay delivered only the metadata");
    assert_eq!(
        direct.accepts(),
        1,
        "the media download went straight to the origin"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_account_token_and_pubsub_bypass_cache_and_read_stays_presigned_https() {
    let token = spawn_mock_token_endpoint();
    let pubsub = GatedPubsubFixture::new(Vec::new());
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
        "500 Internal Server Error",
        "control-plane traffic must not arrive here",
    )));
    let backend = configured_backend(
        "https://storage.googleapis.com",
        proxy.endpoint(),
        service_account_bundle(token.endpoint()),
        &[
            (
                "pubsub_endpoint",
                ConfigValue::String(pubsub.endpoint().into()),
            ),
            (
                "pubsub_subscription",
                ConfigValue::String("projects/p/subscriptions/assets".into()),
            ),
            ("pubsub_pull_max", ConfigValue::Int(1)),
        ],
    );
    let cancel = CancellationToken::new();
    let stream = backend
        .watch_directory(
            target("models/"),
            WatchDirectoryOptions {
                poll_interval: Duration::from_millis(20),
                ..WatchDirectoryOptions::default()
            },
            Some(cancel.clone()),
        )
        .await
        .expect("Pub/Sub watch starts on the direct client");
    assert!(
        pubsub.wait_for_pullers(1, Duration::from_secs(5)),
        "the direct Pub/Sub client reaches the pull endpoint"
    );
    assert_eq!(token.hits(), 1, "the service-account exchange stays direct");
    assert_eq!(proxy.hits(), 0, "token and Pub/Sub calls bypass the cache");

    let result = backend
        .read(target(OBJECT), ReadOptions::default(), None)
        .await
        .expect("service-account read mints a redirect without transport");
    let ReadResult::Redirect(redirect) = result else {
        panic!("service-account read must return a signed redirect");
    };
    assert!(
        redirect.request.url.starts_with(&format!(
            "https://storage.googleapis.com/{BUCKET}/{OBJECT}?"
        )),
        "presigning keeps the origin HTTPS scheme: {}",
        redirect.request.url
    );
    let signed = reqwest::Url::parse(&redirect.request.url).expect("signed redirect is a URL");
    assert!(
        signed
            .query_pairs()
            .any(|(key, value)| key == "X-Goog-Signature" && !value.is_empty()),
        "signed redirect carries X-Goog-Signature: {}",
        redirect.request.url
    );
    assert_eq!(proxy.hits(), 0, "presigning performs no proxy request");

    cancel.cancel();
    drop(stream);
}

/// With a content cache configured, every service-account read of one object
/// within a 300 s epoch mints the identical V4 URL: `X-Goog-Date` is the epoch
/// start and `X-Goog-Expires` spans two epochs, so a cache keyed on the
/// request URI can serve repeat reads.
#[tokio::test]
async fn signed_reads_are_epoch_aligned_when_a_cache_is_configured() {
    const EPOCH_SECS: u64 = 300;
    let token = spawn_mock_token_endpoint();
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
        "500 Internal Server Error",
        "signing must not transmit",
    )));
    let backend = configured_backend(
        "https://storage.googleapis.com",
        proxy.endpoint(),
        service_account_bundle(token.endpoint()),
        &[],
    );

    let epoch_before = unix_now_secs() / EPOCH_SECS;
    let first = signed_read(&backend).await;
    let second = signed_read(&backend).await;
    let epoch_after = unix_now_secs() / EPOCH_SECS;

    let url = reqwest::Url::parse(&first.request.url).expect("signed redirect is a URL");
    let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(
        query.get("X-Goog-Expires").map(String::as_str),
        Some("600"),
        "the cached signature is valid for two epochs: {url}"
    );
    let signed_at = query
        .get("X-Goog-Date")
        .expect("signed URL carries X-Goog-Date");
    let signed_secs = goog_date_to_unix_secs(signed_at);
    assert_eq!(
        signed_secs % EPOCH_SECS,
        0,
        "X-Goog-Date is the start of the 300 s epoch: {signed_at}"
    );
    assert_eq!(
        first.expires_at,
        std::time::UNIX_EPOCH + Duration::from_secs(signed_secs + 600),
        "the redirect expiry is the end of the aligned window"
    );
    if epoch_before == epoch_after {
        assert_eq!(
            first.request.url, second.request.url,
            "two reads inside one epoch mint the identical URL"
        );
    }
    assert_eq!(proxy.hits(), 0, "signing performs no proxy request");
}

async fn signed_read(backend: &GcsBackend) -> ovstorage_plugin::ReadRedirect {
    match backend
        .read(target(OBJECT), ReadOptions::default(), None)
        .await
        .expect("service-account read mints a redirect without transport")
    {
        ReadResult::Redirect(redirect) => redirect,
        other => panic!("service-account read must return a signed redirect, got {other:?}"),
    }
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock is after the Unix epoch")
        .as_secs()
}

/// Decode V4's `YYYYMMDDTHHMMSSZ` timestamp.
fn goog_date_to_unix_secs(value: &str) -> u64 {
    use time::PrimitiveDateTime;
    use time::macros::format_description;
    PrimitiveDateTime::parse(
        value,
        format_description!("[year][month][day]T[hour][minute][second]Z"),
    )
    .unwrap_or_else(|err| panic!("X-Goog-Date {value:?} is not a V4 timestamp: {err}"))
    .assume_utc()
    .unix_timestamp()
    .try_into()
    .expect("X-Goog-Date is after the Unix epoch")
}

#[tokio::test]
async fn multipart_write_reaches_origin_directly() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", OBJECT_BODY));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
        "500 Internal Server Error",
        "writes must not arrive here",
    )));
    let backend = configured_backend(
        origin.endpoint(),
        proxy.endpoint(),
        SecretBundle::default(),
        &[],
    );

    backend
        .write(
            target(OBJECT),
            b"usd-bytes".to_vec(),
            WriteOptions::default(),
            None,
        )
        .await
        .expect("direct multipart write succeeds");

    assert_eq!(proxy.hits(), 0, "the write bypasses the content cache");
    let direct = origin.requests();
    assert_eq!(direct.len(), 1, "the origin receives one direct write");
    let request_target = request_target(&direct[0]).expect("write has a request target");
    assert!(
        direct[0].starts_with("POST ")
            && request_target.starts_with(&format!(
                "/upload/storage/v1/b/{BUCKET}/o?uploadType=multipart"
            )),
        "the origin receives the multipart upload POST: {}",
        direct[0]
    );
    assert!(!has_header(&direct[0], "Cache-Control"));
}

#[tokio::test]
async fn unavailable_proxy_is_transient_without_origin_fallback() {
    let origin = direct_sink();
    let down_proxy = ScriptedForwardProxy::spawn_down();
    let backend = configured_backend(
        &origin.https_endpoint(),
        &down_proxy,
        SecretBundle::default(),
        &[],
    );

    let error = backend
        .stat(target(OBJECT), StatOptions::default(), None)
        .await
        .expect_err("an unavailable configured cache fails the metadata request");
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(origin.accepts(), 0, "the client never falls back to origin");
}

/// A cache fetches what it is sent with a scheme of its own choosing, and a
/// plain-`http` origin looks the same on the proxy hop as a rewritten `https`
/// one, so no cache can reach it reliably. An `http://` endpoint (an
/// emulator, say) therefore never meets the cache: here the cache is down and
/// the stat, the listing and the read all succeed, straight from the origin.
#[tokio::test]
async fn a_plain_http_endpoint_goes_direct_while_a_cache_is_configured() {
    let token = spawn_mock_token_endpoint();
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::json("200 OK", OBJECT_BODY)),
        Some(CannedHttpResponse::json("200 OK", LISTING_BODY)),
        Some(CannedHttpResponse::json("200 OK", OBJECT_BODY)),
        Some(CannedHttpResponse::new("200 OK", "usd-bytes")),
    ]);
    let down_proxy = ScriptedForwardProxy::spawn_down();
    let backend = configured_backend(
        origin.endpoint(),
        &down_proxy,
        user_bundle(token.endpoint()),
        &[],
    );

    backend
        .stat(target(OBJECT), StatOptions::default(), None)
        .await
        .expect("a plain-http stat goes direct");
    let listed = backend
        .list(target("models/"), ListOptions::default(), None)
        .await
        .expect("a plain-http listing goes direct");
    assert_eq!(listed.len(), 1);
    let (bytes, _) = read_through_plugin(&backend, ReadOptions::default()).await;
    assert_eq!(bytes, b"usd-bytes");

    let received = origin.requests();
    assert_eq!(received.len(), 4, "the origin answers every request itself");
    for request in &received {
        assert!(
            request_target(request).is_some_and(|target| target.starts_with('/')),
            "a direct request is origin-form: {request}"
        );
        assert!(
            !has_header(request, "Cache-Control"),
            "a direct request carries no cache directive: {request}"
        );
    }
}

/// A resumable session is a write from its first request to its last: the
/// initiation POST and every chunk PUT go to the origin, and the session URL
/// the origin hands back is followed on the direct client too.
#[tokio::test]
async fn streaming_write_runs_the_whole_resumable_session_directly() {
    let session = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", OBJECT_BODY));
    let session_url = format!(
        "{}/upload/storage/v1/b/{BUCKET}/o?uploadType=resumable&upload_id=session-1",
        session.endpoint()
    );
    let origin = ScriptedHttpServer::spawn(
        CannedHttpResponse::json("200 OK", "").with_header("Location", session_url),
    );
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
        "500 Internal Server Error",
        "writes must not arrive here",
    )));
    let backend = configured_backend(
        origin.endpoint(),
        proxy.endpoint(),
        SecretBundle::default(),
        &[],
    );

    let chunks: Vec<ovstorage_plugin::Result<Vec<u8>>> = vec![Ok(b"usd-bytes".to_vec())];
    backend
        .write_stream(
            target(OBJECT),
            BodyStream::from_iter(chunks.into_iter()),
            WriteOptions::default(),
            None,
        )
        .await
        .expect("the streamed write completes against the origin");

    assert_eq!(
        proxy.hits(),
        0,
        "no part of the resumable session touches the cache"
    );
    let initiations = origin.requests();
    assert_eq!(initiations.len(), 1, "the origin receives one initiation");
    assert!(
        initiations[0].starts_with("POST ")
            && request_target(&initiations[0])
                .is_some_and(|target| target.contains("uploadType=resumable")),
        "the origin receives the resumable initiation POST: {}",
        initiations[0]
    );
    let uploads = session.requests();
    assert_eq!(uploads.len(), 1, "the session URL receives one chunk");
    assert!(
        uploads[0].starts_with("PUT "),
        "the chunk is a PUT on the session URL: {}",
        uploads[0]
    );
    assert!(request_has_header(
        &uploads[0],
        "Content-Range",
        "bytes 0-8/9"
    ));
    assert!(!has_header(&uploads[0], "Cache-Control"));
}

/// A pinned range read keeps its precondition and its range on the wire:
/// `ifGenerationMatch` rides in the media target and `Range` reaches the
/// origin, which enforces the generation. The endpoint is plain `http`, so the
/// metadata and the download both go to the origin directly.
#[tokio::test]
async fn pinned_range_read_carries_generation_and_range_to_the_origin() {
    let token = spawn_mock_token_endpoint();
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::json("200 OK", OBJECT_BODY)),
        Some(
            CannedHttpResponse::new("206 Partial Content", "usd-")
                .with_header("Content-Range", "bytes 0-3/9"),
        ),
    ]);
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    });
    let backend = configured_backend(
        origin.endpoint(),
        proxy.endpoint(),
        user_bundle(token.endpoint()),
        &[],
    );

    let result = backend
        .read(
            target(OBJECT),
            ReadOptions {
                if_match: Some("42".into()),
                range: Some(ByteRange {
                    start: 0,
                    end_inclusive: Some(3),
                }),
                ..ReadOptions::default()
            },
            None,
        )
        .await
        .expect("the pinned range read succeeds");
    let bytes = match result {
        ReadResult::Bytes { bytes, .. } => bytes,
        other => panic!("a range read on the authorized-user path buffers bytes, got {other:?}"),
    };
    assert_eq!(bytes, b"usd-");

    assert_eq!(
        proxy.hits(),
        0,
        "a plain-http origin never meets the cache: {:?}",
        proxy.requests()
    );
    let received = origin.requests();
    assert_eq!(received.len(), 2, "metadata then media reach the origin");
    let media = &received[1];
    assert_eq!(
        request_target(media),
        Some(media_path("42", Some("42")).as_str()),
        "the origin receives the pinned media request directly: {media}"
    );
    assert!(
        request_has_header(media, "Range", "bytes=0-3"),
        "the Range header reaches the origin fixture: {media}"
    );
}

/// A redirect that stays on the same host and port keeps the bearer on the
/// explicit cache-routed loop, exactly as reqwest's own policy would: only a
/// hop that changes authority strips it.
#[tokio::test]
async fn same_authority_redirect_keeps_the_bearer_through_the_cache() {
    let token = spawn_mock_token_endpoint();
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(
            CannedHttpResponse::new("302 Found", "")
                .with_header("Location", format!("/storage/v1/b/{BUCKET}/o/moved")),
        ),
        Some(CannedHttpResponse::json("200 OK", OBJECT_BODY)),
    ]);
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    });
    let backend = configured_backend(
        &https_form(origin.endpoint()),
        proxy.endpoint(),
        user_bundle(token.endpoint()),
        &[],
    );

    backend
        .stat(target(OBJECT), StatOptions::default(), None)
        .await
        .expect("the same-authority redirect is followed to the object");

    let proxied = proxy.requests();
    assert_eq!(proxied.len(), 2, "both hops go through the cache");
    let moved = format!("{}/storage/v1/b/{BUCKET}/o/moved", origin.endpoint());
    assert_eq!(
        request_target(&proxied[1]),
        Some(moved.as_str()),
        "the relative Location resolves against the logical origin"
    );
    for request in &proxied {
        assert!(
            request_has_header(request, "Authorization", "Bearer bearer-survives"),
            "a hop that keeps the authority keeps the bearer: {request}"
        );
    }
    assert_eq!(origin.hits(), 2, "the proxy relays both hops");
}

/// A cache HIT is a body the origin produced for some earlier request — keyed
/// without the bearer — so it proves nothing about this credential and must not
/// promote the connection; the same answer fetched from the origin does.
#[tokio::test]
async fn a_cache_hit_is_not_evidence_that_the_origin_accepted_the_credential() {
    let token = spawn_mock_token_endpoint();
    let origin = ScriptedHttpServer::spawn(
        CannedHttpResponse::json("200 OK", OBJECT_BODY).with_header("x-goog-generation", "42"),
    );

    let replaying = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    })
    .inject_header("X-Cache-Status", "HIT");
    let backend = configured_backend(
        &https_form(origin.endpoint()),
        replaying.endpoint(),
        user_bundle(token.endpoint()),
        &[],
    );
    let evidence = Arc::new(OperationEvidence::default());
    ovstorage_plugin_gcs::__test_only_with_operation_evidence(
        evidence.clone(),
        backend.stat(target(OBJECT), StatOptions::default(), None),
    )
    .await
    .expect("the replayed metadata response is still a good answer");
    assert_eq!(
        replaying.hits(),
        1,
        "the metadata request went through the cache"
    );
    assert!(
        !evidence.saw_acceptance(),
        "a HIT never reached the origin with this bearer, so it is not acceptance"
    );

    let fetching = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    })
    .inject_header("X-Cache-Status", "MISS");
    let backend = configured_backend(
        &https_form(origin.endpoint()),
        fetching.endpoint(),
        user_bundle(token.endpoint()),
        &[],
    );
    let evidence = Arc::new(OperationEvidence::default());
    ovstorage_plugin_gcs::__test_only_with_operation_evidence(
        evidence.clone(),
        backend.stat(target(OBJECT), StatOptions::default(), None),
    )
    .await
    .expect("the fetched metadata response is accepted");
    assert!(
        evidence.saw_acceptance(),
        "control: the same stamped answer fetched from the origin is acceptance"
    );
}

fn cached_connection_request(
    endpoint: &str,
    proxy_endpoint: &str,
    credentials: SecretBundle,
) -> ConnectionRequest {
    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String(BUCKET.into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint.into()));
    config.insert(
        ovstorage_plugin::content_cache::URL_KEY.into(),
        ConfigValue::String(proxy_endpoint.into()),
    );
    ConnectionRequest {
        backend_kind: "gcs".into(),
        config,
        credentials,
        persist: false,
        display_name: None,
    }
}

/// Add a cache-configured connection through the layer and report the verify
/// verdict it settles on.
async fn verify_through_layer(
    origin: &ScriptedHttpServer,
    proxy: &ScriptedForwardProxy,
    token: &ScriptedHttpServer,
) -> ConnectionAuthState {
    let layer = GcsLayerFactory::default()
        .create_backend("gcs", &LayerConfig::new(), None)
        .await
        .expect("the GCS layer builds");
    let connection = layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "gcs".into(),
                connection: cached_connection_request(
                    origin.endpoint(),
                    proxy.endpoint(),
                    service_account_bundle(token.endpoint()),
                ),
            }),
            None,
        )
        .await
        .expect("add_connection reports the verify verdict in auth_state");
    connection.auth_state
}

/// The driver's verify probe is a question for the origin. A cache that would
/// answer it cannot vouch for the credential, and a cache that is down must not
/// pass it by default: the probe never goes through the cache at all.
#[tokio::test]
async fn the_verify_probe_is_answered_by_the_origin_never_the_cache() {
    let token = spawn_mock_token_endpoint();
    // A cache that would vouch for anyone: it answers the listing itself.
    let vouching_proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::json(
        "200 OK",
        r#"{"items": []}"#,
    )));

    let refusing_origin = ScriptedHttpServer::spawn(CannedHttpResponse::json(
        "401 Unauthorized",
        r#"{"error": {"message": "scripted"}}"#,
    ));
    let state = verify_through_layer(&refusing_origin, &vouching_proxy, &token).await;
    assert!(
        matches!(state, ConnectionAuthState::AwaitingAuth { .. }),
        "the origin's refusal parks the connection whatever the cache says: {state:?}"
    );
    assert_eq!(
        vouching_proxy.hits(),
        0,
        "the probe never reaches the cache"
    );
    let probes = refusing_origin.requests();
    assert_eq!(probes.len(), 1, "the origin receives the one verify probe");
    assert!(
        request_target(&probes[0]).is_some_and(|target| target.contains("maxResults=1")),
        "the probe is the bounded objects.list: {}",
        probes[0]
    );
    assert!(request_has_header(
        &probes[0],
        "Authorization",
        "Bearer bearer-survives"
    ));

    let accepting_origin =
        ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", r#"{"items": []}"#));
    let state = verify_through_layer(&accepting_origin, &vouching_proxy, &token).await;
    assert!(
        matches!(state, ConnectionAuthState::Authenticated { .. }),
        "the origin's acceptance authenticates the connection: {state:?}"
    );
    assert_eq!(
        vouching_proxy.hits(),
        0,
        "the probe still never reaches the cache"
    );
    assert_eq!(accepting_origin.hits(), 1, "exactly one verify probe");
}

/// `testIamPermissions` is an authorization verdict about this principal, so it
/// is asked of the origin directly: a cache that answered it would be handing
/// out somebody's verdict, and one that was down would fail a question only
/// the origin can answer.
#[tokio::test]
async fn check_access_asks_the_origin_directly() {
    let token = spawn_mock_token_endpoint();
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::json(
        "200 OK",
        r#"{"permissions": ["storage.objects.get"]}"#,
    ));
    // A cache that would grant more than the origin does.
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::json(
        "200 OK",
        r#"{"permissions": ["storage.objects.get", "storage.objects.create"]}"#,
    )));
    let backend = configured_backend(
        origin.endpoint(),
        proxy.endpoint(),
        user_bundle(token.endpoint()),
        &[],
    );

    let decision = backend
        .check_access(
            target(OBJECT),
            AccessOps {
                read: true,
                write: true,
                ..AccessOps::default()
            },
            None,
        )
        .await
        .expect("the permission check completes against the origin");
    assert!(!decision.allowed, "the origin, not the cache, decides");
    assert!(!decision.denied_ops.read, "the origin grants the read");
    assert!(decision.denied_ops.write, "the origin withholds the write");

    assert_eq!(
        proxy.hits(),
        0,
        "the permission check never reaches the cache"
    );
    let direct = origin.requests();
    assert_eq!(direct.len(), 1, "the origin receives one permission check");
    let probe_target = request_target(&direct[0]).expect("permission check has a target");
    assert!(
        probe_target.starts_with(&format!("/storage/v1/b/{BUCKET}/iam/testPermissions?")),
        "the origin receives testIamPermissions: {probe_target}"
    );
    assert!(probe_target.contains("permissions=storage.objects.get"));
    assert!(probe_target.contains("permissions=storage.objects.create"));
    assert!(request_has_header(
        &direct[0],
        "Authorization",
        "Bearer bearer-survives"
    ));
    assert!(!has_header(&direct[0], "Cache-Control"));
}

/// The direct-route tests above prove each request's wire shape against a
/// plain-http origin, where every request goes direct whatever its class. On
/// an `https` origin, the one kind a cache can fetch, uploads, deletes and the
/// permission check still never reach the proxy: each goes direct, to the
/// [`direct_sink`] the logical origin names, and fails there.
#[tokio::test]
async fn mutations_and_permission_checks_on_an_https_origin_never_reach_the_cache() {
    let token = spawn_mock_token_endpoint();
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
        "500 Internal Server Error",
        "direct-route requests must not arrive here",
    )));
    let direct = direct_sink();
    let backend = configured_backend(
        &direct.https_endpoint(),
        proxy.endpoint(),
        user_bundle(token.endpoint()),
        &[],
    );

    backend
        .write(
            target(OBJECT),
            b"usd-bytes".to_vec(),
            WriteOptions::default(),
            None,
        )
        .await
        .expect_err("the upload goes direct, where nothing answers");
    assert_eq!(direct.accepts(), 1, "the upload went direct");

    let chunks: Vec<ovstorage_plugin::Result<Vec<u8>>> = vec![Ok(b"usd-bytes".to_vec())];
    backend
        .write_stream(
            target(OBJECT),
            BodyStream::from_iter(chunks.into_iter()),
            WriteOptions::default(),
            None,
        )
        .await
        .expect_err("the resumable initiation goes direct, where nothing answers");
    assert_eq!(direct.accepts(), 2, "the resumable initiation went direct");

    backend
        .delete(target(OBJECT), DeleteOptions::default(), None)
        .await
        .expect_err("the delete goes direct, where nothing answers");
    assert_eq!(direct.accepts(), 3, "the delete went direct");

    let _ = backend
        .check_access(
            target(OBJECT),
            AccessOps {
                read: true,
                write: true,
                ..AccessOps::default()
            },
            None,
        )
        .await;
    assert_eq!(direct.accepts(), 4, "the permission check went direct");

    assert_eq!(proxy.hits(), 0, "no direct-route request reaches the cache");
    assert_eq!(token.hits(), 1, "the token exchange stays direct");
}

/// Which cache served a read is the one observability question the cache
/// raises, so every cache-routed response reports the status it carried.
#[tokio::test]
async fn cache_routed_responses_report_the_cache_status_they_carried() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", OBJECT_BODY));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    })
    .inject_header("X-Cache-Status", "HIT")
    .inject_header("Age", "7");
    let backend = configured_backend(
        &https_form(origin.endpoint()),
        proxy.endpoint(),
        SecretBundle::default(),
        &[],
    );

    let logs = ThreadLogs::start();
    backend
        .stat(target(OBJECT), StatOptions::default(), None)
        .await
        .expect("the cache-routed metadata request succeeds");

    let events = logs.events();
    let report = events
        .iter()
        .find(|event| event.message() == Some("gcs: content-cache response"))
        .unwrap_or_else(|| panic!("a cache-routed response is logged; saw {events:?}"));
    assert_eq!(report.field_text("plugin"), Some("gcs"));
    assert_eq!(report.field_text("content_cache.status"), Some("HIT"));
    assert_eq!(report.field_text("content_cache.age"), Some("7"));
    assert_eq!(report.field_text("content_cache.via"), Some("none"));
}

// ---------------------------------------------------------------------------
// The cache-routing contract against the nginx-like store.
//
// Everything above proves the wire shape one request at a time. The tests
// below run repeat reads, an overwrite, a pin, expiry and an outage through
// `ProxyMode::CachingRelay` — the fixture that keys and gates like the UCC
// `nginx.conf` — and assert what the store does with each request class.
// ---------------------------------------------------------------------------

/// Logical HTTPS origin the cache-routed tests address. The bytes go to a
/// loopback fixture the proxy selects by `Host`, the way
/// `proxy_pass https://$http_host` does, so the captured request lines show
/// the sign-then-flip shape: scheme `http` on the wire, `Host` the origin.
const LOGICAL_ORIGIN: &str = "https://storage.example.invalid";
const LOGICAL_AUTHORITY: &str = "storage.example.invalid";

/// The object after an overwrite: a new generation, so a pin on it names bytes
/// the store has never seen.
const OBJECT_BODY_GENERATION_43: &str = r#"{
  "bucket": "assets",
  "name": "models/scene.usd",
  "size": "13",
  "etag": "object-etag-2",
  "generation": "43",
  "updated": "2026-01-02T03:04:06.000Z"
}"#;

/// One-object `objects.list` page for the `models/` prefix.
const LISTING_BODY: &str = r#"{
  "items": [{
    "bucket": "assets",
    "name": "models/scene.usd",
    "size": "9",
    "etag": "object-etag",
    "generation": "42",
    "updated": "2026-01-02T03:04:05.000Z"
  }]
}"#;

/// What the origin answers the driver's `objects.list maxResults=1` probe.
const VERIFY_PROBE_BODY: &str = r#"{"items": []}"#;

/// The nginx-like store in front of `origin`.
fn caching_proxy(origin: &ScriptedHttpServer) -> ScriptedForwardProxy {
    ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
        upstream: origin.endpoint().to_string(),
    })
}

/// An authorized-user backend addressing [`LOGICAL_ORIGIN`] through a store
/// that relays only requests whose `Host` names it.
fn logical_origin_backend(
    origin: &ScriptedHttpServer,
    token: &ScriptedHttpServer,
) -> (ScriptedForwardProxy, GcsBackend) {
    let proxy = caching_proxy(origin).expect_authority(LOGICAL_AUTHORITY);
    let backend = configured_backend(
        LOGICAL_ORIGIN,
        proxy.endpoint(),
        user_bundle(token.endpoint()),
        &[],
    );
    (proxy, backend)
}

/// An authorized-user backend addressing the loopback `origin` itself over
/// plain `http`, with the store configured. A cache cannot fetch a plain-http
/// origin, so every request goes direct and the fixture answers the whole
/// exchange, metadata and media alike, which is what the generation tests
/// below inspect; the store must stay silent. The cache-routed half of a
/// bearer read is `bearer_read_routes_metadata_through_the_cache_and_media_direct`'s.
fn bearer_backend(
    origin: &ScriptedHttpServer,
    token: &ScriptedHttpServer,
) -> (ScriptedForwardProxy, GcsBackend) {
    let proxy = caching_proxy(origin);
    let backend = configured_backend(
        origin.endpoint(),
        proxy.endpoint(),
        user_bundle(token.endpoint()),
        &[],
    );
    (proxy, backend)
}

/// The origin-form `alt=media` target a direct download of [`OBJECT`] sends,
/// selecting the metadata generation and optionally carrying a precondition.
fn media_path(generation: &str, pin: Option<&str>) -> String {
    let mut target =
        format!("/storage/v1/b/{BUCKET}/o/models%2Fscene.usd?alt=media&generation={generation}");
    if let Some(generation) = pin {
        target.push_str("&ifGenerationMatch=");
        target.push_str(generation);
    }
    target
}

/// Proxied requests that fetch object bytes, in order.
fn media_requests(proxy: &ScriptedForwardProxy) -> Vec<String> {
    proxy
        .requests()
        .into_iter()
        .filter(|request| {
            request_target(request).is_some_and(|target| target.contains("alt=media"))
        })
        .collect()
}

/// Requests the origin received that fetch object bytes, in order.
fn origin_media_requests(origin: &ScriptedHttpServer) -> Vec<String> {
    origin
        .requests()
        .into_iter()
        .filter(|request| {
            request_target(request).is_some_and(|target| target.contains("alt=media"))
        })
        .collect()
}

/// Query of a captured request target, origin-form or absolute-form.
fn target_query(target: &str) -> HashMap<String, String> {
    let absolute = if target.starts_with('/') {
        format!("http://origin.invalid{target}")
    } else {
        target.to_owned()
    };
    reqwest::Url::parse(&absolute)
        .expect("captured request target is a URL")
        .query_pairs()
        .into_owned()
        .collect()
}

/// Read the whole object on the in-plugin (authorized-user) path: the bytes,
/// and the metadata the read was served alongside.
async fn read_through_plugin(backend: &GcsBackend, options: ReadOptions) -> (Vec<u8>, ObjectInfo) {
    read_key_through_plugin(backend, OBJECT, options).await
}

/// [`read_through_plugin`] for any key, selector included.
async fn read_key_through_plugin(
    backend: &GcsBackend,
    key: &str,
    options: ReadOptions,
) -> (Vec<u8>, ObjectInfo) {
    use futures::StreamExt as _;
    match backend
        .read(target(key), options, None)
        .await
        .expect("the cache-routed read succeeds")
    {
        ReadResult::Bytes { bytes, info } => (bytes, info),
        ReadResult::Stream { mut stream, info } => {
            let mut bytes = Vec::new();
            while let Some(chunk) = stream.next().await {
                bytes.extend_from_slice(&chunk.expect("the streamed body arrives intact"));
            }
            (bytes, info)
        }
        other => panic!("an authorized-user read transports through the plugin, got {other:?}"),
    }
}

/// The store keys on method, host and request URI, never on the bearer, so a
/// media read authorized by the bearer could never be served from it or kept
/// in it: a stored body would be replayed to the next principal asking for
/// the URL. The download therefore never reaches the proxy at all. Every
/// repeat goes to the origin directly, here the [`direct_sink`], and only the
/// metadata rides the store, which it bypasses.
#[tokio::test]
async fn repeat_bearer_media_read_is_never_served_from_the_store() {
    let token = spawn_mock_token_endpoint();
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", OBJECT_BODY));
    let proxy = caching_proxy(&origin);
    let direct = direct_sink();
    let backend = configured_backend(
        &direct.https_endpoint(),
        proxy.endpoint(),
        user_bundle(token.endpoint()),
        &[],
    );

    for attempt in 1..=2 {
        let error = backend
            .read(target(OBJECT), ReadOptions::default(), None)
            .await
            .expect_err("the media download goes direct, where nothing answers");
        assert_eq!(error.code(), ErrorCode::Transient);
        assert_eq!(
            direct.accepts(),
            attempt,
            "every bearer media read goes to the origin directly"
        );
    }

    assert_eq!(
        proxy.cache_statuses(),
        [Bypass; 2],
        "only the metadata reaches the store, and bypasses it"
    );
    assert!(
        media_requests(&proxy).is_empty(),
        "no bearer media read reaches the proxy: {:?}",
        proxy.requests()
    );
    assert_eq!(proxy.cached_entries(), 0, "nothing is left behind");
    assert_eq!(
        origin.hits(),
        2,
        "the relay delivered the two metadata requests and nothing else"
    );
}

/// Metadata is a question about the object's current state, so the plugin
/// stamps `Cache-Control: no-cache, no-store` on every `objects.get` and
/// `objects.list` — GCS's JSON API has no HEAD; these GETs are its stat and
/// list. nginx bypasses the lookup and withholds the store on any
/// `Cache-Control` value, so however often they repeat they are never a HIT
/// and leave no entry behind.
#[tokio::test]
async fn metadata_requests_bypass_the_store_however_often_they_repeat() {
    let token = spawn_mock_token_endpoint();
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::json("200 OK", OBJECT_BODY)),
        Some(CannedHttpResponse::json("200 OK", OBJECT_BODY)),
        Some(CannedHttpResponse::json("200 OK", LISTING_BODY)),
        Some(CannedHttpResponse::json("200 OK", LISTING_BODY)),
    ]);
    let (proxy, backend) = logical_origin_backend(&origin, &token);

    for _ in 0..2 {
        backend
            .stat(target(OBJECT), StatOptions::default(), None)
            .await
            .expect("stat succeeds through the proxy");
    }
    for _ in 0..2 {
        let listed = backend
            .list(target("models/"), ListOptions::default(), None)
            .await
            .expect("list succeeds through the proxy");
        assert_eq!(listed.len(), 1, "the listing page is relayed intact");
    }

    assert_eq!(proxy.cache_statuses(), [Bypass; 4]);
    assert_eq!(
        proxy.cached_entries(),
        0,
        "`no-store` holds: nothing is left behind"
    );
    assert_eq!(
        origin.hits(),
        4,
        "every metadata request is answered by the origin"
    );
    let proxied = proxy.requests();
    assert_eq!(proxied.len(), 4);
    for request in &proxied {
        assert!(
            request.starts_with("GET "),
            "GCS metadata is a GET: {request}"
        );
        assert!(
            request_has_header(request, "Cache-Control", "no-cache, no-store"),
            "metadata carries the revalidation policy: {request}"
        );
        assert!(request_has_header(request, "Host", LOGICAL_AUTHORITY));
        assert!(request_has_header(
            request,
            "Authorization",
            "Bearer bearer-survives"
        ));
    }
    let listing = request_target(&proxied[2]).expect("listing has a target");
    assert!(
        listing.starts_with(&format!(
            "http://{LOGICAL_AUTHORITY}/storage/v1/b/{BUCKET}/o?"
        )) && listing.contains("prefix=models%2F"),
        "the listing is the flipped absolute-form objects.list: {listing}"
    );
}

/// A delete is a write as far as the cache is concerned: nginx would bypass
/// and never store it, but it must not reach the proxy at all — the origin's
/// verdict on a mutation is the only one that counts, and an intermediary that
/// owes the request nothing must not get the chance to drop or replay it.
#[tokio::test]
async fn delete_reaches_origin_directly() {
    let token = spawn_mock_token_endpoint();
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("204 No Content", ""));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
        "500 Internal Server Error",
        "writes must not arrive here",
    )));
    let backend = configured_backend(
        origin.endpoint(),
        proxy.endpoint(),
        user_bundle(token.endpoint()),
        &[],
    );

    backend
        .delete(target(OBJECT), DeleteOptions::default(), None)
        .await
        .expect("the direct delete succeeds");

    assert_eq!(proxy.hits(), 0, "the delete bypasses the content cache");
    let direct = origin.requests();
    assert_eq!(direct.len(), 1, "the origin receives one direct delete");
    assert!(
        direct[0].starts_with(&format!(
            "DELETE /storage/v1/b/{BUCKET}/o/models%2Fscene.usd HTTP/1.1"
        )),
        "the origin receives objects.delete: {}",
        direct[0]
    );
    assert!(request_has_header(
        &direct[0],
        "Authorization",
        "Bearer bearer-survives"
    ));
    assert!(!has_header(&direct[0], "Cache-Control"));
}

/// Fresh metadata selects the media generation after an overwrite. Both full
/// streams and bounded ranges keep their bytes and ObjectInfo tied to that
/// generation. The endpoint is plain `http` ([`bearer_backend`]), so the
/// metadata, the bearer media and the overwrite all go to the origin
/// directly, and a repeat read fetches the same generation from it again.
async fn assert_overwrite_selects_metadata_generation(range: Option<ByteRange>) {
    let token = spawn_mock_token_endpoint();
    let old_body = b"usd-bytes";
    let new_body = b"new-generation-43";
    let mut old_metadata: serde_json::Value = serde_json::from_str(OBJECT_BODY).unwrap();
    old_metadata["md5Hash"] = serde_json::json!("d1PulrAWaHZ3IeGlXNvTng==");
    let mut new_metadata: serde_json::Value =
        serde_json::from_str(OBJECT_BODY_GENERATION_43).unwrap();
    new_metadata["size"] = serde_json::json!(new_body.len().to_string());
    new_metadata["md5Hash"] = serde_json::json!("RS7Yc3PqxZvqf2/5ONEtIw==");
    let media_response = |body: &[u8]| {
        if range.is_some() {
            CannedHttpResponse::new(
                "206 Partial Content",
                std::str::from_utf8(&body[..4]).unwrap(),
            )
            .with_header("Content-Range", format!("bytes 0-3/{}", body.len()))
        } else {
            CannedHttpResponse::new("200 OK", std::str::from_utf8(body).unwrap())
        }
    };
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::json("200 OK", old_metadata.to_string())),
        Some(media_response(old_body)),
        // The overwrite goes direct, then metadata and media select 43.
        Some(CannedHttpResponse::json("200 OK", new_metadata.to_string())),
        Some(CannedHttpResponse::json("200 OK", new_metadata.to_string())),
        Some(media_response(new_body)),
        // A repeat fetches metadata and generation-43 media again.
        Some(CannedHttpResponse::json("200 OK", new_metadata.to_string())),
        Some(media_response(new_body)),
    ]);
    let (proxy, backend) = bearer_backend(&origin, &token);
    let options = ReadOptions {
        range: range.clone(),
        ..ReadOptions::default()
    };
    let (before, before_info) = read_through_plugin(&backend, options.clone()).await;
    backend
        .write(
            target(OBJECT),
            new_body.to_vec(),
            WriteOptions::default(),
            None,
        )
        .await
        .expect("the overwrite reaches the origin");
    let (after, after_info) = read_through_plugin(&backend, options.clone()).await;
    let (repeat, repeat_info) = read_through_plugin(&backend, options).await;
    let expected_old: &[u8] = if range.is_some() {
        &old_body[..4]
    } else {
        old_body
    };
    let expected_new: &[u8] = if range.is_some() {
        &new_body[..4]
    } else {
        new_body
    };
    assert_eq!(before, expected_old);
    assert_eq!(after, expected_new);
    assert_eq!(repeat, after);
    assert_eq!(before_info.etag.as_deref(), Some("42"));
    assert_eq!(before_info.size, Some(old_body.len() as u64));
    for info in [&after_info, &repeat_info] {
        assert_eq!(info.etag.as_deref(), Some("43"));
        assert_eq!(info.version.as_deref(), Some("43"));
        assert_eq!(info.size, Some(new_body.len() as u64));
        assert_eq!(info.checksums, after_info.checksums);
        assert_ne!(info.checksums, before_info.checksums);
    }
    assert_eq!(proxy.hits(), 0, "a plain-http origin never meets the store");
    let media = origin_media_requests(&origin);
    assert_eq!(media.len(), 3);
    for (request, generation) in media.iter().zip(["42", "43", "43"]) {
        assert_eq!(
            request_target(request),
            Some(media_path(generation, None).as_str())
        );
        assert!(
            request_has_header(request, "Authorization", "Bearer bearer-survives"),
            "the bearer authorizes the direct download: {request}"
        );
        assert!(
            !has_header(request, "Cache-Control"),
            "a direct download carries no cache directive: {request}"
        );
    }
    assert_eq!(origin.hits(), 7, "the repeat body comes from the origin");
    assert!(origin.requests()[2].starts_with("POST "));
}

#[tokio::test]
async fn streamed_read_selects_metadata_generation_after_overwrite() {
    assert_overwrite_selects_metadata_generation(None).await;
}

#[tokio::test]
async fn ranged_read_selects_metadata_generation_after_overwrite() {
    assert_overwrite_selects_metadata_generation(Some(ByteRange {
        start: 0,
        end_inclusive: Some(3),
    }))
    .await;
}

/// A stale `if_match` is refused against fresh metadata before any media is
/// requested, so an old conditional body can never answer it.
#[tokio::test]
async fn stale_if_match_is_rejected_before_media_is_requested() {
    let token = spawn_mock_token_endpoint();
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::json("200 OK", OBJECT_BODY)),
        Some(CannedHttpResponse::new("200 OK", "usd-bytes")),
        Some(CannedHttpResponse::json(
            "200 OK",
            OBJECT_BODY_GENERATION_43,
        )),
    ]);
    let (proxy, backend) = bearer_backend(&origin, &token);
    let options = ReadOptions {
        if_match: Some("42".into()),
        ..ReadOptions::default()
    };
    let (bytes, _) = read_through_plugin(&backend, options.clone()).await;
    assert_eq!(bytes, b"usd-bytes");
    let error = backend
        .read(target(OBJECT), options, None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::PreconditionFailed);
    assert_eq!(
        error.context(),
        Some(&ovstorage_plugin::ErrorContext::Identity {
            new_etag: Some("43".into()),
        })
    );
    assert_eq!(proxy.hits(), 0, "a plain-http origin never meets the store");
    assert_eq!(origin_media_requests(&origin).len(), 1);
    assert_eq!(
        origin.hits(),
        3,
        "metadata and media, then the fresh metadata that refuses the pin"
    );
}

/// Media failures do not trigger an unpinned retry that could return another
/// generation under the metadata's identity.
#[tokio::test]
async fn selected_generation_failures_are_returned_without_unpinned_fallback() {
    for (status, if_match, expected) in [
        ("404 Not Found", None, ErrorCode::NotFound),
        (
            "412 Precondition Failed",
            Some("42"),
            ErrorCode::PreconditionFailed,
        ),
    ] {
        for range in [
            None,
            Some(ByteRange {
                start: 0,
                end_inclusive: Some(3),
            }),
        ] {
            let token = spawn_mock_token_endpoint();
            let origin = ScriptedHttpServer::spawn_sequence(vec![
                Some(CannedHttpResponse::json("200 OK", OBJECT_BODY)),
                Some(CannedHttpResponse::json(
                    status,
                    r#"{"error":{"message":"selected generation unavailable"}}"#,
                )),
            ]);
            let (proxy, backend) = bearer_backend(&origin, &token);
            let error = backend
                .read(
                    target(OBJECT),
                    ReadOptions {
                        range,
                        if_match: if_match.map(str::to_owned),
                        ..ReadOptions::default()
                    },
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(error.code(), expected);
            assert!(media_requests(&proxy).is_empty());
            let media = origin_media_requests(&origin);
            assert_eq!(media.len(), 1);
            let query = target_query(request_target(&media[0]).unwrap());
            assert_eq!(query.get("generation").map(String::as_str), Some("42"));
            assert_eq!(query.get("ifGenerationMatch").map(String::as_str), if_match);
            assert_eq!(origin.hits(), 2);
        }
    }
}

/// An authorized-user backend with no content cache configured at all.
fn uncached_bearer_backend(origin: &ScriptedHttpServer, token: &ScriptedHttpServer) -> GcsBackend {
    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String(BUCKET.into()));
    config.insert(
        "endpoint".into(),
        ConfigValue::String(origin.endpoint().into()),
    );
    let config =
        ovstorage_plugin_gcs::__test_only_parse_config(&config).expect("GCS config parses");
    ovstorage_plugin_gcs::__test_only_backend(config, user_bundle(token.endpoint()))
        .expect("GCS backend builds")
}

/// GCS always reports a generation, but metadata that omits one (an emulator,
/// say) keeps the download the plugin made before content-cache routing:
/// unpinned, or pinned by the address's own `generation=`, with `if_match`
/// passed on as `ifGenerationMatch` for the origin to enforce. That holds with
/// and without a content cache configured: the bearer-authorized download goes
/// direct to the origin either way, and on this plain-http endpoint so does
/// the metadata.
#[tokio::test]
async fn read_without_metadata_generation_keeps_the_prior_download() {
    for cached in [false, true] {
        for generation in [None, Some("")] {
            for (key, if_match, selected) in [
                (OBJECT.to_owned(), None, None),
                (OBJECT.to_owned(), Some("42"), None),
                (format!("{OBJECT}?generation=42"), None, Some("42")),
            ] {
                for range in [
                    None,
                    Some(ByteRange {
                        start: 0,
                        end_inclusive: Some(3),
                    }),
                ] {
                    let case = format!(
                        "cached={cached} generation={generation:?} key={key} \
                         if_match={if_match:?} range={range:?}"
                    );
                    let token = spawn_mock_token_endpoint();
                    let mut metadata: serde_json::Value =
                        serde_json::from_str(OBJECT_BODY).unwrap();
                    metadata.as_object_mut().unwrap().remove("generation");
                    if let Some(value) = generation {
                        metadata["generation"] = serde_json::json!(value);
                    }
                    let (media, expected): (_, &[u8]) = if range.is_some() {
                        (
                            CannedHttpResponse::new("206 Partial Content", "usd-")
                                .with_header("Content-Range", "bytes 0-3/9"),
                            b"usd-",
                        )
                    } else {
                        (CannedHttpResponse::new("200 OK", "usd-bytes"), b"usd-bytes")
                    };
                    let origin = ScriptedHttpServer::spawn_sequence(vec![
                        Some(CannedHttpResponse::json("200 OK", metadata.to_string())),
                        Some(media),
                    ]);
                    let (proxy, backend) = if cached {
                        let (proxy, backend) = bearer_backend(&origin, &token);
                        (Some(proxy), backend)
                    } else {
                        (None, uncached_bearer_backend(&origin, &token))
                    };
                    let options = ReadOptions {
                        range,
                        if_match: if_match.map(str::to_owned),
                        ..ReadOptions::default()
                    };
                    let (bytes, _) = read_key_through_plugin(&backend, &key, options).await;
                    assert_eq!(bytes, expected, "{case}");
                    let media = origin_media_requests(&origin);
                    assert_eq!(media.len(), 1, "{case}");
                    let query = target_query(request_target(&media[0]).unwrap());
                    assert_eq!(
                        query.get("generation").map(String::as_str),
                        selected,
                        "{case}"
                    );
                    assert_eq!(
                        query.get("ifGenerationMatch").map(String::as_str),
                        if_match,
                        "{case}"
                    );
                    assert_eq!(origin.hits(), 2, "{case}");
                    if let Some(proxy) = proxy {
                        assert_eq!(proxy.hits(), 0, "{case}");
                    }
                }
            }
        }
    }
}

/// An address that selects a generation reads that generation: the metadata
/// lookup and the download both carry it, and neither adds a precondition.
#[tokio::test]
async fn explicit_generation_is_used_for_metadata_and_media() {
    let token = spawn_mock_token_endpoint();
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::json("200 OK", OBJECT_BODY)),
        Some(CannedHttpResponse::new("200 OK", "usd-bytes")),
    ]);
    let (proxy, backend) = bearer_backend(&origin, &token);
    let result = backend
        .read(
            target(&format!("{OBJECT}?generation=42")),
            ReadOptions::default(),
            None,
        )
        .await
        .unwrap();
    let ReadResult::Stream { info, .. } = result else {
        panic!("expected streamed read")
    };
    assert_eq!(info.version.as_deref(), Some("42"));
    assert_eq!(proxy.hits(), 0, "a plain-http origin never meets the store");
    let received = origin.requests();
    assert_eq!(origin_media_requests(&origin).len(), 1);
    assert_eq!(received.len(), 2, "the metadata, then the media");
    for request in &received {
        let query = target_query(request_target(request).unwrap());
        assert_eq!(query.get("generation").map(String::as_str), Some("42"));
        assert!(!query.contains_key("ifGenerationMatch"));
    }
}

/// An unpinned read means the latest bytes. The V4-signed service-account
/// read carries no `If-Match`, which the cache's default policy fetches from
/// the origin and never stores, so a follow of the very signed URL an earlier
/// follow presented returns what an overwrite left, with no TTL to wait out.
/// GCS redirects carry a pin as `x-goog-if-generation-match`, signed on the
/// service-account path. Pinned reads still take the cache route, but omit
/// `If-Match`, so the default policy stores no GCS read, pinned or not.
#[tokio::test]
async fn a_repeat_of_the_same_signed_url_reads_the_overwrite_at_once() {
    const EPOCH_SECS: u64 = 300;
    let token = spawn_mock_token_endpoint();
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("200 OK", "version-1")),
        Some(CannedHttpResponse::new("200 OK", "version-2")),
    ]);
    let proxy = caching_proxy(&origin);
    let direct = direct_sink();
    let layer = cached_service_account_stack(&direct, &token, proxy.endpoint()).await;
    let probes = direct.accepts();

    let epoch = unix_now_secs() / EPOCH_SECS;
    let first = read_through_follower(&layer, ReadOptions::default())
        .await
        .expect("the first follower read succeeds");
    let second = read_through_follower(&layer, ReadOptions::default())
        .await
        .expect("the follower read after the overwrite succeeds");
    let same_epoch = unix_now_secs() / EPOCH_SECS == epoch;

    assert_eq!(first, b"version-1");
    assert_eq!(second, b"version-2", "an unpinned read is always fresh");
    assert_eq!(proxy.cache_statuses(), [Bypass; 2]);
    assert_eq!(proxy.cached_entries(), 0);
    assert_eq!(origin.hits(), 2, "both follows, through the cache");
    assert_eq!(direct.accepts(), probes, "neither follow goes direct");
    if same_epoch {
        let requests = proxy.requests();
        assert_eq!(
            request_target(&requests[0]),
            request_target(&requests[1]),
            "both follows present the identical signed URL"
        );
    }
}

/// A GCS layer with one service-account connection to `endpoint` wrapped in
/// the redirect follower, both given the same content cache (or none): the
/// production composition the host performs, minus the host. Returns the
/// layer and the verdict the connection's verify probe settled on.
async fn service_account_stack(
    endpoint: &str,
    token: &ScriptedHttpServer,
    cache_url: Option<&str>,
) -> (LayerHandle, ConnectionAuthState) {
    let layer = GcsLayerFactory::default()
        .create_backend("gcs", &LayerConfig::new(), None)
        .await
        .expect("the GCS layer builds");
    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String(BUCKET.into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint.into()));
    // No backoff, so an exhausted budget is observable in well under a second.
    // The attempt count is left to the follower so the test sees the budget a
    // cache configures rather than one it set itself.
    let mut follower_config = LayerConfig::from([("initial_delay_ms".into(), ConfigValue::Int(0))]);
    if let Some(url) = cache_url {
        let url = ConfigValue::String(url.into());
        config.insert(ovstorage_plugin::content_cache::URL_KEY.into(), url.clone());
        follower_config.insert(ovstorage_plugin::content_cache::URL_KEY.into(), url);
    }
    let connection = layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "gcs".into(),
                connection: ConnectionRequest {
                    backend_kind: "gcs".into(),
                    config,
                    credentials: service_account_bundle(token.endpoint()),
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .expect("add_connection runs the verify probe");
    let layer = RedirectFollowerWrapperFactory
        .create_wrapper("follower", &follower_config, layer, None)
        .await
        .expect("the redirect follower wraps the GCS layer");
    (layer, connection.auth_state)
}

/// [`service_account_stack`] with the content cache at `cache_url`, over the
/// logical `https` origin of a [`direct_sink`], so the presigns it mints can
/// take the cache. The verify probe is a question for the origin and goes
/// direct, where nothing answers; the driver reads a transport failure as
/// "not refuted", so the connection still authenticates. A service-account
/// read signs locally and needs no transport, and the follower fetches the
/// presign through the cache, which relays it to the fixture origin.
async fn cached_service_account_stack(
    direct: &RefusingProxy,
    token: &ScriptedHttpServer,
    cache_url: &str,
) -> LayerHandle {
    let before = direct.accepts();
    let (layer, auth_state) =
        service_account_stack(&direct.https_endpoint(), token, Some(cache_url)).await;
    assert!(
        matches!(auth_state, ConnectionAuthState::Authenticated { .. }),
        "a probe that never reached an origin does not refute the credential: {auth_state:?}"
    );
    assert_eq!(direct.accepts(), before + 1, "the verify probe went direct");
    layer
}

/// Read [`OBJECT`] through the follower and drain whatever it hands back.
async fn read_through_follower(
    layer: &LayerHandle,
    options: ReadOptions,
) -> ovstorage_plugin::Result<Vec<u8>> {
    use futures::StreamExt as _;
    let address = address::parse(&format!("gs://{BUCKET}/{OBJECT}")).expect("GCS address parses");
    match layer
        .read(Request::new(ReadRequest { address, options }), None)
        .await?
    {
        ReadResult::Bytes { bytes, .. } => Ok(bytes),
        ReadResult::Stream { mut stream, .. } => {
            let mut bytes = Vec::new();
            while let Some(chunk) = stream.next().await {
                bytes.extend_from_slice(&chunk?);
            }
            Ok(bytes)
        }
        other => panic!("the follower resolves the redirect to bytes, got {other:?}"),
    }
}

/// With a cache configured the service-account presign is epoch-aligned, so
/// two reads inside one window mint the identical URL, the one key a cache
/// can store a GCS read under: unlike S3's and Azure's, a GCS signature stays
/// in the key of a cache that strips signature parameters. Without a cache the
/// window is per request: every read is its own origin fetch, signed at its
/// own clock with the plain lifetime. `presign_window`'s unit tests pin the
/// arithmetic; this proves the alignment reaches the wire. The cache's default
/// policy stores neither read: they carry no `If-Match`.
#[tokio::test]
async fn aligned_presigns_make_repeat_follower_reads_present_one_url() {
    const EPOCH_SECS: u64 = 300;
    let token = spawn_mock_token_endpoint();
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "signed-bytes"));
    let proxy = caching_proxy(&origin);
    let direct = direct_sink();
    let layer = cached_service_account_stack(&direct, &token, proxy.endpoint()).await;
    let probes = direct.accepts();
    assert_eq!(proxy.hits(), 0, "the verify probe never touches the cache");

    // A pair that straddles an epoch boundary mints two URLs; repeat it, and
    // the fresh epoch has the better part of 300 s left.
    let (first, second) = loop {
        let epoch = unix_now_secs() / EPOCH_SECS;
        let first = read_through_follower(&layer, ReadOptions::default())
            .await
            .expect("the first follower read succeeds");
        let second = read_through_follower(&layer, ReadOptions::default())
            .await
            .expect("the second follower read succeeds");
        if unix_now_secs() / EPOCH_SECS == epoch {
            break (first, second);
        }
    };
    assert_eq!(first, b"signed-bytes");
    assert_eq!(second, first);

    let statuses = proxy.cache_statuses();
    assert!(
        statuses.iter().all(|status| *status == Bypass),
        "a read without If-Match is fetched fresh: {statuses:?}"
    );
    let requests = proxy.requests();
    let (penultimate, last) = (&requests[requests.len() - 2], &requests[requests.len() - 1]);
    assert_eq!(
        request_target(penultimate),
        request_target(last),
        "both reads mint the identical signed URL"
    );
    let query = target_query(request_target(last).expect("signed read has a target"));
    assert_eq!(
        query.get("X-Goog-Expires").map(String::as_str),
        Some("600"),
        "the cached signature spans two epochs"
    );
    let signed_at = query
        .get("X-Goog-Date")
        .expect("V4 URL carries X-Goog-Date");
    assert_eq!(
        goog_date_to_unix_secs(signed_at) % EPOCH_SECS,
        0,
        "the signing time is the epoch start: {signed_at}"
    );
    assert!(query.contains_key("X-Goog-Signature"));
    assert!(
        requests.iter().all(|request| {
            !request_target(request).is_some_and(|target| target.contains("maxResults="))
        }),
        "the verify probe never appears at the proxy: {requests:?}"
    );
    assert_eq!(
        origin.hits(),
        statuses.len(),
        "the origin serves every follow, through the cache"
    );
    assert_eq!(direct.accepts(), probes, "no follow goes direct");

    // Control: no cache anywhere in the composition.
    let direct_origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::json("200 OK", VERIFY_PROBE_BODY)),
        Some(CannedHttpResponse::new("200 OK", "signed-bytes")),
    ]);
    let (direct_layer, auth_state) =
        service_account_stack(direct_origin.endpoint(), &token, None).await;
    assert!(
        matches!(auth_state, ConnectionAuthState::Authenticated { .. }),
        "the direct verify probe authenticates the connection: {auth_state:?}"
    );
    let started = unix_now_secs();
    for _ in 0..2 {
        assert_eq!(
            read_through_follower(&direct_layer, ReadOptions::default())
                .await
                .expect("the direct follower read succeeds"),
            b"signed-bytes"
        );
    }
    let finished = unix_now_secs();
    assert_eq!(
        direct_origin.hits(),
        3,
        "without a cache every read is an origin fetch"
    );
    for request in &direct_origin.requests()[1..] {
        let query = target_query(request_target(request).expect("signed read has a target"));
        assert_eq!(
            query.get("X-Goog-Expires").map(String::as_str),
            Some("300"),
            "a per-request signature has the plain lifetime"
        );
        let signed_at = goog_date_to_unix_secs(
            query
                .get("X-Goog-Date")
                .expect("V4 URL carries X-Goog-Date"),
        );
        assert!(
            (started..=finished).contains(&signed_at),
            "a per-request window starts at the read's own clock, not an epoch: {signed_at}"
        );
    }
}

/// The plugin makes one attempt of its own — its reqwest client does not
/// retry — and the budget that rides through a flaky cache fan-out belongs to
/// the layers above it: the host's retry layer for in-plugin metadata, and the
/// redirect follower for the presigned reads it fetches. Against a proxy that
/// accepts and drops every connection, the follower spends exactly its budget
/// for cache-routed reads and gives up `Transient`; nothing falls back to the
/// origin.
#[tokio::test]
async fn retry_budget_against_a_refusing_cache_is_spent_by_the_follower_not_the_plugin() {
    let token = spawn_mock_token_endpoint();
    let refusing = ScriptedForwardProxy::spawn_refusing();

    // In-plugin metadata: one connection, then `Transient`.
    let origin = direct_sink();
    let backend = configured_backend(
        &origin.https_endpoint(),
        refusing.endpoint(),
        user_bundle(token.endpoint()),
        &[],
    );
    let error = backend
        .stat(target(OBJECT), StatOptions::default(), None)
        .await
        .expect_err("a dead cache fails the metadata request");
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(
        refusing.accepts(),
        1,
        "the plugin makes exactly one attempt of its own"
    );
    assert_eq!(
        origin.accepts(),
        0,
        "the plugin never falls back to the origin"
    );

    // Follower-fetched presigned read: the follower's cache-route budget, back
    // to back.
    let layer = cached_service_account_stack(&origin, &token, refusing.endpoint()).await;
    let probes = origin.accepts();
    let accepted_before = refusing.accepts();
    assert_eq!(
        accepted_before, 1,
        "the verify probe never touches the cache"
    );

    let error = read_through_follower(&layer, ReadOptions::default())
        .await
        .expect_err("a dead cache fails the read closed");

    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(
        refusing.accepts() - accepted_before,
        ovstorage_plugin::content_cache::RETRY_MAX_ATTEMPTS as usize,
        "the follower spends the cache retry budget, one connection per attempt"
    );
    assert_eq!(
        origin.accepts(),
        probes,
        "the read never falls back to the origin"
    );
}

#[tokio::test]
async fn anonymous_fallback_inherits_cache_without_seeding_a_connection() {
    use ovstorage_plugin::{BackendFactory as _, LayerConfig, StatRequest};
    use ovstorage_plugin_gcs::GcsLayerFactory;

    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::json(
        "200 OK",
        OBJECT_BODY,
    )));
    let mut config = LayerConfig::new();
    config.insert(
        "anonymous_fallback".into(),
        ConfigValue::Toml("anonymous_fallback = [\"gs\"]\n".into()),
    );
    config.insert(
        ovstorage_plugin::content_cache::URL_KEY.into(),
        ConfigValue::String(proxy.endpoint().into()),
    );
    let layer = GcsLayerFactory::default()
        .create_backend("gcs", &config, None)
        .await
        .expect("fallback layer builds without a connection");
    layer
        .stat(
            ovstorage_plugin::Request::new(StatRequest {
                address: ovstorage_plugin::address::parse("gs://assets/models/scene.usd").unwrap(),
                options: StatOptions::default(),
            }),
            None,
        )
        .await
        .expect("anonymous metadata reaches the configured cache");
    let requests = proxy.requests();
    assert_eq!(requests.len(), 1);
    assert!(request_has_header(
        &requests[0],
        "Cache-Control",
        "no-cache, no-store"
    ));
    assert!(
        !request_header_names(&requests[0])
            .iter()
            .any(|name| name.eq_ignore_ascii_case("authorization"))
    );
}
