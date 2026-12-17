// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Hermetic wire coverage for S3 content-cache client selection, and for the
//! cache-routing contract of the data path once the host's redirect follower
//! is composed over this backend.

use crate::support;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt as _;
use ovstorage_plugin::content_cache::{RETRY_MAX_ATTEMPTS, header_name_survives_proxy};
use ovstorage_plugin::{
    AccessOps, BackendFactory, BackendId, Body, CancellationToken, ConfigValue,
    ConnectionAuthState, ConnectionKey, ConnectionRequest, ContinueWriteRequest, DeleteOptions,
    Error, ErrorCode, Layer, LayerConfig, LayerConnectionRequest, LayerHandle, LayerKindDescriptor,
    LayerType, ListOptions, ReadOptions, ReadRequest, ReadResult, Request, ResolvedTarget,
    SecretBundle, SecretBytes, SecretValue, StatOptions, StatRequest,
    UpdateConnectionCredentialsRequest, Url, UserMetadata, WrapperFactory, WriteOptions,
    WriteRedirectBatch, WriteRequest, WriteResult, WriteStep, address,
};
use ovstorage_plugin_http::RedirectFollowerWrapperFactory;
use ovstorage_plugin_s3::{AwsCredentials, S3Backend, S3LayerFactory};
use ovstorage_plugin_test::{
    CannedHttpResponse, ProxyMode, ScriptedForwardProxy, ScriptedHttpServer, UpstreamCacheStatus,
    request_has_header, request_header_names, request_target,
};
use support::minio_sigv4::{
    ACCESS_KEY, BUCKET, FakeMinio, REGION, RecordedRequest, SECRET_KEY, send_raw,
};

const OBJECT: &str = "models/scene.usd";

/// The presign epoch, in seconds, that read presigns are aligned to when a
/// cache is configured (`DEFAULT_PRESIGN_TTL_SECS` in the plugin). Two reads
/// inside one epoch mint the identical URL; a test that straddles a boundary
/// cannot expect a `HIT`, so each one records the epoch before and after.
const PRESIGN_EPOCH_SECS: u64 = 300;

fn credentials() -> AwsCredentials {
    AwsCredentials {
        access_key_id: ACCESS_KEY.into(),
        secret_access_key: SECRET_KEY.into(),
        session_token: None,
    }
}

fn configured_backend(endpoint: &str, proxy_endpoint: &str) -> S3Backend {
    configured_backend_with_tls_verify(endpoint, proxy_endpoint, true)
}

fn configured_backend_with_tls_verify(
    endpoint: &str,
    proxy_endpoint: &str,
    tls_verify: bool,
) -> S3Backend {
    let config = cache_config(endpoint, proxy_endpoint, tls_verify);
    let parsed = ovstorage_plugin_s3::__test_only_parse_config(&config)
        .expect("content-cache S3 config parses");
    S3Backend::with_credentials(parsed, credentials()).expect("content-cache S3 backend builds")
}

/// The flat connection config for a path-style custom endpoint with a content
/// cache: what a host stamps onto an S3 connection from
/// `[ovstorage.content_cache]`.
fn cache_config(
    endpoint: &str,
    proxy_endpoint: &str,
    tls_verify: bool,
) -> HashMap<String, ConfigValue> {
    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String(BUCKET.into()));
    config.insert("region".into(), ConfigValue::String(REGION.into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint.into()));
    config.insert(
        "compatibility_profile".into(),
        ConfigValue::String("custom".into()),
    );
    config.insert("force_path_style".into(), ConfigValue::Bool(true));
    config.insert(
        ovstorage_plugin::content_cache::URL_KEY.into(),
        ConfigValue::String(proxy_endpoint.into()),
    );
    config.insert(
        ovstorage_plugin::content_cache::TLS_VERIFY_KEY.into(),
        ConfigValue::Bool(tls_verify),
    );
    config
}

fn object_address(key: &str) -> Url {
    address::parse(&format!("s3://{BUCKET}/{key}")).expect("S3 address parses")
}

/// The target `S3Layer` resolves an address to before delegating to the backend.
fn resolved(address: &Url) -> ResolvedTarget {
    ResolvedTarget {
        backend_id: BackendId(format!("s3:s3://{BUCKET}/")),
        resolved_address: address.clone(),
    }
}

fn target(key: &str) -> ResolvedTarget {
    resolved(&object_address(key))
}

fn header_value<'a>(raw: &'a str, name: &str) -> Option<&'a str> {
    raw.lines().skip(1).find_map(|line| {
        let (found, value) = line.split_once(':')?;
        found.eq_ignore_ascii_case(name).then_some(value.trim())
    })
}

fn head_response() -> CannedHttpResponse {
    CannedHttpResponse::new("200 OK", "")
        .with_header("ETag", "\"scene-etag\"")
        .with_header("Last-Modified", "Thu, 03 Sep 2026 00:00:00 GMT")
        .with_header("x-amz-request-id", "fixture-request")
}

#[tokio::test]
async fn stat_is_signed_absolute_form_metadata_with_strict_headers() {
    let origin = FakeMinio::spawn_strict_closing_connections();
    origin.seed_object(OBJECT, b"proxy-verified-metadata".to_vec());
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    })
    .strip_unsafe_header_names(true);

    let logical_https_endpoint = origin.endpoint().replacen("http://", "https://", 1);
    let backend = configured_backend(&logical_https_endpoint, proxy.endpoint());

    backend
        .stat(target(OBJECT), StatOptions::default(), None)
        .await
        .expect("metadata request succeeds through the strict proxy");

    let proxied = proxy.requests();
    assert_eq!(proxied.len(), 1, "one metadata request reaches the proxy");
    let request = &proxied[0];
    let transmitted_target = format!(
        "{}/{BUCKET}/{OBJECT}",
        logical_https_endpoint.replacen("https://", "http://", 1)
    );
    assert_eq!(
        request_target(request),
        Some(transmitted_target.as_str()),
        "the proxy receives the signed HTTPS origin URL only after its transmit-time cleartext rewrite"
    );
    assert!(
        header_value(request, "Authorization")
            .is_some_and(|value| value.starts_with("AWS4-HMAC-SHA256 ")),
        "SigV4 authorization survives proxy routing: {request}"
    );
    assert!(request_has_header(
        request,
        "Cache-Control",
        "no-cache, no-store"
    ));
    assert!(
        request_header_names(request)
            .iter()
            .all(|name| header_name_survives_proxy(name)),
        "metadata request contains a proxy-unsafe header name: {request}"
    );
    assert_eq!(
        origin.requests().len(),
        1,
        "strict filtering still permits the request"
    );
    let relayed = origin.requests();
    let relayed = relayed.last().expect("FakeMinio records the relayed HEAD");
    assert_eq!(relayed.method, "HEAD");
    assert_eq!(relayed.path, format!("/{BUCKET}/{OBJECT}"));
    assert_eq!(relayed.status, 200, "FakeMinio accepts the proxied HEAD");
    assert_eq!(relayed.header("Cache-Control"), Some("no-cache, no-store"));
    let authorization = relayed
        .header("Authorization")
        .expect("the relay preserves the signed authorization header");
    assert!(authorization.starts_with("AWS4-HMAC-SHA256 "));
    let signed_headers = authorization
        .split(',')
        .find_map(|parameter| parameter.trim().strip_prefix("SignedHeaders="))
        .expect("Authorization names its signed headers");
    assert!(
        signed_headers.split(';').any(|name| name == "host"),
        "the negative control mutates a signed header"
    );
    assert!(
        origin.rejections().is_empty(),
        "FakeMinio reports no signature rejection"
    );

    let mut tampered_headers = relayed.headers.clone();
    let host = tampered_headers
        .iter_mut()
        .find(|(name, _)| name.eq_ignore_ascii_case("host"))
        .expect("signed HEAD carries Host");
    host.1 = "tampered.example.test".to_string();
    let replay_target = if relayed.query.is_empty() {
        relayed.path.clone()
    } else {
        format!("{}?{}", relayed.path, relayed.query)
    };
    let (status, response) = send_raw(
        origin.endpoint(),
        &relayed.method,
        &replay_target,
        &tampered_headers,
        &relayed.body,
    );
    assert_eq!(
        status, 403,
        "FakeMinio rejects a mutated signed Host: {response}"
    );
    assert_eq!(
        origin.rejections().len(),
        1,
        "the negative replay proves Authorization verification is active"
    );
}

/// storage-core's proxy job shape: an HTTPS cache endpoint presenting a
/// certificate nothing trusts, with proxy-hop verification switched off. The
/// relaxation must reach exactly one client, the cache-routed metadata client
/// whose only TLS peer is the proxy: the direct client still refuses the same
/// certificate, and with verification left on the cache client refuses it too.
#[tokio::test]
async fn https_cache_with_tls_verify_off_is_scoped_to_the_proxy_hop() {
    let origin = FakeMinio::spawn_strict_closing_connections();
    origin.seed_object(OBJECT, b"tls-relaxed-metadata".to_vec());
    let proxy = ScriptedForwardProxy::spawn_https(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    });
    let logical_https_endpoint = origin.endpoint().replacen("http://", "https://", 1);
    let backend =
        configured_backend_with_tls_verify(&logical_https_endpoint, proxy.endpoint(), false);

    backend
        .stat(target(OBJECT), StatOptions::default(), None)
        .await
        .expect("metadata request succeeds through the unverified HTTPS proxy");
    let proxied = proxy.requests();
    assert_eq!(proxied.len(), 1, "one metadata request reaches the proxy");
    let transmitted_target = format!(
        "{}/{BUCKET}/{OBJECT}",
        logical_https_endpoint.replacen("https://", "http://", 1)
    );
    assert_eq!(
        request_target(&proxied[0]),
        Some(transmitted_target.as_str()),
        "the TLS proxy hop still carries the absolute-form cleartext target"
    );
    assert!(
        header_value(&proxied[0], "Authorization")
            .is_some_and(|value| value.starts_with("AWS4-HMAC-SHA256 ")),
        "SigV4 authorization survives the dedicated connector: {}",
        proxied[0]
    );
    assert_eq!(
        origin.requests().len(),
        1,
        "the proxy relays the HEAD to the origin"
    );
    assert!(
        origin.rejections().is_empty(),
        "FakeMinio accepts the SigV4 signature relayed through the TLS proxy"
    );

    // The direct client is untouched: a write addressed to the same self-signed
    // HTTPS authority fails its handshake before any request is sent.
    let direct = configured_backend_with_tls_verify(proxy.endpoint(), proxy.endpoint(), false);
    let error = direct
        .write(
            target(OBJECT),
            b"direct".to_vec(),
            WriteOptions::default(),
            None,
        )
        .await
        .expect_err("the direct client still verifies origin certificates");
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_tls_verification_failure(&error);
    assert_eq!(
        proxy.hits(),
        1,
        "the rejected direct handshake never becomes an HTTP request"
    );

    // With verification left on, the cache client refuses the same endpoint.
    let strict =
        configured_backend_with_tls_verify(&logical_https_endpoint, proxy.endpoint(), true);
    let error = strict
        .stat(target(OBJECT), StatOptions::default(), None)
        .await
        .expect_err("default proxy-hop verification rejects the fixture certificate");
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_tls_verification_failure(&error);
    assert_eq!(
        proxy.hits(),
        1,
        "verification fails before an HTTP request reaches the proxy"
    );
}

/// The negative controls must fail for the reason under test, a rejected
/// certificate, not for an unrelated transport reason such as an ambient
/// `HTTPS_PROXY` in the environment.
fn assert_tls_verification_failure(error: &ovstorage_plugin::Error) {
    let message = error.message();
    assert!(
        message.contains("InvalidCertificate") || message.contains("certificate"),
        "expected a certificate verification failure, got: {message}"
    );
}

/// A refused HTTPS proxy is a transient failure on the dedicated connector,
/// with no fallback to the origin.
#[tokio::test]
async fn unavailable_https_proxy_with_tls_verify_off_is_transient_without_origin_fallback() {
    let origin = ScriptedHttpServer::spawn(head_response());
    let proxy_endpoint = ScriptedForwardProxy::spawn_down().replacen("http://", "https://", 1);
    let logical_https_endpoint = origin.endpoint().replacen("http://", "https://", 1);
    let backend =
        configured_backend_with_tls_verify(&logical_https_endpoint, &proxy_endpoint, false);

    let err = backend
        .stat(target(OBJECT), StatOptions::default(), None)
        .await
        .expect_err("a down content cache must fail metadata instead of using the origin");

    assert_eq!(err.code(), ErrorCode::Transient);
    assert_eq!(origin.hits(), 0, "metadata has no direct-origin fallback");
}

/// The anonymous (unsigned) metadata client rides the same dedicated connector.
#[tokio::test]
async fn anonymous_stat_through_an_unverified_https_proxy_is_absolute_form_and_unsigned() {
    // A canned public-bucket HEAD answer: FakeMinio's strict mode refuses
    // unsigned requests and its default mode keeps connections open, which
    // stalls the relay fixture on a bodiless HEAD.
    let origin = ScriptedHttpServer::spawn(head_response());
    let proxy = ScriptedForwardProxy::spawn_https(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    });
    let logical_https_endpoint = origin.endpoint().replacen("http://", "https://", 1);
    let backend =
        anonymous_backend_with_tls_verify(&logical_https_endpoint, proxy.endpoint(), false);

    backend
        .stat(target(OBJECT), StatOptions::default(), None)
        .await
        .expect("anonymous metadata request succeeds through the unverified HTTPS proxy");

    let proxied = proxy.requests();
    assert_eq!(proxied.len(), 1, "one metadata request reaches the proxy");
    let transmitted_target = format!(
        "{}/{BUCKET}/{OBJECT}",
        logical_https_endpoint.replacen("https://", "http://", 1)
    );
    assert_eq!(
        request_target(&proxied[0]),
        Some(transmitted_target.as_str()),
        "the anonymous request is absolute-form cleartext over the TLS proxy hop"
    );
    assert!(
        header_value(&proxied[0], "Authorization").is_none(),
        "anonymous requests carry no signature: {}",
        proxied[0]
    );
}

/// Presigning never touches the dedicated connector either: the redirect keeps
/// its `https://` origin form and the proxy sees nothing.
#[tokio::test]
async fn read_presign_with_tls_verify_off_keeps_https_and_bypasses_the_proxy() {
    let proxy = ScriptedForwardProxy::spawn_https(ProxyMode::Canned(CannedHttpResponse::new(
        "500 Internal Server Error",
        "presigning must not transmit",
    )));
    let backend =
        configured_backend_with_tls_verify("https://origin.example.test", proxy.endpoint(), false);

    let ReadResult::Redirect(redirect) = backend
        .read(target(OBJECT), ReadOptions::default(), None)
        .await
        .expect("read presign succeeds on the direct client")
    else {
        panic!("S3 read must return a redirect");
    };

    let url = address::parse(&redirect.request.url).expect("presigned URL parses");
    assert_eq!(url.scheme(), "https");
    assert_eq!(url.host_str(), Some("origin.example.test"));
    assert!(
        url.query_pairs()
            .any(|(name, value)| name == "X-Amz-Signature" && !value.is_empty()),
        "read URL carries a SigV4 query signature: {url}"
    );
    assert_eq!(proxy.hits(), 0, "presigning performs no proxy request");
}

fn anonymous_backend_with_tls_verify(
    endpoint: &str,
    proxy_endpoint: &str,
    tls_verify: bool,
) -> S3Backend {
    let config = cache_config(endpoint, proxy_endpoint, tls_verify);
    let parsed = ovstorage_plugin_s3::__test_only_parse_config(&config)
        .expect("content-cache S3 config parses");
    S3Backend::anonymous(parsed).expect("anonymous content-cache S3 backend builds")
}

#[tokio::test]
async fn read_presign_keeps_the_configured_https_scheme_and_bypasses_proxy() {
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
        "500 Internal Server Error",
        "presigning must not transmit",
    )));
    let backend = configured_backend("https://origin.example.test", proxy.endpoint());

    let ReadResult::Redirect(redirect) = backend
        .read(target(OBJECT), ReadOptions::default(), None)
        .await
        .expect("read presign succeeds on the direct client")
    else {
        panic!("S3 read must return a redirect");
    };

    let url = address::parse(&redirect.request.url).expect("presigned URL parses");
    assert_eq!(url.scheme(), "https");
    assert_eq!(url.host_str(), Some("origin.example.test"));
    assert!(
        url.query_pairs()
            .any(|(name, value)| name == "X-Amz-Signature" && !value.is_empty()),
        "read URL carries a SigV4 query signature: {url}"
    );
    assert_eq!(proxy.hits(), 0, "presigning performs no proxy request");
}

/// With a content cache configured, every read of one object within a 300 s
/// epoch mints the identical presigned URL: `X-Amz-Date` is the epoch start and
/// `X-Amz-Expires` spans two epochs, so a cache keyed on the request URI serves
/// repeat reads instead of storing one entry per signing second. Without a
/// cache the presign keeps its per-request date and 300 s lifetime.
#[tokio::test]
async fn read_presigns_are_epoch_aligned_only_when_a_cache_is_configured() {
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
        "500 Internal Server Error",
        "presigning must not transmit",
    )));
    let cached = configured_backend("https://origin.example.test", proxy.endpoint());

    let epoch_before = presign_epoch();
    let first = presigned_read(&cached).await;
    let second = presigned_read(&cached).await;
    let epoch_after = presign_epoch();

    let url = address::parse(&first.request.url).expect("presigned URL parses");
    let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(
        query.get("X-Amz-Expires").map(String::as_str),
        Some("600"),
        "the cached presign is valid for two epochs: {url}"
    );
    let signed_at = query.get("X-Amz-Date").expect("presign carries X-Amz-Date");
    let signed_secs = amz_date_to_unix_secs(signed_at);
    assert_eq!(
        signed_secs % PRESIGN_EPOCH_SECS,
        0,
        "X-Amz-Date is the start of the 300 s epoch: {signed_at}"
    );
    assert_eq!(
        first.expires_at,
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(signed_secs + 600),
        "the redirect expiry is the end of the aligned window"
    );
    if epoch_before == epoch_after {
        assert_eq!(
            first.request.url, second.request.url,
            "two reads inside one epoch mint the identical URL"
        );
    }

    let direct = direct_backend("https://origin.example.test");
    let plain = presigned_read(&direct).await;
    let plain_url = address::parse(&plain.request.url).expect("presigned URL parses");
    let plain_query: HashMap<_, _> = plain_url.query_pairs().into_owned().collect();
    assert_eq!(
        plain_query.get("X-Amz-Expires").map(String::as_str),
        Some("300"),
        "without a cache the presign keeps its per-request lifetime: {plain_url}"
    );
    assert_eq!(proxy.hits(), 0, "presigning performs no proxy request");
}

fn direct_backend(endpoint: &str) -> S3Backend {
    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String(BUCKET.into()));
    config.insert("region".into(), ConfigValue::String(REGION.into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint.into()));
    config.insert(
        "compatibility_profile".into(),
        ConfigValue::String("custom".into()),
    );
    config.insert("force_path_style".into(), ConfigValue::Bool(true));
    let parsed =
        ovstorage_plugin_s3::__test_only_parse_config(&config).expect("direct S3 config parses");
    S3Backend::with_credentials(parsed, credentials()).expect("direct S3 backend builds")
}

async fn presigned_read(backend: &S3Backend) -> ovstorage_plugin::ReadRedirect {
    presigned_read_with(backend, ReadOptions::default()).await
}

async fn presigned_read_with(
    backend: &S3Backend,
    options: ReadOptions,
) -> ovstorage_plugin::ReadRedirect {
    match backend
        .read(target(OBJECT), options, None)
        .await
        .expect("read presign succeeds on the direct client")
    {
        ReadResult::Redirect(redirect) => redirect,
        other => panic!("S3 read must return a redirect, got {other:?}"),
    }
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock is after the Unix epoch")
        .as_secs()
}

/// The presign epoch the clock is in right now.
fn presign_epoch() -> u64 {
    unix_now_secs() / PRESIGN_EPOCH_SECS
}

/// Decode SigV4's `YYYYMMDDTHHMMSSZ` timestamp.
fn amz_date_to_unix_secs(value: &str) -> u64 {
    use time::PrimitiveDateTime;
    use time::macros::format_description;
    PrimitiveDateTime::parse(
        value,
        format_description!("[year][month][day]T[hour][minute][second]Z"),
    )
    .unwrap_or_else(|err| panic!("X-Amz-Date {value:?} is not a SigV4 timestamp: {err}"))
    .assume_utc()
    .unix_timestamp()
    .try_into()
    .expect("X-Amz-Date is after the Unix epoch")
}

#[tokio::test]
async fn write_put_reaches_the_origin_directly() {
    let origin = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("200 OK", "")
            .with_header("ETag", "\"written-etag\"")
            .with_header("x-amz-request-id", "fixture-request"),
    );
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    });
    let backend = configured_backend(origin.endpoint(), proxy.endpoint());
    let payload = b"direct-write".to_vec();

    backend
        .write(
            target(OBJECT),
            payload.clone(),
            WriteOptions::default(),
            None,
        )
        .await
        .expect("direct S3 write succeeds");

    assert_eq!(
        proxy.hits(),
        0,
        "writes bypass the configured content cache"
    );
    assert_eq!(origin.hits(), 1, "the origin receives the direct PUT");
    let requests = origin.requests();
    let request = &requests[0];
    let target = request_target(request).expect("direct PUT has a request target");
    let path = target.split_once('?').map_or(target, |(path, _query)| path);
    assert_eq!(
        path,
        format!("/{BUCKET}/{OBJECT}"),
        "the SDK operation query marker does not change the origin path"
    );
    assert!(request.starts_with("PUT "), "write uses PUT: {request}");
    assert!(request.ends_with(std::str::from_utf8(&payload).unwrap()));
    assert!(
        header_value(request, "Authorization")
            .is_some_and(|value| value.starts_with("AWS4-HMAC-SHA256 ")),
        "direct write remains signed"
    );
}

#[tokio::test]
async fn unavailable_proxy_is_transient_without_origin_fallback() {
    let origin = ScriptedHttpServer::spawn(head_response());
    let proxy_endpoint = ScriptedForwardProxy::spawn_down();
    let logical_https_endpoint = origin.endpoint().replacen("http://", "https://", 1);
    let backend = configured_backend(&logical_https_endpoint, &proxy_endpoint);

    let err = backend
        .stat(target(OBJECT), StatOptions::default(), None)
        .await
        .expect_err("a down content cache must fail metadata instead of using the origin");

    assert_eq!(err.code(), ErrorCode::Transient);
    assert_eq!(origin.hits(), 0, "metadata has no direct-origin fallback");
}

/// A cache fetches what it is sent with a scheme of its own choosing, and a
/// plain-`http` origin looks the same on the proxy hop as a rewritten `https`
/// one, so no cache can reach it reliably. An `http://` endpoint (MinIO, say)
/// therefore never meets the cache: here the cache is down, and both the
/// metadata client's stat and the follower's presigned read still succeed,
/// straight from the origin.
#[tokio::test]
async fn a_plain_http_endpoint_goes_direct_while_a_cache_is_configured() {
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(head_response()),
        Some(CannedHttpResponse::new("200 OK", "plain-http bytes").with_header("ETag", "\"e\"")),
    ]);
    let proxy_endpoint = ScriptedForwardProxy::spawn_down();
    let backend = Arc::new(configured_backend(origin.endpoint(), &proxy_endpoint));

    backend
        .stat(target(OBJECT), StatOptions::default(), None)
        .await
        .expect("a plain-http endpoint's stat goes direct");
    let stack = follower_over(Arc::clone(&backend), Some(&proxy_endpoint)).await;
    let bytes = read_all(&stack, OBJECT, ReadOptions::default())
        .await
        .expect("a plain-http presign is followed direct");
    assert_eq!(bytes, b"plain-http bytes");

    let requests = origin.requests();
    assert_eq!(requests.len(), 2, "{requests:#?}");
    assert!(requests[0].starts_with("HEAD /"), "{}", requests[0]);
    assert!(requests[1].starts_with("GET /"), "{}", requests[1]);
    for request in &requests {
        assert!(
            header_value(request, "Cache-Control").is_none(),
            "the direct clients stamp no cache policy: {request}"
        );
    }
}

/// Presigning is local: a read mints its URL without a request, so a
/// connection whose metadata does take the cache (an `https` endpoint) still
/// sends nothing through it. The seed write is direct and has to reach the
/// plaintext fake, so it goes through a second connection on the fake's own
/// scheme; SigV4 signs the host, not the scheme, so the reader's presign
/// verifies at the fake all the same.
#[tokio::test]
async fn cache_configured_presigned_get_survives_fake_minio_verification() {
    let fake = FakeMinio::spawn();
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
        "500 Internal Server Error",
        "presigning must stay direct",
    )));
    let logical_https_endpoint = fake.endpoint().replacen("http://", "https://", 1);
    let backend = configured_backend(&logical_https_endpoint, proxy.endpoint());
    let writer = configured_backend(fake.endpoint(), proxy.endpoint());
    let payload = b"strictly-verified-get".to_vec();
    writer
        .write(
            target(OBJECT),
            payload.clone(),
            WriteOptions::default(),
            None,
        )
        .await
        .expect("seed object reaches FakeMinio directly");

    let ReadResult::Redirect(redirect) = backend
        .read(target(OBJECT), ReadOptions::default(), None)
        .await
        .expect("cache-configured read mints a direct presign")
    else {
        panic!("S3 read must return a redirect");
    };
    assert!(
        redirect.request.url.starts_with(&logical_https_endpoint),
        "the presigned URL retains the configured origin scheme and authority"
    );
    let url = address::parse(&redirect.request.url).expect("presigned URL parses");
    assert!(
        url.query_pairs().any(|(name, _)| name == "X-Amz-Signature"),
        "the URL carries a SigV4 signature"
    );
    let target = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    };
    let host = url.host_str().expect("presigned host");
    let port = url.port_or_known_default().expect("presigned port");
    let mut headers = vec![("Host".to_string(), format!("{host}:{port}"))];
    headers.extend(redirect.request.headers.iter().cloned());
    let (status, response) = send_raw(
        fake.endpoint(),
        &redirect.request.method,
        &target,
        &headers,
        b"",
    );

    assert_eq!(
        status, 200,
        "FakeMinio accepts the presigned GET: {response}"
    );
    assert!(response.ends_with(std::str::from_utf8(&payload).unwrap()));
    assert!(fake.rejections().is_empty(), "the signature remains intact");
    assert_eq!(
        proxy.hits(),
        0,
        "writes and presigning both bypass the proxy"
    );
}

// === Retry budget through the cache ===

fn bad_gateway() -> CannedHttpResponse {
    CannedHttpResponse::new("502 Bad Gateway", "")
}

async fn retrying_metadata(backend: S3Backend) -> LayerHandle {
    ovstorage_plugin_core::RetryWrapperFactory
        .create_wrapper(
            "retry",
            &LayerConfig::from([
                (
                    "max_attempts".into(),
                    ConfigValue::Int(RETRY_MAX_ATTEMPTS.into()),
                ),
                ("initial_delay_ms".into(), ConfigValue::Int(0)),
            ]),
            Arc::new(S3BackendLayer {
                backend: Arc::new(backend),
            }),
            None,
        )
        .await
        .unwrap()
}

fn stat_request() -> Request<StatRequest> {
    Request::new(StatRequest {
        address: address::parse(&format!("s3://{BUCKET}/{OBJECT}")).unwrap(),
        options: StatOptions::default(),
    })
}

/// The host owns retries on both cache and direct routes.
#[tokio::test]
async fn host_retries_cache_metadata_without_multiplying_plugin_attempts() {
    let flaky_origin =
        ScriptedHttpServer::spawn_sequence(vec![Some(bad_gateway()), Some(head_response())]);
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: flaky_origin.endpoint().to_string(),
    });
    let logical_https_endpoint = flaky_origin.endpoint().replacen("http://", "https://", 1);
    let backend = configured_backend(&logical_https_endpoint, proxy.endpoint());

    retrying_metadata(backend)
        .await
        .stat(stat_request(), None)
        .await
        .expect("the host attempt after the 502 is served");

    assert_eq!(proxy.hits(), 2, "exactly one retry follows the 502");
    assert_eq!(flaky_origin.hits(), 2, "both attempts reached the origin");
    for request in proxy.requests() {
        assert!(
            header_value(&request, "Authorization")
                .is_some_and(|value| value.starts_with("AWS4-HMAC-SHA256 ")),
            "every attempt is signed afresh: {request}"
        );
        assert!(
            request_has_header(&request, "Cache-Control", "no-cache, no-store"),
            "every attempt keeps the metadata policy: {request}"
        );
    }

    let direct_origin =
        ScriptedHttpServer::spawn_sequence(vec![Some(bad_gateway()), Some(head_response())]);
    let direct = direct_backend(direct_origin.endpoint());
    let error = direct
        .stat(target(OBJECT), StatOptions::default(), None)
        .await
        .expect_err("the direct client reports the 502 once");
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(
        direct_origin.hits(),
        1,
        "plugins never retry internally on the direct path; the host's retry layer owns it"
    );
}

#[tokio::test]
async fn cache_metadata_spends_only_the_host_attempt_budget() {
    let origin = ScriptedHttpServer::spawn(head_response());
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(bad_gateway()));
    let logical_https_endpoint = origin.endpoint().replacen("http://", "https://", 1);
    let layer = retrying_metadata(configured_backend(
        &logical_https_endpoint,
        proxy.endpoint(),
    ))
    .await;
    assert_eq!(
        layer.stat(stat_request(), None).await.unwrap_err().code(),
        ErrorCode::Transient
    );
    assert_eq!(proxy.hits(), RETRY_MAX_ATTEMPTS as usize);
    assert_eq!(origin.hits(), 0);
}

#[tokio::test]
async fn black_holed_cache_metadata_is_bounded_without_origin_fallback() {
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let received = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = received.clone();
    let server = tokio::spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut header = Vec::new();
            let mut byte = [0];
            while !header.ends_with(b"\r\n\r\n") {
                if socket.read(&mut byte).await.unwrap_or(0) == 0 {
                    break;
                }
                header.push(byte[0]);
            }
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            sockets.push(socket);
        }
    });
    let origin = ScriptedHttpServer::spawn(head_response());
    let logical_https_endpoint = origin.endpoint().replacen("http://", "https://", 1);
    let layer = retrying_metadata(configured_backend(&logical_https_endpoint, &endpoint)).await;
    tokio::time::pause();
    let call = tokio::spawn(async move { layer.stat(stat_request(), None).await });
    for attempt in 1..=RETRY_MAX_ATTEMPTS {
        // Keep the runtime runnable while polling real loopback IO so its
        // paused clock advances only when this test explicitly advances it.
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while received.load(std::sync::atomic::Ordering::SeqCst) < attempt as usize {
            assert!(
                std::time::Instant::now() < until,
                "attempt {attempt} never reached the proxy"
            );
            assert!(
                !call.is_finished(),
                "request finished before attempt {attempt}"
            );
            tokio::task::yield_now().await;
            if attempt > 1 {
                // RetryWrapper awaits even a zero-duration backoff. Tokio's
                // timer wheel needs another tick after the timeout is polled.
                tokio::time::advance(Duration::from_millis(1)).await;
            }
        }
        tokio::time::advance(Duration::from_secs(59)).await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            received.load(std::sync::atomic::Ordering::SeqCst),
            attempt as usize,
            "metadata must retain its 60s budget"
        );
        assert!(!call.is_finished());
        tokio::time::advance(Duration::from_millis(1010)).await;
    }
    let error = call.await.unwrap().unwrap_err();
    server.abort();
    assert_eq!(error.code(), ErrorCode::DeadlineExceeded);
    assert_eq!(
        received.load(std::sync::atomic::Ordering::SeqCst),
        RETRY_MAX_ATTEMPTS as usize
    );
    assert_eq!(origin.hits(), 0);
}

// === Promotion evidence through the cache ===

const EMPTY_LIST_BODY: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
    <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
    <Name>bkt</Name><Prefix></Prefix><KeyCount>0</KeyCount>\
    <MaxKeys>1</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>";

fn credentials_bundle(access_key_id: &str) -> SecretBundle {
    let mut bundle = SecretBundle::default();
    bundle.fields.insert(
        "aws_access_key_id".into(),
        SecretValue::Bytes(SecretBytes(access_key_id.as_bytes().to_vec())),
    );
    bundle.fields.insert(
        "aws_secret_access_key".into(),
        SecretValue::Bytes(SecretBytes(SECRET_KEY.as_bytes().to_vec())),
    );
    bundle
}

/// A key pair carrying a field outside the credential schema: it resolves,
/// so the layer hands it to the connection set, and `obtain` refuses it there
/// without sending a request.
fn unobtainable_bundle() -> SecretBundle {
    let mut bundle = credentials_bundle("AKIAREFUSED");
    bundle.fields.insert(
        "not_a_credential_field".into(),
        SecretValue::Bytes(SecretBytes(b"x".to_vec())),
    );
    bundle
}

async fn auth_state_of(layer: &LayerHandle) -> ConnectionAuthState {
    let (snapshot, _) = layer
        .list_connections(&ovstorage_plugin::Extensions::new(), None)
        .await
        .expect("the connection list");
    snapshot.connections[0].auth_state.clone()
}

/// Credential verification goes direct to the configured endpoint, never
/// through the cache. The verify passes any 2xx and any transport failure, so
/// a cached `200` or a dead proxy answering for the origin would pass a key
/// the origin refuses.
///
/// The endpoint is `https`, so the connection's metadata does take the cache
/// and the verify is the one request that must not. A direct request to it
/// cannot complete a TLS handshake against a loopback fixture, so the verify
/// passes leniently either way; which listener it reached is the proof. That
/// the origin's refusal rejects the key is `layer_connection_lifecycle`'s
/// `SignatureDoesNotMatch` coverage.
#[tokio::test]
async fn credential_verify_goes_direct_and_is_never_decided_by_the_cache() {
    let hit = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::xml(
        "200 OK",
        EMPTY_LIST_BODY,
    )))
    .inject_header("X-Cache-Status", "HIT");
    let down = ScriptedForwardProxy::spawn_down();
    for (label, proxy) in [
        ("a cached 200", hit.endpoint()),
        ("a down proxy", down.as_str()),
    ] {
        let origin = ScriptedForwardProxy::spawn_refusing();
        let logical_https_endpoint = origin.endpoint().replacen("http://", "https://", 1);
        let layer = S3LayerFactory::default()
            .create_backend("s3", &LayerConfig::new(), None)
            .await
            .expect("an empty S3 layer");

        layer
            .probe(
                Request::new(LayerConnectionRequest {
                    target: "s3".into(),
                    connection: ConnectionRequest {
                        backend_kind: "s3".into(),
                        config: cache_config(&logical_https_endpoint, proxy, true),
                        credentials: credentials_bundle(ACCESS_KEY),
                        persist: false,
                        display_name: None,
                    },
                }),
                None,
            )
            .await
            .expect("a probe reports its verdict on the row");

        assert_eq!(
            origin.accepts(),
            1,
            "{label}: the verify connected to the endpoint itself"
        );
    }
    assert_eq!(hit.hits(), 0, "the verify never reached the cache");
}

/// A layer whose one cache-routed connection is parked with a working key in
/// its live cell: registered on `ACCESS_KEY`, then handed a rotation that
/// fails. The rotation parks the connection, nothing clears the cell, so its
/// next signed request is served — the shape in which a served request may
/// promote the connection.
///
/// The endpoint is the `https` spelling of a port that refuses connections:
/// only an `https` origin takes the cache route, and the relay behind
/// `proxy_endpoint` answers for it whatever authority a request names. The
/// direct verify cannot reach a loopback origin over TLS, so the registration
/// passes it leniently on the refused connect, and the rotation is refused
/// before any request ([`unobtainable_bundle`]).
async fn parked_layer_through_cache(proxy_endpoint: &str) -> LayerHandle {
    let endpoint = ScriptedForwardProxy::spawn_down().replacen("http://", "https://", 1);
    let layer = S3LayerFactory::default()
        .create_backend("s3", &LayerConfig::new(), None)
        .await
        .expect("an empty S3 layer");
    let connection = layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "s3".into(),
                connection: ConnectionRequest {
                    backend_kind: "s3".into(),
                    config: cache_config(&endpoint, proxy_endpoint, true),
                    credentials: credentials_bundle(ACCESS_KEY),
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .expect("the good key registers");
    assert!(
        matches!(
            connection.auth_state,
            ConnectionAuthState::Authenticated { .. }
        ),
        "setup: the good key must authenticate, got {:?}",
        connection.auth_state
    );
    let rotation = layer
        .update_connection_credentials(
            Request::new(UpdateConnectionCredentialsRequest {
                key: ConnectionKey {
                    target: "s3".into(),
                    id: connection.id.clone(),
                },
                credentials: unobtainable_bundle(),
            }),
            None,
        )
        .await;
    assert!(
        rotation.is_err(),
        "setup: a refused rotation must fail, got {rotation:?}"
    );
    assert!(
        matches!(
            auth_state_of(&layer).await,
            ConnectionAuthState::AwaitingAuth { .. }
        ),
        "setup: a refused rotation must park the connection"
    );
    layer
}

/// Never latch capability detection on a single response through a cache. A
/// `HIT` is the origin's answer to an EARLIER request, replayed with its
/// `x-amz-request-id` intact, so the origin gate alone would count it — and a
/// promotion is irreversible. The stat is served either way; only the verdict
/// about the credential differs, and only the cache's own status header tells
/// the two responses apart.
#[tokio::test]
async fn a_cache_hit_serves_a_parked_connection_without_promoting_it() {
    for (cache_status, promotes) in [("HIT", false), ("MISS", true)] {
        let origin = ScriptedHttpServer::spawn(head_response());
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
            upstream: origin.endpoint().to_string(),
        })
        .inject_header("X-Cache-Status", cache_status);
        let layer = parked_layer_through_cache(proxy.endpoint()).await;

        layer
            .stat(
                Request::new(StatRequest {
                    address: address::parse(&format!("s3://{BUCKET}/{OBJECT}"))
                        .expect("object address"),
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_or_else(|err| {
                panic!("{cache_status}: a parked connection still serves signed requests: {err:?}")
            });

        assert_eq!(
            proxy.hits(),
            1,
            "{cache_status}: control: the stat went through the cache"
        );
        assert_eq!(
            origin.hits(),
            1,
            "{cache_status}: control: the relay reached the origin"
        );
        let state = auth_state_of(&layer).await;
        if promotes {
            assert!(
                matches!(state, ConnectionAuthState::Authenticated { .. }),
                "a MISS is the origin answering this request and promotes, got {state:?}"
            );
        } else {
            assert!(
                matches!(state, ConnectionAuthState::AwaitingAuth { .. }),
                "a HIT proves nothing about this connection's credential and must not \
                 promote, got {state:?}"
            );
        }
    }
}

// === Header names the cache would drop ===

/// The signed-header list an SDK request's `Authorization` declares.
fn signed_header_names(authorization: &str) -> Vec<&str> {
    authorization
        .split(',')
        .find_map(|parameter| parameter.trim().strip_prefix("SignedHeaders="))
        .map(|list| list.split(';').collect())
        .unwrap_or_default()
}

/// nginx drops request header names outside `[A-Za-z0-9-]`, and an
/// `x-amz-meta-*` key with a `.` in it is exactly such a name: the SDK signs
/// it, the origin never sees it, and the answer is `403 SignatureDoesNotMatch`
/// only when the request happens to go through the cache. This plugin's answer
/// is routing — user metadata travels only on writes, and writes never take
/// the cache — so the direct PUT verifies at the strict origin. The negative
/// control pushes the very same signed request through the stripping proxy to
/// show the fixture catches the defect the routing prevents.
#[tokio::test]
async fn dotted_metadata_keys_stay_on_the_direct_path_the_stripping_proxy_would_break() {
    const DOTTED_HEADER: &str = "x-amz-meta-scene.version";
    let origin = FakeMinio::spawn_strict_closing_connections();
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    })
    .strip_unsafe_header_names(true);
    let backend = configured_backend(origin.endpoint(), proxy.endpoint());
    let mut metadata = UserMetadata::new();
    metadata.insert("scene.version".into(), "3".into());

    backend
        .write(
            target(OBJECT),
            b"annotated".to_vec(),
            WriteOptions {
                user_metadata: Some(metadata),
                ..WriteOptions::default()
            },
            None,
        )
        .await
        .expect("the direct signed PUT verifies at the strict origin");

    assert_eq!(proxy.hits(), 0, "writes never take the content cache");
    let recorded = origin.requests();
    let put = recorded
        .iter()
        .find(|request| request.method == "PUT")
        .expect("FakeMinio records the PUT");
    assert_eq!(put.status, 200);
    assert!(
        origin.rejections().is_empty(),
        "the direct signature verifies"
    );
    assert!(
        !header_name_survives_proxy(DOTTED_HEADER),
        "control: the metadata name is one nginx drops"
    );
    assert_eq!(
        put.header(DOTTED_HEADER),
        Some("3"),
        "the dotted header reached the origin"
    );
    let authorization = put.header("Authorization").expect("the PUT is signed");
    assert!(
        signed_header_names(authorization).contains(&DOTTED_HEADER),
        "control: the SDK signs the dotted header, which is what stripping breaks: {authorization}"
    );

    // Negative control: the same signed request, relayed through the stripping
    // proxy, loses the header its signature covers.
    let absolute_target = if put.query.is_empty() {
        format!("{}{}", origin.endpoint(), put.path)
    } else {
        format!("{}{}?{}", origin.endpoint(), put.path, put.query)
    };
    let (status, response) = send_raw(
        proxy.endpoint(),
        &put.method,
        &absolute_target,
        &put.headers,
        &put.body,
    );
    assert_eq!(
        status, 403,
        "the strict origin refuses the stripped request: {response}"
    );
    let rejections = origin.rejections();
    assert_eq!(rejections.len(), 1, "{rejections:?}");
    assert!(
        rejections[0].contains(DOTTED_HEADER) && rejections[0].contains("ErrUnsignedHeaders"),
        "the refusal names the dropped header: {}",
        rejections[0]
    );
    assert_eq!(
        proxy.hits(),
        1,
        "the negative control is the only request the proxy saw"
    );
}

// === Every metadata-class request rides the cache ===

/// `stat` is not the only metadata request: a directory listing
/// (`ListObjectsV2`) and an access probe (`HeadObject`) are metadata too, and
/// each must reach the strict origin through the cache signed, absolute-form
/// and cleartext, marked `no-cache, no-store`, and carrying only header names
/// nginx keeps — so the stripping mode changes nothing and every signature
/// verifies.
#[tokio::test]
async fn list_stream_and_check_access_ride_the_cache_as_metadata() {
    let origin = FakeMinio::spawn_strict_closing_connections();
    origin.seed_object(OBJECT, b"listed".to_vec());
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    })
    .strip_unsafe_header_names(true);
    let logical_https_endpoint = origin.endpoint().replacen("http://", "https://", 1);
    let backend = configured_backend(&logical_https_endpoint, proxy.endpoint());

    let mut listing = backend
        .list_stream(target("models/"), ListOptions::default(), None)
        .await
        .expect("the listing opens through the cache");
    while let Some(entry) = listing.next().await {
        entry.expect("every listed entry streams");
    }
    let listing_hits = proxy.hits();
    assert!(listing_hits >= 1, "the listing reached the proxy");
    assert!(
        origin
            .requests()
            .iter()
            .any(|request| request.method == "GET" && request.query.contains("list-type=2")),
        "the listing is a ListObjectsV2: {:?}",
        origin.requests()
    );

    let decision = backend
        .check_access(
            target(OBJECT),
            AccessOps {
                read: true,
                ..AccessOps::default()
            },
            None,
        )
        .await
        .expect("the access probe is answered through the cache");
    assert!(decision.allowed, "the seeded object is readable");
    assert_eq!(
        proxy.hits(),
        listing_hits + 1,
        "the object probe is one HEAD"
    );

    let relayed = origin.requests();
    assert_eq!(
        relayed.len(),
        proxy.hits(),
        "every proxied request reached the origin"
    );
    assert!(
        relayed
            .last()
            .is_some_and(|request| request.method == "HEAD"),
        "the probe is a HeadObject: {relayed:?}"
    );
    assert!(
        origin.rejections().is_empty(),
        "every relayed signature verifies: {:?}",
        origin.rejections()
    );
    for request in &relayed {
        assert_eq!(request.status, 200, "{request:?}");
        assert_eq!(
            request.header("Cache-Control"),
            Some("no-cache, no-store"),
            "{request:?}"
        );
    }
    let cleartext_origin = format!("{}/{BUCKET}", origin.endpoint());
    for request in proxy.requests() {
        assert!(
            request_target(&request).is_some_and(|target| target.starts_with(&cleartext_origin)),
            "absolute-form cleartext target after the post-signing scheme flip: {request}"
        );
        assert!(
            header_value(&request, "Authorization")
                .is_some_and(|value| value.starts_with("AWS4-HMAC-SHA256 ")),
            "signed through the cache: {request}"
        );
        assert!(
            request_has_header(&request, "Cache-Control", "no-cache, no-store"),
            "marked with the metadata policy: {request}"
        );
        assert!(
            request_header_names(&request)
                .iter()
                .all(|name| header_name_survives_proxy(name)),
            "a metadata request carries a proxy-unsafe header name: {request}"
        );
    }
}

// === The data path: the host follower over this backend ===

/// This backend as a bare [`Layer`], so the host's real redirect follower can
/// be composed over it the way a stack composes it over `S3Layer`.
///
/// The factory route (`S3LayerFactory` + `add_connection`) cannot serve these
/// tests: its registration probe goes direct to the configured endpoint, and
/// the loopback origin speaks plaintext, so a connection configured with the
/// logical `https://` endpoint that the sign-then-flip contract needs would
/// park before the read under test. This adapter has no probe and delegates
/// the slots the follower reaches exactly as `S3Layer` does, minus the
/// promotion witness those slots also carry. Like `S3Layer`, it declares the
/// content-cache fields and answers `root_info_for` with its own kind, which is
/// how the follower decides that this source's redirects may use the cache.
struct S3BackendLayer {
    backend: Arc<S3Backend>,
}

#[async_trait]
impl Layer for S3BackendLayer {
    fn name(&self) -> &str {
        "s3-backend"
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        LayerKindDescriptor {
            kind: "s3-backend".into(),
            layer_type: LayerType::Backend,
            display_name: "s3-backend".into(),
            description: None,
            config_schema: ovstorage_plugin::content_cache::config_fields(),
            credential_schema: Vec::new(),
            credential_methods: Vec::new(),
            icon: None,
            accepts_connections: false,
            auth_capable: false,
            supports_user_metadata: true,
        }
    }

    async fn root_info_for(
        &self,
        url: &Url,
        _cx: &ovstorage_plugin::Extensions,
        _cancel: Option<CancellationToken>,
    ) -> Result<ovstorage_plugin::RootInfo, Error> {
        Ok(ovstorage_plugin::RootInfo {
            services: Vec::new(),
            services_refreshed_at_unix_nanos: 0,
            reads_in_place: false,
            case_insensitive: false,
            root: url.clone(),
            display_name: None,
            layer_kind: self.descriptor().kind,
            connection_id: None,
            owning_target: None,
            capabilities: ovstorage_plugin::Capabilities::empty(),
            range_read_strategy: ovstorage_plugin::RangeReadStrategy::Native,
            source: ovstorage_plugin::RouteSource::Static {
                layer: ovstorage_plugin::ConfigLayer::Programmatic,
            },
            visible: true,
            visibility: ovstorage_plugin::AddressVisibility::Visible,
            alias_state: None,
            icon: None,
            user_metadata: UserMetadata::new(),
        })
    }

    async fn stat(
        &self,
        request: Request<StatRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ovstorage_plugin::ObjectInfo, Error> {
        self.backend
            .stat(
                resolved(&request.input.address),
                request.input.options,
                cancel,
            )
            .await
    }

    async fn read(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult, Error> {
        let target = resolved(&request.input.address);
        self.backend
            .read(target, request.input.options, cancel)
            .await
    }

    async fn write(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult, Error> {
        let target = resolved(&request.input.address);
        let Body::Bytes(bytes) = request.input.body else {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "the test adapter writes buffered bodies only",
            ));
        };
        self.backend
            .write(target, bytes, request.input.options, cancel)
            .await
    }

    async fn write_redirect(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteRedirectBatch, Error> {
        let target = resolved(&request.input.address);
        self.backend
            .write_redirect(target, request.input.options, cancel)
            .await
    }

    async fn continue_write(
        &self,
        request: Request<ContinueWriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep, Error> {
        let target = resolved(&request.input.address);
        let input = request.input;
        self.backend
            .continue_write(target, input.redirects, input.results, cancel)
            .await
    }
}

/// The follower's layer config as a host stamps it from
/// `[ovstorage.content_cache]`, plus a zero backoff floor so a retry test
/// spends its budget in milliseconds. Neither retry cap is set, so with a
/// cache the follower's own defaults (`RETRY_MAX_ATTEMPTS` attempts under the
/// `RETRY_MAX_DELAY_MS` cap) apply, exactly as in a stack.
fn follower_config(proxy_endpoint: Option<&str>) -> LayerConfig {
    let mut config = LayerConfig::from([("initial_delay_ms".into(), ConfigValue::Int(0))]);
    if let Some(proxy_endpoint) = proxy_endpoint {
        config.insert(
            ovstorage_plugin::content_cache::URL_KEY.into(),
            ConfigValue::String(proxy_endpoint.into()),
        );
    }
    config
}

/// The host's real redirect follower over `backend`: the composition every S3
/// data read travels in a stack, with the cache configured on both halves.
async fn follower_over(backend: Arc<S3Backend>, proxy_endpoint: Option<&str>) -> LayerHandle {
    let inner: LayerHandle = Arc::new(S3BackendLayer { backend });
    RedirectFollowerWrapperFactory
        .create_wrapper("follower", &follower_config(proxy_endpoint), inner, None)
        .await
        .expect("the redirect follower composes over the S3 backend")
}

/// Read `key` through the stack and drain the follower's stream.
async fn read_all(stack: &LayerHandle, key: &str, options: ReadOptions) -> Result<Vec<u8>, Error> {
    let request = Request::new(ReadRequest {
        address: object_address(key),
        options,
    });
    match stack.read(request, None).await? {
        ReadResult::Bytes { bytes, .. } => Ok(bytes),
        ReadResult::Stream { mut stream, .. } => {
            let mut bytes = Vec::new();
            while let Some(chunk) = stream.next().await {
                bytes.extend_from_slice(&chunk?);
            }
            Ok(bytes)
        }
        other => panic!("the follower returned an unexpected read result: {other:?}"),
    }
}

/// Write `bytes` to [`OBJECT`] on the direct client and return the etag the
/// origin answered with.
async fn write_direct(backend: &S3Backend, bytes: &[u8]) -> String {
    backend
        .write(
            target(OBJECT),
            bytes.to_vec(),
            WriteOptions::default(),
            None,
        )
        .await
        .expect("the direct PUT reaches the origin")
        .info
        .etag
        .expect("the PUT answers with an etag")
}

/// One query parameter of a presigned URL.
fn query_value(url: &str, name: &str) -> Option<String> {
    address::parse(url)
        .expect("presigned URL parses")
        .query_pairs()
        .find_map(|(key, value)| (key == name).then(|| value.into_owned()))
}

/// The presigned `GET`s the origin verified, in order.
fn presigned_gets(origin: &FakeMinio) -> Vec<RecordedRequest> {
    origin
        .requests()
        .into_iter()
        .filter(|request| request.method == "GET" && request.presigned)
        .collect()
}

/// The data path end to end: the host follower fetches this plugin's presigned
/// `GET` through the cache, and repeat reads of one object pinned to one etag
/// cost one origin fetch. Two reads inside one presign epoch mint the
/// identical URL (see
/// `read_presigns_are_epoch_aligned_only_when_a_cache_is_configured`), and the
/// pin travels as `If-Match`, the one read the cache stores, so the store's
/// key matches and the second read is a `HIT` with the same bytes. On the
/// wire the request line is the origin URL in absolute form with its scheme
/// flipped to `http` after signing: `Host` is still the origin and the query
/// signature it verifies is untouched. No `Cache-Control` travels with a data
/// read, which is what lets the store keep it.
#[tokio::test]
async fn repeat_pinned_reads_through_the_cache_are_one_signed_origin_fetch_and_a_hit() {
    let payload = b"cached-scene".to_vec();
    let origin = FakeMinio::spawn_strict_closing_connections();
    // Use the object's validator for both the cache key and the follower's
    // comparison with the origin's response.
    let pin = write_direct(&direct_backend(origin.endpoint()), &payload).await;
    let pinned = || ReadOptions {
        if_match: Some(pin.clone()),
        ..ReadOptions::default()
    };
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
        upstream: origin.endpoint().to_string(),
    });
    let origin_authority = origin
        .endpoint()
        .strip_prefix("http://")
        .expect("FakeMinio is a plaintext endpoint")
        .to_string();
    let https_origin = format!("https://{origin_authority}");
    let backend = Arc::new(configured_backend(&https_origin, proxy.endpoint()));
    let stack = follower_over(Arc::clone(&backend), Some(proxy.endpoint())).await;

    let epoch_before = presign_epoch();
    let minted = presigned_read_with(&backend, pinned()).await;
    let first = read_all(&stack, OBJECT, pinned())
        .await
        .expect("the first read is fetched from the origin through the cache");
    let second = read_all(&stack, OBJECT, pinned())
        .await
        .expect("the second read is served through the cache");
    let epoch_after = presign_epoch();

    assert_eq!(first, payload);
    assert_eq!(second, payload, "a HIT replays the same bytes");
    let requests = proxy.requests();
    assert_eq!(
        requests.len(),
        2,
        "both reads went to the cache: {requests:#?}"
    );
    let cleartext_prefix = format!("http://{origin_authority}/{BUCKET}/{OBJECT}?");
    for request in &requests {
        let wire_target = request_target(request).expect("absolute-form request line");
        assert!(
            wire_target.starts_with(&cleartext_prefix),
            "the wire target is the origin URL, cleartext after signing: {request}"
        );
        assert!(
            wire_target.contains("X-Amz-Signature="),
            "the query signature travels intact: {request}"
        );
        assert_eq!(
            header_value(request, "Host"),
            Some(origin_authority.as_str()),
            "Host stays the origin the signature covers: {request}"
        );
        assert!(
            header_value(request, "Cache-Control").is_none(),
            "a data read carries no Cache-Control, so the store may keep it: {request}"
        );
        assert!(
            header_value(request, "If-Match")
                .is_some_and(|value| value.trim_matches('"') == pin.trim_matches('"')),
            "the pin travels as If-Match, the read the store keeps: {request}"
        );
    }
    assert!(
        minted.request.url.starts_with(&https_origin),
        "the redirect handed to the follower keeps its https origin: {}",
        minted.request.url
    );
    assert_eq!(
        query_value(&minted.request.url, "X-Amz-Expires").as_deref(),
        Some("600"),
        "the read presign spans two epochs: {}",
        minted.request.url
    );
    if epoch_before != epoch_after {
        eprintln!("presign epoch rolled over mid-test; the store assertions are skipped");
        return;
    }
    let flipped = minted.request.url.replacen("https://", "http://", 1);
    assert_eq!(
        request_target(&requests[0]),
        Some(flipped.as_str()),
        "the wire target is the plugin's redirect URL with only its scheme flipped"
    );
    assert_eq!(
        request_target(&requests[1]),
        Some(flipped.as_str()),
        "two reads inside one epoch transmit the identical presigned URL"
    );
    assert_eq!(
        proxy.cache_statuses(),
        vec![UpstreamCacheStatus::Miss, UpstreamCacheStatus::Hit]
    );
    let gets = presigned_gets(&origin);
    assert_eq!(gets.len(), 1, "one origin fetch: {gets:#?}");
    assert_eq!(gets[0].status, 200);
    assert_eq!(
        gets[0].header("Host"),
        Some(origin_authority.as_str()),
        "the relay forwards Host intact"
    );
    assert!(
        origin.rejections().is_empty(),
        "the presign verifies at the strict origin after the flip: {:?}",
        origin.rejections()
    );
}

/// The control for the alignment: with no cache configured the follower
/// fetches the presigned `GET` straight from the origin, every read is its own
/// origin fetch, and the presign keeps the per-request window — one TTL of
/// validity, dated at the mint rather than at an epoch start.
#[tokio::test]
async fn without_a_cache_every_read_is_an_origin_fetch_with_a_per_request_presign() {
    let payload = b"direct-scene".to_vec();
    let origin = FakeMinio::spawn_strict_closing_connections();
    origin.seed_object(OBJECT, payload.clone());
    let backend = Arc::new(direct_backend(origin.endpoint()));
    let stack = follower_over(backend, None).await;

    let mint_started = unix_now_secs();
    let first = read_all(&stack, OBJECT, ReadOptions::default())
        .await
        .expect("the first read is fetched from the origin");
    let second = read_all(&stack, OBJECT, ReadOptions::default())
        .await
        .expect("the second read is fetched from the origin");
    let mint_finished = unix_now_secs();

    assert_eq!(first, payload);
    assert_eq!(second, payload);
    let gets = presigned_gets(&origin);
    assert_eq!(
        gets.len(),
        2,
        "nothing stands between the follower and the origin: {gets:#?}"
    );
    assert!(
        origin.rejections().is_empty(),
        "every presign verifies: {:?}",
        origin.rejections()
    );
    for get in &gets {
        let url = format!("{}{}?{}", origin.endpoint(), get.path, get.query);
        assert_eq!(
            query_value(&url, "X-Amz-Expires").as_deref(),
            Some("300"),
            "without a cache the presign keeps its per-request lifetime: {url}"
        );
        let signed_at = query_value(&url, "X-Amz-Date").expect("presign carries X-Amz-Date");
        let signed_secs = amz_date_to_unix_secs(&signed_at);
        assert!(
            (mint_started..=mint_finished).contains(&signed_secs),
            "the presign is dated at its own mint, not at an epoch start: {url}"
        );
    }
}

/// Metadata never comes out of the store, however often it is asked for. Every
/// `HEAD` and listing carries `Cache-Control: no-cache, no-store`, which the
/// UCC nginx reads as bypass-and-do-not-store, so the reference proxy answers
/// `BYPASS` to each and its store stays empty. That status header is the only
/// observable separating "the origin answered this request" from "the cache
/// replayed an earlier answer", and it is what the promotion gate reads.
#[tokio::test]
async fn repeated_metadata_requests_are_bypass_and_leave_the_store_empty() {
    let origin = FakeMinio::spawn_strict_closing_connections();
    origin.seed_object(OBJECT, b"metadata-only".to_vec());
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
        upstream: origin.endpoint().to_string(),
    });
    let logical_https_endpoint = origin.endpoint().replacen("http://", "https://", 1);
    let backend = configured_backend(&logical_https_endpoint, proxy.endpoint());

    for _ in 0..2 {
        backend
            .stat(target(OBJECT), StatOptions::default(), None)
            .await
            .expect("stat is answered through the cache");
        let mut listing = backend
            .list_stream(target("models/"), ListOptions::default(), None)
            .await
            .expect("the listing opens through the cache");
        while let Some(entry) = listing.next().await {
            entry.expect("every listed entry streams");
        }
    }
    let decision = backend
        .check_access(
            target(OBJECT),
            AccessOps {
                read: true,
                ..AccessOps::default()
            },
            None,
        )
        .await
        .expect("the access probe is answered through the cache");
    assert!(decision.allowed, "the seeded object is readable");

    let statuses = proxy.cache_statuses();
    assert!(
        statuses.len() >= 5,
        "two stats, two listings and a probe each reached the cache: {statuses:?}"
    );
    let all_bypass = statuses
        .iter()
        .all(|status| *status == UpstreamCacheStatus::Bypass);
    assert!(
        all_bypass,
        "a metadata request is never a HIT, nor even a MISS: {statuses:?}"
    );
    assert_eq!(
        proxy.cached_entries(),
        0,
        "the store never holds a metadata response"
    );
    assert_eq!(proxy.hits(), statuses.len());
    assert_eq!(
        origin.requests().len(),
        statuses.len(),
        "every metadata request reached the origin"
    );
    assert!(
        origin.rejections().is_empty(),
        "every relayed signature verifies: {:?}",
        origin.rejections()
    );
    for request in proxy.requests() {
        assert!(
            request_has_header(&request, "Cache-Control", "no-cache, no-store"),
            "the bypass is the request's own doing: {request}"
        );
    }
}

#[test]
fn closing_origin_announces_the_close_to_keep_alive_clients() {
    let origin = FakeMinio::spawn_strict_closing_connections();
    let (status, response) = send_raw(
        origin.endpoint(),
        "GET",
        "/bkt/models/scene.usd",
        &[("Connection".into(), "keep-alive".into())],
        &[],
    );
    assert_eq!(status, 403, "the unsigned request is rejected");
    assert!(
        request_has_header(&response, "Connection", "close"),
        "the client must not pool a socket the origin closes: {response}"
    );
}

/// Every write shape stays off a live cache. Only on an `https` endpoint does
/// the metadata client take the cache, so this is where a write routed onto
/// it would show. The endpoint accepts each connection and closes it at once,
/// so every write fails having connected to it directly, while the cache — a
/// relay that would carry a write through to a willing origin — sees nothing.
#[tokio::test]
async fn writes_on_an_https_endpoint_never_reach_the_cache() {
    let endpoint = ScriptedForwardProxy::spawn_refusing();
    let logical_https_endpoint = endpoint.endpoint().replacen("http://", "https://", 1);
    let willing = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("200 OK", "").with_header("ETag", "\"relayed\""),
    );
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: willing.endpoint().to_string(),
    });
    let backend = Arc::new(configured_backend(
        &logical_https_endpoint,
        proxy.endpoint(),
    ));

    backend
        .write(
            target(OBJECT),
            b"inline".to_vec(),
            WriteOptions::default(),
            None,
        )
        .await
        .expect_err("the inline PUT goes direct, to the closing endpoint");
    let after_put = endpoint.accepts();
    assert!(after_put >= 1, "the inline PUT connected to the endpoint");
    backend
        .write_redirect(
            target("models/large.usd"),
            WriteOptions {
                size_hint: Some(200 * 1024 * 1024),
                ..WriteOptions::default()
            },
            None,
        )
        .await
        .expect_err("the multipart upload opens direct");
    let after_open = endpoint.accepts();
    assert!(
        after_open > after_put,
        "CreateMultipartUpload connected to the endpoint"
    );
    backend
        .delete(target(OBJECT), DeleteOptions::default(), None)
        .await
        .expect_err("the DELETE goes direct");
    let after_delete = endpoint.accepts();
    assert!(
        after_delete > after_open,
        "the DELETE connected to the endpoint"
    );
    let stack = follower_over(backend, Some(proxy.endpoint())).await;
    stack
        .write(
            Request::new(WriteRequest {
                address: object_address("models/redirected.usd"),
                body: Body::Bytes(b"through-the-follower".to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .expect_err("the follower's presigned PUT goes direct");
    assert!(
        endpoint.accepts() > after_delete,
        "the follower's PUT connected to the endpoint"
    );

    assert_eq!(
        proxy.hits(),
        0,
        "no write reaches the content cache: {:#?}",
        proxy.requests()
    );
    assert_eq!(willing.hits(), 0);
}

/// Writes are a policy decision, not an accident of routing. Every mutation
/// this plugin makes — the inline `PUT`, the `CreateMultipartUpload` that
/// opens a redirected upload, `DELETE` — goes to the origin on the direct
/// client, and the part `PUT`s it presigns keep the per-request window (a
/// cache never stores a `PUT`, so aligning them would only widen their
/// validity). With the same cache configured on the follower, a buffered
/// write it drives through this backend's redirect reaches the origin without
/// a single proxy request.
#[tokio::test]
async fn writes_stay_direct_while_the_cache_is_configured() {
    let origin = FakeMinio::spawn_strict_closing_connections();
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
        upstream: origin.endpoint().to_string(),
    });
    // The direct client has to reach the plaintext fixture, so the endpoint
    // keeps its real scheme here. A plain-`http` endpoint never meets the
    // cache at all, so this test holds the writes' behaviour at the origin;
    // `writes_on_an_https_endpoint_never_reach_the_cache` holds their routing
    // where the cache is live, and the read tests cover the scheme flip.
    let backend = Arc::new(configured_backend(origin.endpoint(), proxy.endpoint()));

    backend
        .write(
            target(OBJECT),
            b"inline".to_vec(),
            WriteOptions::default(),
            None,
        )
        .await
        .expect("the inline PUT reaches the origin directly");
    let batch = backend
        .write_redirect(
            target("models/large.usd"),
            WriteOptions {
                size_hint: Some(200 * 1024 * 1024),
                ..WriteOptions::default()
            },
            None,
        )
        .await
        .expect("the multipart upload opens directly");
    backend
        .delete(target(OBJECT), DeleteOptions::default(), None)
        .await
        .expect("the DELETE reaches the origin directly");
    let stack = follower_over(backend, Some(proxy.endpoint())).await;
    let payload = b"through-the-follower".to_vec();
    stack
        .write(
            Request::new(WriteRequest {
                address: object_address("models/redirected.usd"),
                body: Body::Bytes(payload.clone()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .expect("the follower's redirected PUT verifies at the origin");

    assert_eq!(
        proxy.hits(),
        0,
        "no write reaches the content cache: {:#?}",
        proxy.requests()
    );
    let recorded = origin.requests();
    let sequence: Vec<(&str, bool)> = recorded
        .iter()
        .map(|request| (request.method.as_str(), request.presigned))
        .collect();
    assert_eq!(
        sequence,
        vec![
            ("PUT", false),
            ("POST", false),
            ("DELETE", false),
            ("PUT", true),
        ],
        "inline PUT, multipart open, DELETE, then the follower's presigned PUT: {recorded:#?}"
    );
    assert!(
        recorded[1].query.contains("uploads"),
        "the POST opens the multipart upload: {:?}",
        recorded[1]
    );
    assert_eq!(recorded[2].status, 204, "{:?}", recorded[2]);
    assert_eq!(origin.object("models/redirected.usd"), Some(payload));
    assert!(
        origin.rejections().is_empty(),
        "every direct signature verifies: {:?}",
        origin.rejections()
    );
    assert!(
        !batch.redirects.is_empty(),
        "a 200 MiB upload is redirected in parts"
    );
    for redirect in &batch.redirects {
        assert_eq!(redirect.request.method, "PUT");
        assert!(
            redirect.request.url.starts_with(origin.endpoint()),
            "part presigns address the origin: {}",
            redirect.request.url
        );
        assert_eq!(
            query_value(&redirect.request.url, "X-Amz-Expires").as_deref(),
            Some("300"),
            "write presigns keep the per-request window: {}",
            redirect.request.url
        );
    }
}

/// The read-freshness contract. An unpinned read means the latest bytes: it
/// carries no `If-Match`, which the cache's default policy fetches from the
/// origin and never stores, so the read right after an overwrite returns the
/// new bytes even though every read inside one presign epoch mints the same
/// URL. A read pinned with `if_match` to the etag the write returned carries
/// `If-Match`, which the cache keys on: the first such read is fetched and
/// stored, and the repeat is a `HIT` that can only be the pinned bytes.
///
/// Reads are presigned for the `https` spelling of the origin, the only kind
/// of origin a cache can fetch, and the relay serves them from the fake. The
/// overwrites are direct, as every write is, so they go through a second
/// connection that reaches the fake itself; SigV4 signs the host, not the
/// scheme, so both connections' signatures verify there.
#[tokio::test]
async fn unpinned_reads_are_fresh_and_a_pinned_read_is_cached_under_its_etag() {
    let origin = FakeMinio::spawn_strict_closing_connections();
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
        upstream: origin.endpoint().to_string(),
    });
    let logical_https_endpoint = origin.endpoint().replacen("http://", "https://", 1);
    let reader = Arc::new(configured_backend(
        &logical_https_endpoint,
        proxy.endpoint(),
    ));
    let writer = configured_backend(origin.endpoint(), proxy.endpoint());
    let stack = follower_over(reader, Some(proxy.endpoint())).await;
    let pinned_to = |etag: &str| ReadOptions {
        if_match: Some(etag.to_string()),
        ..ReadOptions::default()
    };

    let epoch_before = presign_epoch();
    write_direct(&writer, b"version-1").await;
    let first = read_all(&stack, OBJECT, ReadOptions::default())
        .await
        .expect("the first read is fetched from the origin");
    let etag = write_direct(&writer, b"version-2").await;
    let fresh = read_all(&stack, OBJECT, ReadOptions::default())
        .await
        .expect("the unpinned read after the overwrite is fetched from the origin");
    let pinned = read_all(&stack, OBJECT, pinned_to(&etag))
        .await
        .expect("the pinned read is fetched and stored");
    let repinned = read_all(&stack, OBJECT, pinned_to(&etag))
        .await
        .expect("the repeat pinned read is served");
    let epoch_after = presign_epoch();

    assert_eq!(first, b"version-1");
    assert_eq!(fresh, b"version-2", "an unpinned read is always fresh");
    assert_eq!(pinned, b"version-2", "read-your-writes through the pin");
    assert_eq!(repinned, b"version-2", "a HIT replays the pinned bytes");
    let requests = proxy.requests();
    assert_eq!(requests.len(), 4, "{requests:#?}");
    for unpinned_request in &requests[..2] {
        assert!(
            header_value(unpinned_request, "If-Match").is_none(),
            "an unpinned read carries no If-Match: {unpinned_request}"
        );
    }
    for pinned_request in &requests[2..] {
        let pinned_target = request_target(pinned_request).expect("absolute-form request line");
        assert!(
            header_value(pinned_request, "If-Match")
                .is_some_and(|value| value.trim_matches('"') == etag.trim_matches('"')),
            "the pinned read carries the etag as If-Match: {pinned_request}"
        );
        assert!(
            pinned_target.contains("if-match"),
            "the presign signs the If-Match it travels with: {pinned_request}"
        );
        assert_ne!(
            Some(pinned_target),
            request_target(&requests[1]),
            "a pinned read is a different URL from the unpinned one"
        );
    }
    for request in &requests {
        assert!(
            header_value(request, "Cache-Control").is_none(),
            "data reads carry no Cache-Control: {request}"
        );
    }
    let statuses = proxy.cache_statuses();
    assert_eq!(
        statuses[..2],
        [UpstreamCacheStatus::Bypass, UpstreamCacheStatus::Bypass],
        "{statuses:?}"
    );
    assert!(
        origin.rejections().is_empty(),
        "every presign verifies: {:?}",
        origin.rejections()
    );
    if epoch_before != epoch_after {
        eprintln!("presign epoch rolled over mid-test; the MISS and HIT assertions are skipped");
        return;
    }
    assert_eq!(
        request_target(&requests[3]),
        request_target(&requests[2]),
        "two pinned reads inside one epoch transmit the identical presigned URL"
    );
    assert_eq!(
        statuses[2..],
        [UpstreamCacheStatus::Miss, UpstreamCacheStatus::Hit],
        "{statuses:?}"
    );
    let gets = presigned_gets(&origin);
    assert_eq!(
        gets.len(),
        3,
        "both unpinned reads and the pinned MISS each reached the origin"
    );
}

/// The retry budget against a cache that accepts connections and drops them
/// unanswered — the shape of a UCC instance whose nginx has died behind its
/// listener. The follower spends exactly `RETRY_MAX_ATTEMPTS` connections, one
/// per attempt, and fails `Transient`. The origin is never consulted: a
/// presign is minted locally, and a read the operator routed through the
/// cache has no direct fallback.
#[tokio::test]
async fn a_refusing_cache_costs_exactly_the_follower_budget_and_never_reaches_the_origin() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "never served"));
    let refusing = ScriptedForwardProxy::spawn_refusing();
    let logical_https_endpoint = origin.endpoint().replacen("http://", "https://", 1);
    let backend = Arc::new(configured_backend(
        &logical_https_endpoint,
        refusing.endpoint(),
    ));
    let stack = follower_over(backend, Some(refusing.endpoint())).await;

    let error = read_all(&stack, OBJECT, ReadOptions::default())
        .await
        .expect_err("a read routed through a dead cache fails closed");

    assert_eq!(error.code(), ErrorCode::Transient, "{}", error.message());
    assert_eq!(
        refusing.accepts(),
        RETRY_MAX_ATTEMPTS as usize,
        "one connection per attempt until the budget is spent"
    );
    assert_eq!(
        origin.hits(),
        0,
        "a cache-routed read has no direct fallback"
    );
}

#[tokio::test]
async fn anonymous_fallback_inherits_cache_without_seeding_a_connection() {
    use ovstorage_plugin::{BackendFactory as _, LayerConfig, StatRequest};
    use ovstorage_plugin_s3::S3LayerFactory;

    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(head_response()));
    let mut config = LayerConfig::new();
    config.insert(
        "anonymous_fallback".into(),
        ConfigValue::Toml("anonymous_fallback = [\"s3\"]\n".into()),
    );
    config.insert(
        ovstorage_plugin::content_cache::URL_KEY.into(),
        ConfigValue::String(proxy.endpoint().into()),
    );
    config.insert(
        "anonymous_fallback_endpoint".into(),
        ConfigValue::String("https://s3.example.invalid".into()),
    );
    let layer = S3LayerFactory::default()
        .create_backend("s3", &config, None)
        .await
        .expect("fallback layer builds without a connection");
    layer
        .stat(
            ovstorage_plugin::Request::new(StatRequest {
                address: ovstorage_plugin::address::parse("s3://assets/models/scene.usd").unwrap(),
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

#[tokio::test]
async fn https_origin_on_port_80_is_a_permanent_cache_configuration_error() {
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(head_response()));
    let layer = retrying_metadata(configured_backend(
        "https://origin.invalid:80",
        proxy.endpoint(),
    ))
    .await;
    let error = layer.stat(stat_request(), None).await.unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidArgument, "{error}");
    assert_eq!(proxy.hits(), 0, "refusal precedes transmission");
}
