// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ovstorage_test_log::ThreadLogs;
use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt as _;
use ovstorage_plugin::content_cache::{RETRY_MAX_ATTEMPTS, TLS_VERIFY_KEY, URL_KEY};
use ovstorage_plugin::{
    BackendFactory, Body, ByteRange, ConfigValue, ConnectionRequest, Error, ErrorCode, Layer,
    LayerConfig, LayerConnectionRequest, LayerHandle, ReadOptions, ReadRedirect, ReadRequest,
    ReadResult, Request, SecretBundle, Url, WrapperFactory, WriteOptions, WriteRequest, address,
};
use ovstorage_plugin_http::RedirectFollowerWrapperFactory;
use ovstorage_plugin_test::{
    CannedHttpResponse, ProxyMode, RefusingProxy, ScriptedForwardProxy, ScriptedHttpServer,
    TestLayerFactory, UpstreamCacheStatus, request_has_header, request_header_names,
    request_target,
};

const ROOT: &str = "test://content-cache-follower/";
const OBJECT: &str = "test://content-cache-follower/object";
const SIGNATURE: &str = "X-Amz-Signature=signed-before-proxy";

struct CacheAwareBackend(LayerHandle);
#[async_trait]
impl Layer for CacheAwareBackend {
    fn name(&self) -> &str {
        self.0.name()
    }
    fn descriptor(&self) -> ovstorage_plugin::LayerKindDescriptor {
        let mut descriptor = self.0.descriptor();
        descriptor
            .config_schema
            .extend(ovstorage_plugin::content_cache::config_fields());
        descriptor
    }
    fn inner_layer(&self) -> Option<&LayerHandle> {
        Some(&self.0)
    }
}

async fn test_backend(redirect_base: &str) -> LayerHandle {
    let factory = TestLayerFactory::default();
    let layer = factory
        .create_backend("backend", &LayerConfig::new(), None)
        .await
        .expect("create test backend");
    let config = LayerConfig::from([
        ("test_root".into(), ConfigValue::String(ROOT.into())),
        (
            "test_redirect_url".into(),
            ConfigValue::String(redirect_base.into()),
        ),
        (
            "test_caps".into(),
            ConfigValue::String("redirect-heavy".into()),
        ),
    ]);
    layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "backend".into(),
                connection: ConnectionRequest {
                    backend_kind: "test".into(),
                    config,
                    credentials: SecretBundle::default(),
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .expect("connect test backend");
    Arc::new(CacheAwareBackend(layer))
}

async fn follower_with_config(inner: LayerHandle, config: LayerConfig) -> LayerHandle {
    RedirectFollowerWrapperFactory
        .create_wrapper("follower", &config, inner, None)
        .await
        .expect("create redirect follower")
}

async fn follower(inner: LayerHandle, proxy_url: &str, extra: &[(&str, i64)]) -> LayerHandle {
    let mut config =
        LayerConfig::from([(URL_KEY.into(), ConfigValue::String(proxy_url.to_string()))]);
    for (key, value) in extra {
        config.insert((*key).into(), ConfigValue::Int(*value));
    }
    follower_with_config(inner, config).await
}

/// A single-attempt follower config: the TLS tests exercise handshakes that
/// fail deterministically, so a retry budget would only add backoff sleeps.
fn cache_config(proxy_url: &str, tls_verify: bool) -> LayerConfig {
    LayerConfig::from([
        (URL_KEY.into(), ConfigValue::String(proxy_url.to_string())),
        (TLS_VERIFY_KEY.into(), ConfigValue::Bool(tls_verify)),
        ("max_attempts".into(), ConfigValue::Int(1)),
    ])
}

fn object_address() -> Url {
    address::parse(OBJECT).expect("valid test address")
}

async fn read_all(layer: &LayerHandle, options: ReadOptions) -> Result<Vec<u8>, Error> {
    match layer
        .read(
            Request::new(ReadRequest {
                address: object_address(),
                options,
            }),
            None,
        )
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
        other => panic!("follower returned an unexpected read result: {other:?}"),
    }
}

/// Test-only backend decorator that models a cloud backend finishing its
/// presign before the follower selects a transmit route.
struct SignedReadRedirectLayer {
    inner: LayerHandle,
    last_redirect: Arc<Mutex<Option<ReadRedirect>>>,
}

#[async_trait]
impl Layer for SignedReadRedirectLayer {
    fn name(&self) -> &str {
        "signed-read-redirect"
    }

    fn descriptor(&self) -> ovstorage_plugin::LayerKindDescriptor {
        self.inner.descriptor()
    }

    fn inner_layer(&self) -> Option<&LayerHandle> {
        Some(&self.inner)
    }

    async fn read(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<ovstorage_plugin::CancellationToken>,
    ) -> Result<ReadResult, Error> {
        let result = self.inner.read(request, cancel).await?;
        let ReadResult::Redirect(mut redirect) = result else {
            return Ok(result);
        };
        let mut signed = Url::parse(&redirect.request.url).expect("backend redirect URL");
        signed.set_query(Some(SIGNATURE));
        redirect.request.url = signed.into();
        redirect
            .request
            .headers
            .push(("If-Match".into(), "\"signed-v1\"".into()));
        *self
            .last_redirect
            .lock()
            .expect("redirect capture poisoned") = Some(redirect.clone());
        Ok(ReadResult::Redirect(redirect))
    }
}

/// An `https` origin that counts each connection and closes it at once, with
/// its URL. A follow sent direct fails there and is counted, while one routed
/// through the cache reaches the proxy instead. A plain-`http` origin goes
/// direct whatever the follow carries, so the direct-route tests below pin
/// their routing against this one.
fn direct_sink() -> (RefusingProxy, String) {
    let sink = ScriptedForwardProxy::spawn_refusing();
    let origin = sink.endpoint().replacen("http://", "https://", 1);
    (sink, origin)
}

/// A proxy that would answer any follow it received, so a follow that
/// reached it would succeed.
fn answering_proxy() -> ScriptedForwardProxy {
    ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
        "200 OK", "cached",
    )))
}

/// Test-only backend decorator that models a cloud backend adding one header
/// to the read redirect it hands the follower, while the URL is left exactly
/// as minted: an `If-Match` pin, or a credential such as an Entra bearer.
struct HeaderedReadRedirectLayer {
    inner: LayerHandle,
    header: (&'static str, &'static str),
}

#[async_trait]
impl Layer for HeaderedReadRedirectLayer {
    fn name(&self) -> &str {
        "headered-read-redirect"
    }

    fn descriptor(&self) -> ovstorage_plugin::LayerKindDescriptor {
        self.inner.descriptor()
    }

    fn inner_layer(&self) -> Option<&LayerHandle> {
        Some(&self.inner)
    }

    async fn read(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<ovstorage_plugin::CancellationToken>,
    ) -> Result<ReadResult, Error> {
        let result = self.inner.read(request, cancel).await?;
        let ReadResult::Redirect(mut redirect) = result else {
            return Ok(result);
        };
        let (name, value) = self.header;
        redirect.request.headers.push((name.into(), value.into()));
        Ok(ReadResult::Redirect(redirect))
    }
}

/// The `host:port` a loopback fixture listens on: what the absolute-form
/// target and the `Host` header of every cache-routed follow must name.
fn authority_of(endpoint: &str) -> &str {
    endpoint
        .strip_prefix("http://")
        .or_else(|| endpoint.strip_prefix("https://"))
        .expect("fixture endpoints are http(s) URLs")
}

/// `X-Cache-Status` verdicts the caching fixture stamped, in request order.
fn statuses(proxy: &ScriptedForwardProxy) -> Vec<&'static str> {
    proxy
        .cache_statuses()
        .into_iter()
        .map(UpstreamCacheStatus::as_str)
        .collect()
}

#[tokio::test]
async fn read_redirect_is_proxied_after_presign_with_range_and_headers_intact() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "0123456789"));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    });
    let https_origin = origin.endpoint().replacen("http://", "https://", 1);
    let backend = test_backend(&https_origin).await;
    let minted = Arc::new(Mutex::new(None));
    let signed_backend: LayerHandle = Arc::new(SignedReadRedirectLayer {
        inner: backend,
        last_redirect: Arc::clone(&minted),
    });
    let layer = follower(signed_backend, proxy.endpoint(), &[]).await;

    let bytes = read_all(
        &layer,
        ReadOptions {
            if_match: Some("signed-v1".into()),
            range: Some(ByteRange {
                start: 2,
                end_inclusive: Some(5),
            }),
            ..ReadOptions::default()
        },
    )
    .await
    .expect("follow cache-routed read redirect");

    assert_eq!(bytes, b"2345");
    assert_eq!(proxy.hits(), 1);
    assert_eq!(origin.hits(), 1);
    let request = &proxy.requests()[0];
    assert_eq!(
        request_target(request),
        Some(format!("{}/object?{SIGNATURE}", origin.endpoint()).as_str())
    );
    assert!(request_has_header(request, "If-Match", "\"signed-v1\""));
    assert!(request_has_header(request, "Range", "bytes=2-5"));
    assert!(
        !request_header_names(request)
            .iter()
            .any(|name| name.eq_ignore_ascii_case("cache-control")),
        "data reads must not inherit the metadata cache-control policy: {request}"
    );

    let minted = minted
        .lock()
        .expect("redirect capture poisoned")
        .clone()
        .expect("backend minted a redirect");
    assert!(minted.request.url.starts_with("https://"));
    assert!(minted.request.url.ends_with(SIGNATURE));
}

#[tokio::test]
async fn write_redirects_bypass_the_content_cache() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", ""));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
        "500 Internal Server Error",
        "write must not reach proxy",
    )));
    let backend = test_backend(origin.endpoint()).await;
    let layer = follower(backend, proxy.endpoint(), &[]).await;

    layer
        .write(
            Request::new(WriteRequest {
                address: object_address(),
                body: Body::Bytes(b"payload".to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .expect("follow direct write redirect");

    assert_eq!(origin.hits(), 1);
    assert_eq!(proxy.hits(), 0);
    assert!(origin.requests()[0].starts_with("PUT /object?partNumber=1 HTTP/1.1"));
}

async fn resumed_read(resume_etag: &str) -> (Result<Vec<u8>, Error>, Vec<String>, usize) {
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(
            CannedHttpResponse::new("200 OK", "abcdefghij")
                .with_header("ETag", "\"v1\"")
                .truncate_body_after(4),
        ),
        Some(
            CannedHttpResponse::new("206 Partial Content", "efghij")
                .with_header("ETag", resume_etag)
                .with_header("Content-Range", "bytes 4-9/10"),
        ),
    ]);
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    });
    let https_origin = origin.endpoint().replacen("http://", "https://", 1);
    let backend = test_backend(&https_origin).await;
    let layer = follower(
        backend,
        proxy.endpoint(),
        &[
            ("initial_delay_ms", 0),
            ("max_delay_ms", 0),
            ("max_attempts", 2),
        ],
    )
    .await;

    let result = read_all(&layer, ReadOptions::default()).await;
    (result, proxy.requests(), origin.hits())
}

#[tokio::test]
async fn mid_stream_resume_is_pinned_and_rejects_a_changed_etag() {
    let (bytes, requests, origin_hits) = resumed_read("\"v1\"").await;
    assert_eq!(bytes.expect("resume unchanged object"), b"abcdefghij");
    assert_eq!(origin_hits, 2);
    assert_eq!(requests.len(), 2);
    assert!(request_has_header(&requests[1], "Range", "bytes=4-"));
    assert!(request_has_header(&requests[1], "If-Match", "\"v1\""));

    let (result, requests, origin_hits) = resumed_read("\"v2\"").await;
    let error = result.expect_err("resume with a changed etag must fail");
    assert_eq!(error.code(), ErrorCode::ObjectModified);
    assert_eq!(origin_hits, 2);
    assert_eq!(requests.len(), 2);
    assert!(request_has_header(&requests[1], "If-Match", "\"v1\""));
}

#[tokio::test]
async fn unavailable_proxy_exhausts_the_small_retry_budget_without_origin_fallback() {
    let logs = ThreadLogs::start();
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "origin"));
    let proxy_url = ScriptedForwardProxy::spawn_down();
    let https_origin = origin.endpoint().replacen("http://", "https://", 1);
    let backend = test_backend(&https_origin).await;
    let layer = follower(backend, &proxy_url, &[("max_attempts", 2)]).await;

    let error = read_all(&layer, ReadOptions::default())
        .await
        .expect_err("a down content cache must fail closed");

    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(
        origin.hits(),
        0,
        "the follower must not fall back to origin"
    );
    let events = logs.events();
    assert!(
        events.iter().any(|event| {
            event.field("retry.attempt") == Some("2") && event.field("retry.max") == Some("2")
        }),
        "retry exhaustion must report the configured two attempts: {events:#?}"
    );
    let delay = events
        .iter()
        .find_map(|event| event.field("retry.delay_ms"))
        .expect("one retry delay event")
        .parse::<u64>()
        .expect("retry delay is numeric");
    assert!(
        delay <= 100,
        "the one retry uses the follower's default 100ms initial-delay cap, got {delay}ms"
    );
}

#[tokio::test]
async fn cache_status_header_is_logged_with_the_bounded_hit_label() {
    let logs = ThreadLogs::start();
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "cached"));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    })
    .inject_header("X-Cache-Status", "HIT");
    let https_origin = origin.endpoint().replacen("http://", "https://", 1);
    let backend = test_backend(&https_origin).await;
    let layer = follower(backend, proxy.endpoint(), &[]).await;

    assert_eq!(
        read_all(&layer, ReadOptions::default())
            .await
            .expect("cache-routed read"),
        b"cached"
    );

    let events = logs.events();
    assert!(
        events.iter().any(|event| {
            event
                .field_text("content_cache.status")
                .is_some_and(|value| value == "hit")
        }),
        "cache response must log content_cache.status = hit: {events:#?}"
    );
}

#[tokio::test]
async fn proxy_hop_tls_relaxation_applies_only_to_the_cache_route() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "via-tls-proxy"));
    let proxy = ScriptedForwardProxy::spawn_https(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    });
    let https_origin = origin.endpoint().replacen("http://", "https://", 1);

    // Verification on (the default) refuses the proxy's self-signed
    // certificate before any HTTP request is exchanged.
    let strict = follower_with_config(
        test_backend(&https_origin).await,
        cache_config(proxy.endpoint(), true),
    )
    .await;
    let error = read_all(&strict, ReadOptions::default())
        .await
        .expect_err("an untrusted proxy certificate must fail closed");
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(
        proxy.hits(),
        0,
        "the handshake must fail before a request is read"
    );
    assert_eq!(
        origin.hits(),
        0,
        "the follower must not fall back to origin"
    );

    // Relaxed verification is scoped to the proxy hop: the same read succeeds.
    let relaxed = follower_with_config(
        test_backend(&https_origin).await,
        cache_config(proxy.endpoint(), false),
    )
    .await;
    assert_eq!(
        read_all(&relaxed, ReadOptions::default())
            .await
            .expect("relaxed proxy-hop verification"),
        b"via-tls-proxy"
    );
    assert_eq!(proxy.hits(), 1);
    assert_eq!(origin.hits(), 1);
}

#[tokio::test]
async fn relaxed_proxy_tls_does_not_relax_the_direct_write_path() {
    // A self-signed HTTPS endpoint standing in for the origin a write redirect
    // points at; in canned mode the fixture answers any request it can read.
    let untrusted_origin =
        ScriptedForwardProxy::spawn_https(ProxyMode::Canned(CannedHttpResponse::new("200 OK", "")));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
        "500 Internal Server Error",
        "write must not reach proxy",
    )));
    let backend = test_backend(untrusted_origin.endpoint()).await;
    let layer = follower_with_config(backend, cache_config(proxy.endpoint(), false)).await;

    let error = layer
        .write(
            Request::new(WriteRequest {
                address: object_address(),
                body: Body::Bytes(b"payload".to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .expect_err("the direct client must keep verifying certificates");

    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(
        untrusted_origin.hits(),
        0,
        "the handshake must fail before the PUT is read"
    );
    assert_eq!(proxy.hits(), 0);
}

#[tokio::test]
async fn a_refused_proxy_gets_the_full_cache_budget_then_trips_the_dead_proxy_latch() {
    let logs = ThreadLogs::start();
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "origin"));
    let down = ScriptedForwardProxy::reserve_down();
    let proxy_url = down.endpoint().to_owned();
    let https_origin = origin.endpoint().replacen("http://", "https://", 1);
    let backend = test_backend(&https_origin).await;
    // Only `initial_delay_ms` is set: the cache budget (8 attempts under a 5 s
    // cap) must apply while the operator's initial delay survives.
    let layer = follower(backend, &proxy_url, &[("initial_delay_ms", 1)]).await;

    let error = read_all(&layer, ReadOptions::default())
        .await
        .expect_err("a refused content cache must fail closed");
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(
        origin.hits(),
        0,
        "the follower must not fall back to origin"
    );

    let events = logs.events();
    assert!(
        events.iter().any(|event| {
            event.field("retry.attempt") == Some("8") && event.field("retry.max") == Some("8")
        }),
        "retry exhaustion must report the eight-attempt cache budget: {events:#?}"
    );
    let delays: Vec<u64> = events
        .iter()
        .filter_map(|event| event.field("retry.delay_ms"))
        .map(|delay| delay.parse::<u64>().expect("retry delay is numeric"))
        .collect();
    assert_eq!(
        delays.len(),
        7,
        "eight attempts are separated by seven delays: {events:#?}"
    );
    assert!(
        delays.iter().all(|delay| *delay <= 5_000),
        "no backoff may exceed the 5 s content-cache cap: {delays:?}"
    );
    assert!(
        delays.iter().all(|delay| *delay < 100),
        "the operator's 1 ms initial delay must survive the cache budget (jittered caps \
         of 1, 2, 4, ... 64 ms), got {delays:?}"
    );
    let tripped = events
        .iter()
        .find(|event| {
            event
                .field("message")
                .is_some_and(|message| message.contains("failing new reads fast"))
        })
        .expect("the dead-proxy latch must trip inside the eight refusals");
    assert!(
        tripped
            .field("content_cache.proxy")
            .is_some_and(|proxy| proxy.starts_with(&proxy_url)),
        "the latch warning must name the proxy: {tripped:#?}"
    );

    // The latch is open: a fresh read fails immediately without connecting.
    // Prove it by listening on the very port that refused — any connect
    // attempt would now be accepted and counted.
    let port = Url::parse(&proxy_url)
        .expect("down proxy URL")
        .port()
        .expect("down proxy port");
    #[expect(
        clippy::disallowed_methods,
        reason = "the std listener taken from tokio is set blocking at once, so the sockets it accepts block"
    )]
    let listener = down.listen().into_std().expect("std down proxy listener");
    #[expect(
        clippy::disallowed_methods,
        reason = "a listener taken from tokio is set blocking, so the sockets it accepts block"
    )]
    listener
        .set_nonblocking(false)
        .expect("blocking down proxy listener");
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_for_thread = Arc::clone(&accepts);
    std::thread::spawn(move || {
        for socket in listener.incoming() {
            accepts_for_thread.fetch_add(1, Ordering::SeqCst);
            drop(socket);
        }
    });
    logs.clear();
    let error = read_all(&layer, ReadOptions::default())
        .await
        .expect_err("a latched content cache must fail fast");
    assert_eq!(error.code(), ErrorCode::Transient);
    assert!(
        error.message().contains("failing fast")
            && error.message().contains(&format!("127.0.0.1:{port}")),
        "the fail-fast error must name the proxy: {}",
        error.message()
    );
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        0,
        "a latched read must not open a connection"
    );
    assert!(
        logs.events()
            .iter()
            .all(|event| event.field("retry.delay_ms").is_none()),
        "a latched read must not enter the retry loop"
    );
    assert_eq!(origin.hits(), 0);
}

#[tokio::test]
async fn a_repeat_pinned_follow_of_the_same_redirect_is_served_from_the_cache() {
    let logs = ThreadLogs::start();
    // A read redirect whose grant is in the URL (or that has none) is Data
    // class with no `Cache-Control`. Pinned, it carries `If-Match`, the one
    // read the cache stores, so the second follow of the same URL inside the
    // TTL is a HIT the origin never sees. The cloud backends rely on this:
    // their read presigns are epoch-aligned precisely so that repeat reads
    // mint this same URL.
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "usd-data"));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
        upstream: origin.endpoint().to_string(),
    });
    let authority = authority_of(origin.endpoint());
    let backend: LayerHandle = Arc::new(HeaderedReadRedirectLayer {
        inner: test_backend(&format!("https://{authority}")).await,
        header: ("If-Match", "\"v1\""),
    });
    let layer = follower(backend, proxy.endpoint(), &[]).await;

    let first = read_all(&layer, ReadOptions::default())
        .await
        .expect("first follow");
    let second = read_all(&layer, ReadOptions::default())
        .await
        .expect("second follow");

    assert_eq!(first, b"usd-data");
    assert_eq!(second, first, "a cache hit must return the stored bytes");
    assert_eq!(statuses(&proxy), ["MISS", "HIT"]);
    assert_eq!(
        origin.hits(),
        1,
        "the second follow must not reach the origin"
    );
    let requests = proxy.requests();
    assert_eq!(requests.len(), 2, "got {requests:?}");
    let transmit_target = format!("http://{authority}/object");
    for request in &requests {
        // Sign-then-flip: the https redirect URL travels as a cleartext
        // absolute-form target whose authority, and `Host`, is the origin
        // nginx forwards to (`proxy_pass https://$http_host`).
        assert_eq!(request_target(request), Some(transmit_target.as_str()));
        assert!(
            request_has_header(request, "Host", authority),
            "Host must name the origin: {request}"
        );
        assert!(
            request_has_header(request, "If-Match", "\"v1\""),
            "{request}"
        );
    }
    // The follower reports the proxy's verdicts in order, so an operator can
    // tell a serving cache from one that is being bypassed.
    let observed: Vec<String> = logs
        .events()
        .iter()
        .filter_map(|event| event.field("content_cache.status"))
        .map(|status| status.trim_matches('"').to_string())
        .collect();
    assert_eq!(observed, ["miss", "hit"]);
}

#[tokio::test]
async fn a_header_authorized_redirect_is_fetched_direct_and_never_reaches_the_cache() {
    let logs = ThreadLogs::start();
    // An Entra bearer authorizes the whole account, and a cache keyed without
    // it would replay this principal's bytes to the next one asking for the
    // URL, so no cache could ever store this payload. The follower fetches it
    // straight from the origin and the grant never crosses the proxy hop. The
    // same holds for a credential under a name the follower cannot recognise,
    // which is why any non-inert redirect header counts.
    const GRANTS: [(&str, &str); 2] = [
        ("Authorization", "Bearer account-token"),
        ("X-Api-Key", "tenant-a"),
    ];
    for (name, value) in GRANTS {
        let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "private"));
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
            upstream: origin.endpoint().to_string(),
        });
        // A cleartext loopback origin, so the direct follow can complete. It
        // pins what the follow sends; any cleartext origin goes direct, so the
        // routing itself is pinned on an `https` origin below.
        let backend: LayerHandle = Arc::new(HeaderedReadRedirectLayer {
            inner: test_backend(origin.endpoint()).await,
            header: (name, value),
        });
        let layer = follower(backend, proxy.endpoint(), &[]).await;

        for _ in 0..2 {
            assert_eq!(
                read_all(&layer, ReadOptions::default()).await.unwrap(),
                b"private"
            );
        }

        assert_eq!(
            proxy.hits(),
            0,
            "{name}: the grant never reaches the proxy: {:?}",
            proxy.requests()
        );
        assert_eq!(proxy.cached_entries(), 0, "{name}: nothing is stored");
        let direct = origin.requests();
        assert_eq!(direct.len(), 2, "{name}: every follow reaches the origin");
        for request in &direct {
            assert!(
                request.starts_with("GET /object HTTP/1.1\r\n"),
                "{name}: the origin is addressed directly: {request}"
            );
            assert!(request_has_header(request, name, value), "{request}");
            assert!(
                !request_header_names(request)
                    .iter()
                    .any(|header| header.eq_ignore_ascii_case("cache-control")),
                "{name}: a direct follow carries no cache directive: {request}"
            );
        }
        assert!(
            logs.events()
                .iter()
                .all(|event| event.field("content_cache.status").is_none()),
            "{name}: a direct follow reports no cache verdict"
        );
    }

    // On an `https` origin, the only kind a cache can serve, the header alone
    // keeps the follow off the cache route.
    for (name, value) in GRANTS {
        let (sink, origin) = direct_sink();
        let proxy = answering_proxy();
        let backend: LayerHandle = Arc::new(HeaderedReadRedirectLayer {
            inner: test_backend(&origin).await,
            header: (name, value),
        });
        let layer = follower(backend, proxy.endpoint(), &[("max_attempts", 1)]).await;

        read_all(&layer, ReadOptions::default())
            .await
            .expect_err("the direct follow fails at the sink");
        assert_eq!(sink.accepts(), 1, "{name}: the follow went to the origin");
        assert_eq!(
            proxy.hits(),
            0,
            "{name}: the grant never reaches the proxy: {:?}",
            proxy.requests()
        );
    }
}

#[tokio::test]
async fn a_userinfo_redirect_is_fetched_direct_and_never_reaches_the_cache() {
    // reqwest turns URL userinfo into `Authorization: Basic` when it builds the
    // request, so a redirect naming no credential header is still header
    // authorized and must go direct, exactly as with the cache unconfigured.
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "private"));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
        upstream: origin.endpoint().to_string(),
    });
    let authority = origin
        .endpoint()
        .strip_prefix("http://")
        .expect("ScriptedHttpServer is a plaintext endpoint");
    let inner = test_backend(&format!("http://alice:secret@{authority}")).await;
    let layer = follower(inner, proxy.endpoint(), &[]).await;

    assert_eq!(
        read_all(&layer, ReadOptions::default()).await.unwrap(),
        b"private"
    );

    assert_eq!(
        proxy.hits(),
        0,
        "the Basic credential never reaches the proxy: {:?}",
        proxy.requests()
    );
    let direct = origin.requests();
    assert_eq!(direct.len(), 1, "the follow reaches the origin directly");
    assert!(
        request_has_header(&direct[0], "Authorization", "Basic YWxpY2U6c2VjcmV0"),
        "{}",
        direct[0]
    );

    // A cleartext origin goes direct whatever the follow carries; on an
    // `https` origin the userinfo alone keeps the follow off the cache route.
    let (sink, origin) = direct_sink();
    let proxy = answering_proxy();
    let authority = origin
        .strip_prefix("https://")
        .expect("the sink is an https URL");
    let inner = test_backend(&format!("https://alice:secret@{authority}")).await;
    let layer = follower(inner, proxy.endpoint(), &[("max_attempts", 1)]).await;
    read_all(&layer, ReadOptions::default())
        .await
        .expect_err("the direct follow fails at the sink");
    assert_eq!(sink.accepts(), 1, "the follow went to the origin");
    assert_eq!(
        proxy.hits(),
        0,
        "the Basic credential never reaches the proxy: {:?}",
        proxy.requests()
    );
}

/// The cache budget belongs to cache-routed reads alone. With the same cache
/// configured and no cap set, a header-authorized read follow and a write
/// redirect, both direct, keep the follower's configured budget, while a
/// cache-routed follow gets the many-attempt cache budget.
#[tokio::test]
async fn only_cache_routed_reads_get_the_cache_retry_budget() {
    let configured = ovstorage_retry::RetryConfig::default().max_attempts as usize;
    assert_ne!(configured, RETRY_MAX_ATTEMPTS as usize, "the premise");
    let unavailable = || CannedHttpResponse::new("503 Service Unavailable", "");

    // Direct read follow: the grant rides a header.
    let origin = ScriptedHttpServer::spawn(unavailable());
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
        "200 OK", "cached",
    )));
    let backend: LayerHandle = Arc::new(HeaderedReadRedirectLayer {
        inner: test_backend(origin.endpoint()).await,
        header: ("Authorization", "Bearer account-token"),
    });
    let layer = follower(backend, proxy.endpoint(), &[("initial_delay_ms", 1)]).await;
    let error = read_all(&layer, ReadOptions::default())
        .await
        .expect_err("an origin answering 503 fails the direct read");
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(
        origin.hits(),
        configured,
        "direct read: the configured budget"
    );
    assert_eq!(proxy.hits(), 0);

    // Direct write redirect.
    let origin = ScriptedHttpServer::spawn(unavailable());
    let layer = follower(
        test_backend(origin.endpoint()).await,
        proxy.endpoint(),
        &[("initial_delay_ms", 1)],
    )
    .await;
    layer
        .write(
            Request::new(WriteRequest {
                address: object_address(),
                body: Body::Bytes(b"payload".to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .expect_err("an origin answering 503 fails the write");
    assert_eq!(origin.hits(), configured, "write: the configured budget");
    assert_eq!(proxy.hits(), 0);

    // Cache-routed read follow.
    let origin = ScriptedHttpServer::spawn(unavailable());
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    });
    let https_origin = origin.endpoint().replacen("http://", "https://", 1);
    let layer = follower(
        test_backend(&https_origin).await,
        proxy.endpoint(),
        &[("initial_delay_ms", 1)],
    )
    .await;
    read_all(&layer, ReadOptions::default())
        .await
        .expect_err("an origin answering 503 fails the cache-routed read");
    assert_eq!(
        proxy.hits(),
        RETRY_MAX_ATTEMPTS as usize,
        "cache-routed read: the cache budget"
    );
}

#[tokio::test]
async fn an_if_match_redirect_is_cached_under_its_etag_and_a_new_pin_reads_the_overwrite() {
    // The origin serves v1 once and v2 from then on: an overwrite that lands
    // right after the first read.
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("200 OK", "v1").with_header("ETag", "\"v1\"")),
        Some(CannedHttpResponse::new("200 OK", "v2").with_header("ETag", "\"v2\"")),
    ]);
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
        upstream: origin.endpoint().to_string(),
    });
    let https_origin = format!("https://{}", authority_of(origin.endpoint()));

    // Pinned to v1: the backend put `If-Match` on the redirect, the one read
    // the cache stores, keyed with that value, so the repeat is a HIT that
    // can only be the v1 bytes.
    let pinned_v1: LayerHandle = Arc::new(HeaderedReadRedirectLayer {
        inner: test_backend(&https_origin).await,
        header: ("If-Match", "\"v1\""),
    });
    let pinned_v1 = follower(pinned_v1, proxy.endpoint(), &[]).await;
    for _ in 0..2 {
        assert_eq!(
            read_all(&pinned_v1, ReadOptions::default()).await.unwrap(),
            b"v1"
        );
    }
    assert_eq!(origin.hits(), 1);

    // Pinned to v2 after the overwrite: a different key on the very URL the
    // v1 entry was stored under, so the follow reaches the origin and returns
    // v2, which is then cached in turn. `if_match` is the read-your-writes
    // contract.
    let pinned_v2: LayerHandle = Arc::new(HeaderedReadRedirectLayer {
        inner: test_backend(&https_origin).await,
        header: ("If-Match", "\"v2\""),
    });
    let pinned_v2 = follower(pinned_v2, proxy.endpoint(), &[]).await;
    for _ in 0..2 {
        assert_eq!(
            read_all(&pinned_v2, ReadOptions::default()).await.unwrap(),
            b"v2"
        );
    }

    assert_eq!(statuses(&proxy), ["MISS", "HIT", "MISS", "HIT"]);
    assert_eq!(origin.hits(), 2, "each pin reaches the origin once");
    let requests = proxy.requests();
    assert_eq!(requests.len(), 4, "got {requests:?}");
    assert_eq!(
        request_target(&requests[2]),
        request_target(&requests[0]),
        "the pin changes the key, not the URL"
    );
    assert!(request_has_header(&requests[0], "If-Match", "\"v1\""));
    assert!(request_has_header(&requests[2], "If-Match", "\"v2\""));
}

#[tokio::test]
async fn an_unpinned_follow_is_never_stored_and_sees_the_overwrite_at_once() {
    // An unpinned follow means the latest bytes. It carries no `If-Match`,
    // which the cache's default policy fetches from the origin and keeps no
    // copy of, so the follow right after an overwrite returns the new bytes
    // with no TTL to wait out.
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("200 OK", "v1")),
        Some(CannedHttpResponse::new("200 OK", "v2")),
    ]);
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
        upstream: origin.endpoint().to_string(),
    });
    let https_origin = format!("https://{}", authority_of(origin.endpoint()));
    let layer = follower(test_backend(&https_origin).await, proxy.endpoint(), &[]).await;

    assert_eq!(
        read_all(&layer, ReadOptions::default()).await.unwrap(),
        b"v1"
    );
    assert_eq!(
        read_all(&layer, ReadOptions::default()).await.unwrap(),
        b"v2"
    );

    assert_eq!(statuses(&proxy), ["BYPASS", "BYPASS"]);
    assert_eq!(origin.hits(), 2);
    assert_eq!(proxy.cached_entries(), 0);
    // The cache's policy decides, not a directive from the client.
    for request in proxy.requests() {
        let names = request_header_names(&request);
        assert!(
            !names
                .iter()
                .any(|name| name.eq_ignore_ascii_case("if-match")
                    || name.eq_ignore_ascii_case("cache-control")),
            "{request}"
        );
    }
}

/// A usd-content-cache an operator set to cache unpinned reads checks each
/// stored answer against the origin's `Last-Modified` on every request, and
/// answers an object that changed with `503` after purging its entry. The
/// follower retries that `503` like any other, within the cache budget, and
/// the retry reads the fresh bytes. The `503` is a response, so the proxy is
/// reachable and the dead-proxy latch is never fed.
#[tokio::test]
async fn a_503_from_the_cache_is_retried_and_the_retry_reads_the_fresh_bytes() {
    let logs = ThreadLogs::start();
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("503 Service Unavailable", "")),
        Some(CannedHttpResponse::new("200 OK", "fresh")),
    ]);
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    });
    let https_origin = format!("https://{}", authority_of(origin.endpoint()));
    let layer = follower(
        test_backend(&https_origin).await,
        proxy.endpoint(),
        &[("initial_delay_ms", 1)],
    )
    .await;

    assert_eq!(
        read_all(&layer, ReadOptions::default())
            .await
            .expect("the 503 is retried"),
        b"fresh"
    );
    assert_eq!(proxy.hits(), 2, "one retry, through the cache again");
    assert_eq!(origin.hits(), 2);
    assert!(
        logs.events().iter().all(|event| !event
            .field("message")
            .is_some_and(|message| message.contains("failing new reads fast"))),
        "a 503 never feeds the dead-proxy latch"
    );
}

#[tokio::test]
async fn a_proxy_that_accepts_and_drops_costs_the_cache_budget_once_then_trips_the_latch() {
    let logs = ThreadLogs::start();
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "origin"));
    let proxy = ScriptedForwardProxy::spawn_refusing();
    let https_origin = format!("https://{}", authority_of(origin.endpoint()));
    // Only `initial_delay_ms` is set, so the cache budget applies (eight
    // attempts under the 5 s cap) while the seven backoffs stay in the
    // millisecond range.
    let layer = follower(
        test_backend(&https_origin).await,
        proxy.endpoint(),
        &[("initial_delay_ms", 1)],
    )
    .await;
    let budget = RETRY_MAX_ATTEMPTS as usize;
    let attempts = RETRY_MAX_ATTEMPTS.to_string();

    let error = read_all(&layer, ReadOptions::default())
        .await
        .expect_err("a dead content cache must fail closed");
    assert_eq!(error.code(), ErrorCode::Transient);
    // Each attempt opens exactly one connection (the HTTP client never
    // retries a request on a fresh connection by itself), so the accepted
    // connection count is the attempt count.
    assert_eq!(
        proxy.accepts(),
        budget,
        "one connection per attempt, the budget once"
    );
    assert_eq!(
        origin.hits(),
        0,
        "the follower must not fall back to origin"
    );
    let events = logs.events();
    assert!(
        events.iter().any(|event| {
            event.field("retry.attempt") == Some(attempts.as_str())
                && event.field("retry.max") == Some(attempts.as_str())
        }),
        "retry exhaustion must report the eight-attempt cache budget: {events:#?}"
    );

    // A proxy that accepts the connection and then drops it never delivered a
    // status line, and that is the latch's test (the client library's rule):
    // a proxy that answers the connect but nothing else is dead to the
    // reader, however alive its socket. Eight such failures inside one read
    // trip the latch exactly as eight refused connects do (see the spawn_down
    // test above), so the next read fails fast without opening a connection.
    assert!(
        events.iter().any(|event| {
            event
                .field("message")
                .is_some_and(|message| message.contains("failing new reads fast"))
        }),
        "an accepted-then-dropped connection must feed the dead-proxy latch: {events:#?}"
    );
    let error = read_all(&layer, ReadOptions::default())
        .await
        .expect_err("a latched content cache must fail closed");
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(
        proxy.accepts(),
        budget,
        "the latched read must not open a single new connection"
    );
    assert_eq!(origin.hits(), 0);
}

#[tokio::test]
async fn a_3xx_through_the_cache_is_neither_followed_nor_retried() {
    let elsewhere = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "never fetched"));
    let location = format!("{}/object?X-Amz-Signature=other", elsewhere.endpoint());
    let origin = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("301 Moved Permanently", "").with_header("Location", location),
    );
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
        upstream: origin.endpoint().to_string(),
    });
    let https_origin = format!("https://{}", authority_of(origin.endpoint()));
    // Pinned, so the cache stores the answer (see below).
    let pinned: LayerHandle = Arc::new(HeaderedReadRedirectLayer {
        inner: test_backend(&https_origin).await,
        header: ("If-Match", "\"v1\""),
    });
    // A retry budget that would show up if a 3xx were treated as retryable.
    let layer = follower(
        pinned,
        proxy.endpoint(),
        &[
            ("initial_delay_ms", 1),
            ("max_delay_ms", 5),
            ("max_attempts", 3),
        ],
    )
    .await;

    let error = read_all(&layer, ReadOptions::default())
        .await
        .expect_err("a 3xx answered to a signed request is terminal");
    assert_eq!(error.code(), ErrorCode::Unsupported);
    assert!(error.message().contains("HTTP 301"), "{}", error.message());
    assert!(
        !error.message().contains("X-Amz-Signature"),
        "the Location query must not leak: {}",
        error.message()
    );
    assert_eq!(proxy.hits(), 1, "a 3xx is not a retry trigger");
    assert_eq!(origin.hits(), 1);
    assert_eq!(elsewhere.hits(), 0, "the Location is never chased");

    // nginx stores 301/302 for the data TTL under a pinned read's key, so the
    // answer is now sticky: a retry loop would spin on cache hits and never
    // see the origin again, which is exactly why the follower stops at the
    // first one.
    assert_eq!(statuses(&proxy), ["MISS"]);
    let error = read_all(&layer, ReadOptions::default())
        .await
        .expect_err("the stored 3xx is just as terminal");
    assert_eq!(error.code(), ErrorCode::Unsupported);
    assert_eq!(statuses(&proxy), ["MISS", "HIT"]);
    assert_eq!(origin.hits(), 1);
    assert_eq!(elsewhere.hits(), 0);
}

#[tokio::test]
async fn concurrent_cold_reads_survive_a_cache_lock_wait() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let fill_lock = Arc::new(tokio::sync::Mutex::new(false));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = requests.clone();
    let server = tokio::spawn(async move {
        let mut workers = Vec::new();
        for _ in 0..3 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let fill_lock = fill_lock.clone();
            let recorded = recorded.clone();
            workers.push(tokio::spawn(async move {
                let mut header = Vec::new();
                let mut byte = [0];
                while !header.ends_with(b"\r\n\r\n") {
                    socket.read_exact(&mut byte).await.unwrap();
                    header.push(byte[0]);
                }
                recorded
                    .lock()
                    .unwrap()
                    .push(String::from_utf8(header).unwrap());
                let mut warm = fill_lock.lock().await;
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
                if !*warm {
                    // The first reader downloads while the second waits for
                    // the fill lock before receiving any headers. Six seconds
                    // crosses nginx's default five-second lock interval.
                    tokio::time::sleep(Duration::from_secs(6)).await;
                    *warm = true;
                }
                socket.write_all(b"payload").await.unwrap();
            }));
        }
        for worker in workers {
            worker.await.unwrap();
        }
    });
    let inner = test_backend("https://origin.invalid").await;
    let layer = follower(inner, &endpoint, &[]).await;
    let (first, second) = tokio::join!(
        read_all(&layer, ReadOptions::default()),
        read_all(&layer, ReadOptions::default()),
    );
    assert_eq!(first.unwrap(), b"payload");
    assert_eq!(second.unwrap(), b"payload");
    assert_eq!(
        read_all(&layer, ReadOptions::default()).await.unwrap(),
        b"payload"
    );
    server.await.unwrap();
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 3, "no retries or false dead-proxy cutoff");
    assert!(
        requests
            .iter()
            .all(|request| request_target(request) == request_target(&requests[0]))
    );
}

#[tokio::test]
async fn excluded_backend_read_redirects_stay_direct() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "fresh"));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
        "200 OK", "stale",
    )));
    let cache_aware = test_backend(origin.endpoint()).await;
    let excluded = cache_aware.inner_layer().unwrap().clone();
    let layer = follower(excluded, proxy.endpoint(), &[]).await;
    assert_eq!(
        read_all(&layer, ReadOptions::default()).await.unwrap(),
        b"fresh"
    );
    assert_eq!(proxy.hits(), 0);
    assert_eq!(origin.hits(), 1);

    // A cleartext origin goes direct whichever backend minted it; on an
    // `https` origin the exclusion alone keeps the follow off the cache route.
    let (sink, origin) = direct_sink();
    let proxy = answering_proxy();
    let excluded = test_backend(&origin).await.inner_layer().unwrap().clone();
    let layer = follower(excluded, proxy.endpoint(), &[("max_attempts", 1)]).await;
    read_all(&layer, ReadOptions::default())
        .await
        .expect_err("the direct follow fails at the sink");
    assert_eq!(sink.accepts(), 1, "the follow went to the origin");
    assert_eq!(proxy.hits(), 0);
}
