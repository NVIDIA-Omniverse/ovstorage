// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashMap;
use std::io::Read as _;
use std::sync::{Arc, Mutex, Once};

use ovstorage_test_log::ProcessLogs;

use futures::StreamExt as _;
use ovstorage_plugin::content_cache::{TLS_VERIFY_KEY, URL_KEY, header_name_survives_proxy};
use ovstorage_plugin::{
    BackendFactory, Body, ConfigValue, ConnectionKey, ConnectionRequest, ErrorCode, Extensions,
    Layer, LayerConfig, LayerConnectionRequest, ReadOptions, ReadRequest, ReadResult, Request,
    SecretBundle, SecretBytes, SecretValue, StatOptions, StatRequest,
    UpdateConnectionCredentialsRequest, WriteOptions, WriteRequest, address, ffi,
};
use ovstorage_plugin_http::HttpBackendLayerFactory;
use ovstorage_plugin_test::{
    CannedHttpResponse, ProxyMode, ScriptedForwardProxy, ScriptedHttpServer, UpstreamCacheStatus,
    request_has_header, request_header_names, request_target,
};

fn connection_config(root: &str, proxy: &str) -> HashMap<String, ConfigValue> {
    HashMap::from([
        ("root_url".into(), ConfigValue::String(root.into())),
        (URL_KEY.into(), ConfigValue::String(proxy.into())),
        (TLS_VERIFY_KEY.into(), ConfigValue::Bool(true)),
    ])
}

async fn backend_with_config(
    config: HashMap<String, ConfigValue>,
    credentials: SecretBundle,
) -> ovstorage_plugin::Result<ovstorage_plugin::LayerHandle> {
    let layer = HttpBackendLayerFactory::default()
        .create_backend("http", &LayerConfig::new(), None)
        .await?;
    layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "http".into(),
                connection: ConnectionRequest {
                    backend_kind: "http".into(),
                    config,
                    credentials,
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await?;
    Ok(layer)
}

async fn backend(
    root: &str,
    proxy: &str,
    credentials: SecretBundle,
) -> ovstorage_plugin::LayerHandle {
    backend_with_config(connection_config(root, proxy), credentials)
        .await
        .unwrap()
}

async fn stat(layer: &dyn Layer, address: &str) -> ovstorage_plugin::Result<()> {
    layer
        .stat(
            Request::new(StatRequest {
                address: address::parse(address).unwrap(),
                options: StatOptions::default(),
            }),
            None,
        )
        .await
        .map(|_| ())
}

async fn read_with(
    layer: &dyn Layer,
    address: &str,
    options: ReadOptions,
) -> ovstorage_plugin::Result<Vec<u8>> {
    match layer
        .read(
            Request::new(ReadRequest {
                address: address::parse(address).unwrap(),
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
        other => panic!("expected HTTP bytes, got {other:?}"),
    }
}

async fn read(layer: &dyn Layer, address: &str) -> Vec<u8> {
    read_with(layer, address, ReadOptions::default())
        .await
        .unwrap()
}

/// The `host:port` a loopback fixture listens on: what the absolute-form
/// target and the `Host` header of every cache-routed request must name.
fn authority_of(endpoint: &str) -> &str {
    endpoint
        .strip_prefix("http://")
        .or_else(|| endpoint.strip_prefix("https://"))
        .expect("fixture endpoints are http(s) URLs")
}

/// A loopback stand-in for an `https://` origin, returned as its root URL.
/// It records the first byte of every connection it accepts (`0x16` opens a
/// TLS handshake, so it marks a direct HTTPS request) and closes the
/// connection unanswered. An `https://` root keeps a credentialed loopback
/// connection on the content cache, which only a cleartext one drops.
fn spawn_https_origin_stub() -> (String, Arc<Mutex<Vec<u8>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind origin stub");
    let root = format!(
        "https://{}/assets/",
        listener.local_addr().expect("origin stub address")
    );
    let first_bytes = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&first_bytes);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut first = [0_u8; 1];
            if stream.read_exact(&mut first).is_ok() {
                recorded
                    .lock()
                    .expect("origin stub poisoned")
                    .push(first[0]);
            }
        }
    });
    (root, first_bytes)
}

/// `X-Cache-Status` verdicts the caching fixture stamped, in request order.
fn statuses(proxy: &ScriptedForwardProxy) -> Vec<&'static str> {
    proxy
        .cache_statuses()
        .into_iter()
        .map(UpstreamCacheStatus::as_str)
        .collect()
}

/// Every request a cache-routed client hands the proxy is the post-signing
/// cleartext absolute form: an `http://` request-target whatever scheme the
/// origin URL carried. A CONNECT or an `https://` target here would mean the
/// transmit rewrite was skipped for that hop.
fn assert_cleartext_absolute_form(requests: &[String]) {
    assert!(!requests.is_empty(), "the proxy captured no requests");
    for request in requests {
        let target = request_target(request).unwrap_or_default();
        assert!(
            target.starts_with("http://"),
            "proxy must receive an http:// absolute-form target: {request}"
        );
    }
}

#[tokio::test]
async fn stat_flips_after_credentials_and_marks_metadata() {
    let proxy =
        ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new("200 OK", "")));
    // The bring-up credential probe goes direct, so the origin is a local stub
    // rather than a name the test would have to resolve.
    let (root, _origin) = spawn_https_origin_stub();
    let mut credentials = SecretBundle::default();
    credentials.fields.insert(
        "bearer_token".into(),
        SecretValue::Bytes(SecretBytes(b"connection-token".to_vec())),
    );
    let layer = backend(&root, proxy.endpoint(), credentials).await;

    stat(layer.as_ref(), &format!("{root}scene.usd"))
        .await
        .unwrap();

    // Connection bring-up verifies the credential directly against the origin,
    // never through the cache, so the proxy sees only the stat.
    let requests = proxy.requests();
    assert_eq!(requests.len(), 1, "got {requests:?}");
    let cleartext_root = root.replacen("https://", "http://", 1);
    for request in &requests {
        assert!(
            request.starts_with(&format!("HEAD {cleartext_root}scene.usd ")),
            "proxy must receive the post-signing cleartext absolute form: {request}"
        );
        assert!(request_has_header(
            request,
            "Authorization",
            "Bearer connection-token"
        ));
        assert!(request_has_header(
            request,
            "Cache-Control",
            "no-cache, no-store"
        ));
    }
}

#[tokio::test]
async fn credential_verification_and_payloads_go_direct_while_stat_uses_the_cache() {
    // Credential verification is control-plane traffic: a 2xx the cache
    // answers must never stand in for the origin accepting the credential.
    let (root, origin_first_bytes) = spawn_https_origin_stub();
    let proxy =
        ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new("200 OK", "")));
    let mut credentials = SecretBundle::default();
    credentials.fields.insert(
        "bearer_token".into(),
        SecretValue::Bytes(SecretBytes(b"connection-token".to_vec())),
    );
    let layer = backend(&root, proxy.endpoint(), credentials).await;

    // The stub drops the handshake, so the probe records the origin as
    // unreachable; what this pins is where the probe went.
    assert_eq!(
        *origin_first_bytes.lock().unwrap(),
        [0x16],
        "bring-up must open one TLS connection straight to the origin"
    );
    assert_eq!(
        proxy.hits(),
        0,
        "the credential probe must not reach the cache: {:?}",
        proxy.requests()
    );

    // Metadata takes the cache, bearer and all, marked no-store.
    stat(layer.as_ref(), &format!("{root}scene.usd"))
        .await
        .unwrap();
    let requests = proxy.requests();
    assert_eq!(requests.len(), 1, "got {requests:?}");
    let cleartext_root = root.replacen("https://", "http://", 1);
    assert_eq!(
        request_target(&requests[0]),
        Some(format!("{cleartext_root}scene.usd").as_str())
    );
    assert_eq!(
        origin_first_bytes.lock().unwrap().len(),
        1,
        "the stat must not reach the origin directly"
    );

    // A bearer-authorized payload could never be cached, so it goes straight
    // to the origin and the bearer never crosses the proxy hop. The stub drops
    // the handshake, so the read fails; what this pins is where it went.
    let error = read_with(
        layer.as_ref(),
        &format!("{root}scene.usd"),
        ReadOptions::default(),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(
        *origin_first_bytes.lock().unwrap(),
        [0x16, 0x16],
        "the payload read must open a TLS connection straight to the origin"
    );
    assert_eq!(proxy.hits(), 1, "the payload read must not reach the cache");

    // A rotated credential is verified on the same direct route.
    let (snapshot, _) = layer
        .list_connections(&Extensions::default(), None)
        .await
        .unwrap();
    let mut rotated = SecretBundle::default();
    rotated.fields.insert(
        "bearer_token".into(),
        SecretValue::Bytes(SecretBytes(b"rotated-token".to_vec())),
    );
    layer
        .update_connection_credentials(
            Request::new(UpdateConnectionCredentialsRequest {
                key: ConnectionKey {
                    target: "http".into(),
                    id: snapshot.connections[0].id.clone(),
                },
                credentials: rotated,
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        *origin_first_bytes.lock().unwrap(),
        [0x16, 0x16, 0x16],
        "rotation must re-verify straight against the origin"
    );
    assert_eq!(
        proxy.hits(),
        1,
        "the rotation probe must not reach the cache"
    );
}

#[tokio::test]
async fn data_read_uses_proxy_without_metadata_cache_control() {
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
        "200 OK", "usd-data",
    )));
    let root = "https://origin.example/assets/";
    let layer = backend(root, proxy.endpoint(), SecretBundle::default()).await;

    assert_eq!(
        read(layer.as_ref(), "https://origin.example/assets/scene.usd").await,
        b"usd-data"
    );
    let requests = proxy.requests();
    assert_eq!(requests.len(), 1, "got {requests:?}");
    assert!(requests[0].starts_with("GET http://origin.example/assets/scene.usd HTTP/1.1"));
    assert!(
        !requests[0]
            .lines()
            .any(|line| line.to_ascii_lowercase().starts_with("cache-control:"))
    );
}

fn credential_bundle(fields: &[(&str, &str)]) -> SecretBundle {
    let mut credentials = SecretBundle::default();
    for (key, value) in fields {
        credentials.fields.insert(
            (*key).into(),
            SecretValue::Bytes(SecretBytes(value.as_bytes().to_vec())),
        );
    }
    credentials
}

#[tokio::test]
async fn data_reads_go_direct_exactly_when_a_header_carries_the_credential() {
    // A bearer, a Basic credential, and `root_url` userinfo all arrive as
    // `Authorization`; `secret_headers` are named by the connection. Each
    // sends its data read straight to the origin, so the credential never
    // crosses the proxy hop. A `signed_query` is in the URL, which is part of
    // the cache key, so like an anonymous read it takes the cache, cacheable.
    for (label, fields, userinfo, header_authorized) in [
        (
            "bearer",
            &[("bearer_token", "connection-token")][..],
            false,
            true,
        ),
        (
            "basic",
            &[("username", "reader"), ("password", "pw")][..],
            false,
            true,
        ),
        ("root userinfo", &[][..], true, true),
        (
            "secret_headers",
            &[("secret_headers", "X-Api-Key: tenant-a")][..],
            false,
            true,
        ),
        (
            "signed_query",
            &[("signed_query", "token=tenant-a")][..],
            false,
            false,
        ),
        ("anonymous", &[][..], false, false),
    ] {
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
            "200 OK", "usd-data",
        )));
        // The stub stands in for the origin: it absorbs the direct bring-up
        // probe of a credentialed root and every direct read.
        let (root, origin_first_bytes) = spawn_https_origin_stub();
        let root_url = if userinfo {
            root.replacen("https://", "https://reader:pw@", 1)
        } else {
            root.clone()
        };
        let mut config = connection_config(&root_url, proxy.endpoint());
        if fields.iter().any(|(key, _)| *key == "signed_query") {
            config.insert(
                "signed_query_scope".into(),
                ConfigValue::String("prefix".into()),
            );
        }
        let layer = backend_with_config(config, credential_bundle(fields))
            .await
            .unwrap_or_else(|error| panic!("{label}: {error}"));
        let probed = origin_first_bytes.lock().unwrap().len();

        let read = read_with(
            layer.as_ref(),
            &format!("{root}scene.usd"),
            ReadOptions::default(),
        )
        .await;
        let direct = origin_first_bytes.lock().unwrap().len() - probed;
        if header_authorized {
            // The stub drops the handshake, so the read fails; what this pins
            // is where it went.
            assert_eq!(read.unwrap_err().code(), ErrorCode::Transient, "{label}");
            assert_eq!(
                direct, 1,
                "{label}: the payload opens a TLS connection straight to the origin"
            );
            assert_eq!(
                proxy.hits(),
                0,
                "{label}: the credential must not cross the proxy hop: {:?}",
                proxy.requests()
            );
        } else {
            assert_eq!(read.unwrap(), b"usd-data", "{label}");
            assert_eq!(direct, 0, "{label}: the payload takes the cache");
            let requests = proxy.requests();
            assert_eq!(requests.len(), 1, "{label}: {requests:?}");
            assert!(
                !request_header_names(&requests[0])
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case("cache-control")),
                "{label}: {}",
                requests[0]
            );
        }
    }
}

#[tokio::test]
async fn secret_header_tenants_never_share_a_cached_read() {
    // Two connections whose `secret_headers` name different tenants read one
    // URL behind a store keyed, like nginx, without those headers. Neither
    // read may reach the store at all: a payload authorized by a header goes
    // straight to the origin, so the tenant's key never crosses the proxy hop
    // and no answer can be served from or kept in the store. An anonymous read
    // of the same URL still takes the cache route: with no header credential
    // the URL is the whole request. Unpinned, it carries no `If-Match`, so the
    // cache's default policy fetches it fresh and keeps nothing either.
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "public"));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
        upstream: origin.endpoint().into(),
    });
    // `secret_headers` require an `https://` root, and only the stub can
    // stand in for one: it absorbs each connection's direct bring-up probe and
    // each tenant's direct read. The relay forwards cache-routed requests to
    // `origin` whatever authority they name.
    let (root, origin_first_bytes) = spawn_https_origin_stub();
    let address = format!("{root}scene.usd");
    let tenant = |key: &str| {
        let header = format!("X-Api-Key: {key}");
        credential_bundle(&[("secret_headers", header.as_str())])
    };
    let tenant_a = backend(&root, proxy.endpoint(), tenant("tenant-a")).await;
    let tenant_b = backend(&root, proxy.endpoint(), tenant("tenant-b")).await;
    assert_eq!(origin_first_bytes.lock().unwrap().len(), 2);

    for tenant in [&tenant_a, &tenant_b] {
        // The stub drops the handshake, so the read fails; what this pins is
        // where it went.
        let error = read_with(tenant.as_ref(), &address, ReadOptions::default())
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Transient);
    }
    assert_eq!(
        *origin_first_bytes.lock().unwrap(),
        [0x16; 4],
        "each tenant's read opens a TLS connection straight to the origin"
    );
    assert_eq!(
        proxy.hits(),
        0,
        "no tenant payload reaches the store: {:?}",
        proxy.requests()
    );
    assert_eq!(proxy.cached_entries(), 0);
    assert_eq!(origin.hits(), 0);

    let anonymous = backend(&root, proxy.endpoint(), SecretBundle::default()).await;
    assert_eq!(read(anonymous.as_ref(), &address).await, b"public");
    assert_eq!(read(anonymous.as_ref(), &address).await, b"public");
    assert_eq!(statuses(&proxy), ["BYPASS", "BYPASS"]);
    assert_eq!(
        origin.hits(),
        2,
        "each anonymous read reaches the origin through the cache"
    );
    assert_eq!(proxy.cached_entries(), 0);
}

#[tokio::test]
async fn default_header_tenants_never_share_a_cached_read() {
    // `default_headers` may carry an API key or tenant selector, which the
    // nginx-style key omits just like `secret_headers`. Two anonymous
    // connections differing only there must each get their own bytes,
    // straight from the origin: neither payload reaches the store, so it can
    // neither serve nor keep either answer.
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("200 OK", "tenant-a-private")),
        Some(CannedHttpResponse::new("200 OK", "tenant-b-private")),
    ]);
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
        upstream: origin.endpoint().into(),
    });
    // A cleartext root, so the direct reads can complete and show what they
    // send. Any cleartext origin goes direct, so the routing itself is pinned
    // on an `https` origin below.
    let root = format!("{}/assets/", origin.endpoint());
    let address = format!("{root}scene.usd");
    let tenant = |key: &str| {
        let mut config = connection_config(&root, proxy.endpoint());
        config.insert(
            "default_headers".into(),
            ConfigValue::String(format!("X-Api-Key={key}")),
        );
        config
    };
    let tenant_a = backend_with_config(tenant("tenant-a"), SecretBundle::default())
        .await
        .unwrap();
    let tenant_b = backend_with_config(tenant("tenant-b"), SecretBundle::default())
        .await
        .unwrap();

    assert_eq!(read(tenant_a.as_ref(), &address).await, b"tenant-a-private");
    assert_eq!(
        read(tenant_b.as_ref(), &address).await,
        b"tenant-b-private",
        "tenant B must never receive tenant A's cached bytes"
    );
    assert_eq!(
        proxy.hits(),
        0,
        "no tenant payload reaches the store: {:?}",
        proxy.requests()
    );
    assert_eq!(proxy.cached_entries(), 0);
    let direct = origin.requests();
    assert_eq!(direct.len(), 2, "each tenant's read reaches the origin");
    assert!(request_has_header(&direct[0], "X-Api-Key", "tenant-a"));
    assert!(request_has_header(&direct[1], "X-Api-Key", "tenant-b"));

    // On an `https` origin, the only kind a cache can serve, the pinned header
    // alone keeps each payload off the cache route.
    let (root, origin_first_bytes) = spawn_https_origin_stub();
    let address = format!("{root}scene.usd");
    for key in ["tenant-a", "tenant-b"] {
        let mut config = connection_config(&root, proxy.endpoint());
        config.insert(
            "default_headers".into(),
            ConfigValue::String(format!("X-Api-Key={key}")),
        );
        let tenant = backend_with_config(config, SecretBundle::default())
            .await
            .unwrap();
        // The stub drops the handshake, so the read fails; what this pins is
        // where it went.
        let error = read_with(tenant.as_ref(), &address, ReadOptions::default())
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Transient);
    }
    assert_eq!(
        *origin_first_bytes.lock().unwrap(),
        [0x16; 2],
        "each tenant's read opens a TLS connection straight to the origin"
    );
    assert_eq!(proxy.hits(), 0, "{:?}", proxy.requests());
}

/// A hop to another origin sheds the connection's credentials, but a pinned
/// header under a name that crosses origins, such as `If-Match`, still
/// rides it. The cache keys a `GET` on its `If-Match` value, so a payload
/// fetched under a pinned `If-Match: *` would be stored and served under a
/// key that names no version. Such a hop goes direct, as every request of a
/// connection with pinned headers does on its own origin.
///
/// The verdict is about the hop, not the connection. A pinned header that
/// stays on its origin, such as an `X-Api-Key`, is not on the hop at all,
/// so that hop takes the cache like one on a connection that pins nothing.
#[tokio::test]
async fn a_cross_origin_hop_carrying_a_pinned_header_goes_direct() {
    for (pinned, rides_the_hop) in [
        (Some(("If-Match", "*")), true),
        (Some(("Accept", "application/octet-stream")), true),
        (Some(("X-Api-Key", "tenant-a")), false),
        (None, false),
    ] {
        let case = format!("{pinned:?}");
        // The redirect's target: an `https` origin, the only kind a cache
        // can serve. The stub records a direct TLS connection and drops it.
        let (target_root, target_first_bytes) = spawn_https_origin_stub();
        // A cleartext root goes direct whatever is pinned, so the redirect
        // is always received and only the hop's route is under test.
        let origin = ScriptedHttpServer::spawn(
            CannedHttpResponse::new("302 Found", "")
                .with_header("Location", format!("{target_root}final.usd")),
        );
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
            "200 OK",
            "from-the-cache",
        )));
        let root = format!("{}/assets/", origin.endpoint());
        let mut config = connection_config(&root, proxy.endpoint());
        if let Some((name, value)) = pinned {
            config.insert(
                "default_headers".into(),
                ConfigValue::String(format!("{name}={value}")),
            );
        }
        let layer = backend_with_config(config, SecretBundle::default())
            .await
            .unwrap();
        let outcome = read_with(
            layer.as_ref(),
            &format!("{root}scene.usd"),
            ReadOptions::default(),
        )
        .await;

        // Whatever is pinned reaches the origin it was pinned for.
        let first = origin.requests();
        assert_eq!(first.len(), 1, "{case}: {first:?}");
        if let Some((name, value)) = pinned {
            assert!(
                request_has_header(&first[0], name, value),
                "{case}: the starting origin receives the pinned header: {}",
                first[0]
            );
        }

        if rides_the_hop {
            // The stub drops the handshake, so the read fails; what this
            // pins is where the hop went.
            let error =
                outcome.expect_err("the direct hop reaches the stub, which answers nothing");
            assert_eq!(error.code(), ErrorCode::Transient, "{case}: {error:?}");
            assert_eq!(
                *target_first_bytes.lock().unwrap(),
                [0x16],
                "{case}: the hop opens a TLS connection straight to its target"
            );
            assert_eq!(proxy.hits(), 0, "{case}: {:?}", proxy.requests());
        } else {
            assert_eq!(
                outcome
                    .unwrap_or_else(|error| panic!("{case}: the cache serves the hop: {error:?}")),
                b"from-the-cache",
                "{case}"
            );
            let proxied = proxy.requests();
            assert_eq!(proxied.len(), 1, "{case}: {proxied:?}");
            // The proxy was asked for the redirect's own URL, not the one
            // the read started on: in absolute form, with the `https`
            // scheme rewritten to `http` for the cache's cleartext hop.
            let hop = format!(
                "{}final.usd",
                target_root.replacen("https://", "http://", 1)
            );
            assert_eq!(
                request_target(&proxied[0]),
                Some(hop.as_str()),
                "{case}: the cache is asked for the redirect's target"
            );
            let target_authority = authority_of(&target_root)
                .split('/')
                .next()
                .unwrap_or_default();
            assert!(
                request_has_header(&proxied[0], "host", target_authority),
                "{case}: the request names the redirect's host: {}",
                proxied[0]
            );
            if let Some((name, _)) = pinned {
                assert!(
                    !request_header_names(&proxied[0])
                        .iter()
                        .any(|sent| sent.eq_ignore_ascii_case(name)),
                    "{case}: a header pinned for the origin is not on the hop: {}",
                    proxied[0]
                );
            }
            assert!(
                target_first_bytes.lock().unwrap().is_empty(),
                "{case}: nothing connects to the target directly"
            );
        }
    }
}

#[tokio::test]
async fn down_proxy_is_transient_and_never_falls_back_to_origin() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "origin"));
    let proxy = ScriptedForwardProxy::spawn_down();
    let root = format!("https://{}/", authority_of(origin.endpoint()));
    let layer = backend(&root, &proxy, SecretBundle::default()).await;

    let error = stat(layer.as_ref(), &format!("{root}scene.usd"))
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(
        origin.hits(),
        0,
        "cache outage must not fall back to origin"
    );
}

/// A cache fetches what it is sent with a scheme of its own choosing, and a
/// plain-`http` origin looks the same on the proxy hop as a rewritten `https`
/// one, so no cache can reach it reliably. An `http://` root therefore never
/// meets the cache: here the cache is down, and the stat and read still
/// succeed straight from the origin.
#[tokio::test]
async fn a_plain_http_origin_goes_direct_while_a_cache_is_configured() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "origin"));
    let proxy = ScriptedForwardProxy::spawn_down();
    let root = format!("{}/", origin.endpoint());
    let layer = backend(&root, &proxy, SecretBundle::default()).await;

    stat(layer.as_ref(), &format!("{root}scene.usd"))
        .await
        .expect("a plain-http stat goes direct");
    assert_eq!(
        read(layer.as_ref(), &format!("{root}scene.usd")).await,
        b"origin"
    );
    let requests = origin.requests();
    assert_eq!(requests.len(), 2, "got {requests:?}");
    for request in &requests {
        assert!(
            !request
                .lines()
                .any(|line| line.to_ascii_lowercase().starts_with("cache-control:")),
            "a direct request carries no cache-only header: {request}"
        );
    }
}

#[tokio::test]
async fn credentialed_loopback_cleartext_connection_never_uses_the_cache() {
    // The credentialed-cleartext exemption exists because a loopback
    // destination never leaves the machine. A forward proxy on another host
    // cannot reach this process's loopback interface, so routing such a
    // connection through the configured cache would only hand the credential
    // to that host in cleartext absolute form: the connection must stay direct
    // even though a cache is configured.
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "direct"));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
        "200 OK",
        "from-the-cache",
    )));
    let root = format!("{}/", origin.endpoint());
    let mut credentials = SecretBundle::default();
    credentials.fields.insert(
        "bearer_token".into(),
        SecretValue::Bytes(SecretBytes(b"loopback-token".to_vec())),
    );
    let layer = backend(&root, proxy.endpoint(), credentials).await;

    stat(layer.as_ref(), &format!("{root}scene.usd"))
        .await
        .unwrap();
    assert_eq!(
        read(layer.as_ref(), &format!("{root}scene.usd")).await,
        b"direct"
    );

    assert_eq!(
        proxy.hits(),
        0,
        "the credential must not reach the cache: {:?}",
        proxy.requests()
    );
    // The probe at add, the stat, and the read all go straight to the origin.
    let requests = origin.requests();
    assert_eq!(requests.len(), 3, "got {requests:?}");
    for request in &requests {
        assert!(
            request_has_header(request, "Authorization", "Bearer loopback-token"),
            "loopback origin request carried no credential: {request}"
        );
        // A bypassed connection is a plain direct connection: the cache-only
        // `Cache-Control` marking is not applied to requests that never see
        // the cache.
        assert!(
            !request
                .lines()
                .any(|line| line.to_ascii_lowercase().starts_with("cache-control:")),
            "direct request carried a cache-only header: {request}"
        );
    }
}

#[tokio::test]
async fn proxy_header_filter_accepts_every_backend_request() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "usd-data"));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().into(),
    })
    .strip_unsafe_header_names(true);
    let root = format!("https://{}/", authority_of(origin.endpoint()));
    let layer = backend(&root, proxy.endpoint(), SecretBundle::default()).await;

    stat(layer.as_ref(), &format!("{root}scene.usd"))
        .await
        .unwrap();
    assert_eq!(
        read(layer.as_ref(), &format!("{root}scene.usd")).await,
        b"usd-data"
    );
    assert_eq!(origin.hits(), 2);
    let requests = proxy.requests();
    assert_cleartext_absolute_form(&requests);
    for request in requests {
        assert!(
            request_header_names(&request)
                .iter()
                .all(|name| header_name_survives_proxy(name)),
            "request contains a proxy-unsafe header name: {request}"
        );
    }
}

#[tokio::test]
async fn content_cache_rejects_proxy_unsafe_default_header_names_before_io() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "origin"));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().into(),
    })
    .strip_unsafe_header_names(true);
    let root = origin.endpoint().replacen("http://", "https://", 1);
    let mut config = connection_config(&format!("{root}/"), proxy.endpoint());
    // `.` is a valid token character to HTTP, so the transport accepts the
    // name; it is nginx's default header handling that would silently drop it
    // at the cache boundary (`_` survives there, see the underscore test).
    config.insert(
        "default_headers".into(),
        ConfigValue::String("X.Tenant=tenant-a".into()),
    );

    let error = match backend_with_config(config, SecretBundle::default()).await {
        Err(error) => error,
        Ok(_) => panic!("proxy-unsafe default header name must be rejected"),
    };

    assert_eq!(error.code(), ErrorCode::InvalidArgument);
    assert!(error.message().contains("default_headers"));
    assert_eq!(proxy.hits(), 0, "validation must precede proxy I/O");
    assert_eq!(origin.hits(), 0, "validation must precede origin I/O");
}

#[tokio::test]
async fn content_cache_rejects_proxy_unsafe_secret_header_names_before_io() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "origin"));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().into(),
    })
    .strip_unsafe_header_names(true);
    let root = origin.endpoint().replacen("http://", "https://", 1);
    let mut credentials = SecretBundle::default();
    credentials.fields.insert(
        "secret_headers".into(),
        SecretValue::Bytes(SecretBytes(b"X.Api.Key: tenant-secret".to_vec())),
    );

    let error = match backend_with_config(
        connection_config(&format!("{root}/"), proxy.endpoint()),
        credentials,
    )
    .await
    {
        Err(error) => error,
        Ok(_) => panic!("proxy-unsafe secret header name must be rejected"),
    };

    assert_eq!(error.code(), ErrorCode::InvalidArgument);
    assert!(error.message().contains("secret_headers"));
    assert_eq!(proxy.hits(), 0, "validation must precede proxy I/O");
    assert_eq!(origin.hits(), 0, "validation must precede origin I/O");
}

#[tokio::test]
async fn proxy_safe_operator_headers_survive_the_nginx_style_filter() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "origin"));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().into(),
    })
    .strip_unsafe_header_names(true);
    // Bring-up verifies the credential directly against the root, which the
    // stub absorbs; the relay forwards cache-routed requests to `origin`
    // whatever authority they name.
    let (root, _probe_target) = spawn_https_origin_stub();
    let mut config = connection_config(&root, proxy.endpoint());
    config.insert(
        "default_headers".into(),
        ConfigValue::String("X-Tenant=tenant-a".into()),
    );
    let mut credentials = SecretBundle::default();
    credentials.fields.insert(
        "secret_headers".into(),
        SecretValue::Bytes(SecretBytes(b"X-Api-Key: tenant-secret".to_vec())),
    );
    let layer = backend_with_config(config, credentials).await.unwrap();

    stat(layer.as_ref(), &format!("{root}scene.usd"))
        .await
        .unwrap();

    // Only the stat passes through the cache.
    let requests = origin.requests();
    assert_eq!(requests.len(), 1, "got {requests:?}");
    for request in requests {
        assert!(request_has_header(&request, "X-Tenant", "tenant-a"));
        assert!(request_has_header(&request, "X-Api-Key", "tenant-secret"));
    }
}

#[tokio::test]
async fn underscore_operator_headers_are_accepted_and_survive_the_nginx_style_filter() {
    // The reference cache runs nginx with `underscores_in_headers on`, so `_`
    // is not lost at the proxy boundary and must not be refused at connect;
    // only non-token bytes such as `.` are (see the rejection tests above).
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "origin"));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().into(),
    })
    .strip_unsafe_header_names(true);
    // As above: the stub absorbs the direct bring-up probe.
    let (root, _probe_target) = spawn_https_origin_stub();
    let mut config = connection_config(&root, proxy.endpoint());
    config.insert(
        "default_headers".into(),
        ConfigValue::String("X_Tenant=tenant-a".into()),
    );
    let mut credentials = SecretBundle::default();
    credentials.fields.insert(
        "secret_headers".into(),
        SecretValue::Bytes(SecretBytes(b"X_Api_Key: tenant-secret".to_vec())),
    );
    let layer = backend_with_config(config, credentials)
        .await
        .expect("underscore header names are proxy-safe");

    stat(layer.as_ref(), &format!("{root}scene.usd"))
        .await
        .unwrap();

    let requests = origin.requests();
    assert_eq!(requests.len(), 1, "got {requests:?}");
    for request in requests {
        assert!(
            request_has_header(&request, "X_Tenant", "tenant-a"),
            "underscore default header was dropped: {request}"
        );
        assert!(
            request_has_header(&request, "X_Api_Key", "tenant-secret"),
            "underscore secret header was dropped: {request}"
        );
    }
}

#[tokio::test]
async fn every_cache_response_including_redirects_emits_observability_fields() {
    let logs = ProcessLogs::start();
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(
            CannedHttpResponse::new("302 Found", "")
                .with_header("Location", "https://origin.example/assets/final.usd"),
        ),
        Some(CannedHttpResponse::new("200 OK", "cached")),
    ]);
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().into(),
    })
    .inject_header("X-Cache-Status", "HIT")
    .inject_header("Via", "1.1 http-backend-observability")
    .inject_header("Age", "17");
    let layer = backend(
        "https://origin.example/assets/",
        proxy.endpoint(),
        SecretBundle::default(),
    )
    .await;

    assert_eq!(
        read(layer.as_ref(), "https://origin.example/assets/scene.usd").await,
        b"cached"
    );
    assert_eq!(proxy.hits(), 2);
    // The redirect hop's `https://` Location is transmitted as cleartext
    // absolute form too, not only the first request.
    assert_cleartext_absolute_form(&proxy.requests());

    let events = logs.events();
    let cache_events: Vec<_> = events
        .iter()
        .filter(|event| {
            event
                .field("content_cache.via")
                .is_some_and(|value| value.contains("http-backend-observability"))
        })
        .collect();
    assert_eq!(
        cache_events.len(),
        2,
        "both redirect and final responses must be observable: {events:#?}"
    );
    for event in cache_events {
        assert_eq!(event.field_text("content_cache.status"), Some("HIT"));
        assert_eq!(event.field_text("content_cache.age"), Some("17"));
    }
}

static REGISTER_BROKER_HOST: Once = Once::new();

fn register_broker_host() {
    REGISTER_BROKER_HOST.call_once(|| {
        let callbacks = Box::leak(Box::new(ffi::HostCallbacks {
            struct_size: std::mem::size_of::<ffi::HostCallbacks>(),
            host_state: std::ptr::null_mut(),
            secret_get: broker_secret_get,
            secret_put: broker_secret_put,
            secret_delete: broker_secret_delete,
            auth_refresh_lock_with_refresh: broker_refresh,
            host_kind: ffi::HostKindV1::Broker as u32,
            log: broker_log,
            metrics: std::ptr::null(),
            counter: None,
            tracer: std::ptr::null(),
            auth_refresh_lock_try_with_refresh: None,
            token_rotated: None,
        }));
        // SAFETY: the callback table is leaked for this integration-test
        // process and every callback is valid for its lifetime.
        unsafe { ovstorage_plugin::marshal::register_host(callbacks) };
    });
}

unsafe extern "C" fn broker_secret_get(
    _state: *mut core::ffi::c_void,
    _key: *const ffi::SecretKey,
    out: *mut ffi::Optional<ffi::SecretBytes>,
) -> *mut ffi::Error {
    let token = ovstorage_plugin::marshal::descriptor::secret_bytes_to_ffi(SecretBytes(
        b"principal-token".to_vec(),
    ));
    // SAFETY: the caller provides a writable result slot for this callback.
    unsafe { std::ptr::write(out, ffi::Optional::some(token)) };
    std::ptr::null_mut()
}

unsafe extern "C" fn broker_secret_put(
    _state: *mut core::ffi::c_void,
    _key: *const ffi::SecretKey,
    _value: *const ffi::SecretBytes,
) -> *mut ffi::Error {
    std::ptr::null_mut()
}

unsafe extern "C" fn broker_secret_delete(
    _state: *mut core::ffi::c_void,
    _key: *const ffi::SecretKey,
) -> *mut ffi::Error {
    std::ptr::null_mut()
}

unsafe extern "C" fn broker_refresh(
    _state: *mut core::ffi::c_void,
    _backend_kind: *const ffi::Str,
    _connection_id: *const ffi::ConnectionId,
    _freshness_window_ms: u64,
    _refresh_state: *mut core::ffi::c_void,
    _refresh: ffi::HostRefreshFn,
) -> *mut ffi::Error {
    std::ptr::null_mut()
}

unsafe extern "C" fn broker_log(
    _state: *mut core::ffi::c_void,
    _level: u8,
    _target: *const ffi::Str,
    _message: *const ffi::Str,
) {
}

#[tokio::test]
async fn per_principal_bearer_bypasses_the_configured_proxy() {
    register_broker_host();
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "direct"));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
        "500 Internal Server Error",
        "",
    )));
    let root = format!("{}/", origin.endpoint());
    let layer = backend(&root, proxy.endpoint(), SecretBundle::default()).await;

    let mut request = Request::new(ReadRequest {
        address: address::parse(&format!("{root}scene.usd")).unwrap(),
        options: ReadOptions::default(),
    });
    request
        .extensions
        .insert(ovstorage_plugin::ext::PRINCIPAL_ID, b"principal-a".to_vec());
    ovstorage_plugin::ext::insert_resolved_oauth_credential(
        &mut request.extensions,
        &ovstorage_plugin::ext::ResolvedOAuthCredentialRef {
            backend_kind: "http".into(),
            keyring_handle: "oauth/provider".into(),
        },
    )
    .unwrap();

    let result = layer.read(request, None).await.unwrap();
    let mut stream = match result {
        ReadResult::Stream { stream, .. } => stream,
        other => panic!("expected streaming read, got {other:?}"),
    };
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        body.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(body, b"direct");
    assert_eq!(proxy.hits(), 0);
    assert_eq!(origin.hits(), 1);
    assert!(request_has_header(
        &origin.requests()[0],
        "Authorization",
        "Bearer principal-token"
    ));

    // Any cleartext origin goes direct; on an `https` origin, the only kind a
    // cache can serve, the principal's bearer alone keeps the read off it.
    let (root, origin_first_bytes) = spawn_https_origin_stub();
    let layer = backend(&root, proxy.endpoint(), SecretBundle::default()).await;
    let mut request = Request::new(ReadRequest {
        address: address::parse(&format!("{root}scene.usd")).unwrap(),
        options: ReadOptions::default(),
    });
    request
        .extensions
        .insert(ovstorage_plugin::ext::PRINCIPAL_ID, b"principal-a".to_vec());
    ovstorage_plugin::ext::insert_resolved_oauth_credential(
        &mut request.extensions,
        &ovstorage_plugin::ext::ResolvedOAuthCredentialRef {
            backend_kind: "http".into(),
            keyring_handle: "oauth/provider".into(),
        },
    )
    .unwrap();
    // The stub drops the handshake, so the read fails; what this pins is
    // where it went.
    let error = match layer.read(request, None).await {
        Ok(_) => panic!("the stub never answers a read"),
        Err(error) => error,
    };
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(
        *origin_first_bytes.lock().unwrap(),
        [0x16],
        "the principal's read opens a TLS connection straight to the origin"
    );
    assert_eq!(proxy.hits(), 0);
}

#[tokio::test]
async fn tls_verify_toggle_is_scoped_to_the_https_proxy_hop() {
    let permissive_proxy = ScriptedForwardProxy::spawn_https(ProxyMode::Canned(
        CannedHttpResponse::new("200 OK", "cached"),
    ));
    let mut config = connection_config(
        "https://origin.example/assets/",
        permissive_proxy.endpoint(),
    );
    config.insert(TLS_VERIFY_KEY.into(), ConfigValue::Bool(false));
    let layer = backend_with_config(config, SecretBundle::default())
        .await
        .unwrap();

    stat(layer.as_ref(), "https://origin.example/assets/scene.usd")
        .await
        .expect("disabled proxy-hop verification accepts the fixture certificate");
    // The relaxation covers the TLS session to the proxy alone. Inside it the
    // origin URL still travels as cleartext absolute form, so no origin
    // certificate is ever evaluated with verification off.
    let requests = permissive_proxy.requests();
    assert_eq!(requests.len(), 1, "got {requests:?}");
    assert_eq!(
        request_target(&requests[0]),
        Some("http://origin.example/assets/scene.usd")
    );
    assert_cleartext_absolute_form(&requests);

    let strict_proxy = ScriptedForwardProxy::spawn_https(ProxyMode::Canned(
        CannedHttpResponse::new("200 OK", "cached"),
    ));
    let layer = backend(
        "https://origin.example/assets/",
        strict_proxy.endpoint(),
        SecretBundle::default(),
    )
    .await;
    let error = stat(layer.as_ref(), "https://origin.example/assets/scene.usd")
        .await
        .expect_err("default proxy-hop verification rejects the fixture certificate");
    assert_eq!(error.code(), ErrorCode::Transient);
    assert!(
        error.message().contains("certificate"),
        "the failure must name the rejected certificate: {}",
        error.message()
    );
    assert_eq!(
        strict_proxy.hits(),
        0,
        "verification fails before an HTTP request reaches the proxy"
    );
}

#[test]
fn descriptor_declares_content_cache_configuration() {
    let descriptor = HttpBackendLayerFactory::default().descriptor();
    for key in [URL_KEY, TLS_VERIFY_KEY] {
        assert!(
            descriptor
                .config_schema
                .iter()
                .any(|field| field.key == key),
            "missing descriptor field {key}"
        );
    }
}

#[tokio::test]
async fn repeat_unpinned_data_reads_take_the_cache_route_and_are_fetched_fresh() {
    // A data read with no header credential takes the cache route and
    // carries no `Cache-Control`, so the cache's own policy decides. Unpinned
    // it carries no `If-Match` either, which the cache's default policy
    // fetches fresh and never stores: an unpinned read means the latest bytes.
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "usd-data"));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
        upstream: origin.endpoint().into(),
    });
    let authority = authority_of(origin.endpoint());
    let root = format!("https://{authority}/");
    let layer = backend(&root, proxy.endpoint(), SecretBundle::default()).await;

    let first = read(layer.as_ref(), &format!("{root}scene.usd")).await;
    let second = read(layer.as_ref(), &format!("{root}scene.usd")).await;

    assert_eq!(first, b"usd-data");
    assert_eq!(second, first);
    assert_eq!(statuses(&proxy), ["BYPASS", "BYPASS"]);
    assert_eq!(origin.hits(), 2, "each read reaches the origin");
    assert_eq!(proxy.cached_entries(), 0);
    let requests = proxy.requests();
    assert_eq!(requests.len(), 2, "got {requests:?}");
    let transmit_target = format!("http://{authority}/scene.usd");
    for request in &requests {
        // Sign-then-flip: the https origin URL travels as a cleartext
        // absolute-form target whose authority, and `Host`, is the origin.
        // nginx routes on `Host` (`proxy_pass https://$http_host`), so a
        // request addressed to the proxy itself would never reach the origin.
        assert_eq!(request_target(request), Some(transmit_target.as_str()));
        assert!(
            request_has_header(request, "Host", authority),
            "Host must name the origin: {request}"
        );
        assert!(
            !request_header_names(request)
                .iter()
                .any(|name| name.eq_ignore_ascii_case("cache-control")),
            "a data read must not carry the metadata cache-control policy: {request}"
        );
    }
}

#[tokio::test]
async fn repeated_stat_bypasses_the_cache_and_is_never_stored() {
    // Metadata must describe the origin now, not the origin as of the last
    // data read, so every stat carries `Cache-Control: no-cache, no-store`.
    // nginx treats any request `Cache-Control` value as bypass plus no-store,
    // so a repeated stat is BYPASS every time and leaves nothing a later
    // request could hit. (The http backend has no list operation; this HEAD
    // is its only metadata request.)
    let origin = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("200 OK", "").with_header("ETag", "\"v1\""),
    );
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
        upstream: origin.endpoint().into(),
    });
    let authority = authority_of(origin.endpoint());
    let root = format!("https://{authority}/");
    let layer = backend(&root, proxy.endpoint(), SecretBundle::default()).await;

    for _ in 0..2 {
        stat(layer.as_ref(), &format!("{root}scene.usd"))
            .await
            .unwrap();
    }

    assert_eq!(statuses(&proxy), ["BYPASS", "BYPASS"]);
    assert_eq!(origin.hits(), 2, "every stat must reach the origin");
    assert_eq!(
        proxy.cached_entries(),
        0,
        "a bypassed metadata response is never stored"
    );
    let requests = proxy.requests();
    assert_eq!(requests.len(), 2, "got {requests:?}");
    for request in &requests {
        assert!(
            request.starts_with(&format!("HEAD http://{authority}/scene.usd HTTP/1.1")),
            "stat must be a cleartext absolute-form HEAD: {request}"
        );
        assert!(request_has_header(
            request,
            "Cache-Control",
            "no-cache, no-store"
        ));
    }
}

#[tokio::test]
async fn write_is_refused_before_any_cache_or_origin_io() {
    // The http backend is read-only: `write` is the `Layer` default and fails
    // `Unsupported` before a request is built, so there is no write to keep
    // out of the cache; neither a direct nor a bypassed PUT ever exists.
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", ""));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
        upstream: origin.endpoint().into(),
    });
    let root = format!("https://{}/", authority_of(origin.endpoint()));
    let layer = backend(&root, proxy.endpoint(), SecretBundle::default()).await;

    let error = layer
        .write(
            Request::new(WriteRequest {
                address: address::parse(&format!("{root}scene.usd")).unwrap(),
                body: Body::Bytes(b"payload".to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .expect_err("the http backend has no write path");

    assert_eq!(error.code(), ErrorCode::Unsupported);
    assert_eq!(proxy.hits(), 0, "a refused write must not reach the cache");
    assert_eq!(
        origin.hits(),
        0,
        "a refused write must not reach the origin"
    );
}

#[tokio::test]
async fn a_pinned_read_bypasses_the_cache_and_sees_the_overwrite() {
    // The origin serves v1 once and v2 from then on: an overwrite that lands
    // right after the first read.
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("200 OK", "v1").with_header("ETag", "\"v1\"")),
        Some(CannedHttpResponse::new("200 OK", "v2").with_header("ETag", "\"v2\"")),
    ]);
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
        upstream: origin.endpoint().into(),
    });
    let root = format!("https://{}/", authority_of(origin.endpoint()));
    let address = format!("{root}scene.usd");
    let layer = backend(&root, proxy.endpoint(), SecretBundle::default()).await;

    assert_eq!(read(layer.as_ref(), &address).await, b"v1");

    // The opaque pin cannot travel as `If-Match`, so it forces a cache bypass
    // with `Cache-Control`; the backend compares the returned validator
    // locally, which also supports weak HTTP ETags.
    let pinned = read_with(
        layer.as_ref(),
        &address,
        ReadOptions {
            if_match: Some("v2".into()),
            ..ReadOptions::default()
        },
    )
    .await
    .expect("a pinned read reaches the origin");

    assert_eq!(pinned, b"v2");
    assert_eq!(statuses(&proxy), ["BYPASS", "BYPASS"]);
    assert_eq!(origin.hits(), 2);
    assert_eq!(proxy.cached_entries(), 0);
    let requests = proxy.requests();
    assert_eq!(requests.len(), 2, "got {requests:?}");
    assert_eq!(
        request_target(&requests[1]),
        request_target(&requests[0]),
        "the pin changes the verdict, not the URL"
    );
    assert!(request_has_header(
        &requests[1],
        "Cache-Control",
        "no-cache, no-store"
    ));
    assert!(
        !request_header_names(&requests[1])
            .iter()
            .any(|name| name.eq_ignore_ascii_case("if-match"))
    );
}

#[tokio::test]
async fn an_unpinned_read_is_never_stored_and_sees_the_overwrite_at_once() {
    // An unpinned read means the latest bytes: the cache's default policy
    // fetches a GET without `If-Match` from the origin and keeps nothing, so
    // the read right after an overwrite returns the new bytes with no TTL to
    // wait out.
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("200 OK", "v1")),
        Some(CannedHttpResponse::new("200 OK", "v2")),
    ]);
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
        upstream: origin.endpoint().into(),
    });
    let root = format!("https://{}/", authority_of(origin.endpoint()));
    let address = format!("{root}scene.usd");
    let layer = backend(&root, proxy.endpoint(), SecretBundle::default()).await;

    assert_eq!(read(layer.as_ref(), &address).await, b"v1");
    assert_eq!(read(layer.as_ref(), &address).await, b"v2");

    assert_eq!(statuses(&proxy), ["BYPASS", "BYPASS"]);
    assert_eq!(proxy.cached_entries(), 0);
    assert_eq!(origin.hits(), 2);
}

#[tokio::test]
async fn a_proxy_that_accepts_and_drops_costs_one_connection_per_request() {
    // The backend makes exactly one attempt per operation: retries belong to
    // the host's retry layer, whose budget the cache configuration leaves as
    // the operator set it. What this transport owes that layer is a
    // `Transient` verdict, no second connection of its own, and no fallback
    // to the origin.
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "origin"));
    let proxy = ScriptedForwardProxy::spawn_refusing();
    let root = format!("https://{}/", authority_of(origin.endpoint()));
    let address = format!("{root}scene.usd");
    let layer = backend(&root, proxy.endpoint(), SecretBundle::default()).await;

    let error = stat(layer.as_ref(), &address)
        .await
        .expect_err("a dead cache must fail closed");
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(proxy.accepts(), 1, "one connection per stat");

    let error = read_with(layer.as_ref(), &address, ReadOptions::default())
        .await
        .expect_err("a dead cache must fail closed");
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(proxy.accepts(), 2, "one connection per read");
    assert_eq!(
        origin.hits(),
        0,
        "a cache outage must not fall back to origin"
    );
}

#[tokio::test]
async fn a_503_from_the_cache_on_a_payload_read_is_retryable_by_the_host() {
    // A usd-content-cache that caches unpinned reads answers an object that
    // changed under its stored copy with `503`, after purging that copy. The
    // backend makes one attempt per read, so the verdict must be one the
    // host's retry layer retries; the retry then reads the fresh bytes.
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("503 Service Unavailable", "")),
        Some(CannedHttpResponse::new("200 OK", "fresh")),
    ]);
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().into(),
    });
    let root = format!("https://{}/", authority_of(origin.endpoint()));
    let address = format!("{root}scene.usd");
    let layer = backend(&root, proxy.endpoint(), SecretBundle::default()).await;

    let error = read_with(layer.as_ref(), &address, ReadOptions::default())
        .await
        .expect_err("the backend makes one attempt");
    assert!(
        error.code().retryable(),
        "a cache 503 must be retryable: {error:?}"
    );
    assert_eq!(read(layer.as_ref(), &address).await, b"fresh");
    assert_eq!(proxy.hits(), 2, "both attempts went through the cache");
    assert_eq!(origin.hits(), 2);
}

#[tokio::test]
async fn host_config_stamps_a_static_http_layer_and_metadata_bypasses() {
    use ovstorage::{ContentCacheTable, LayerTable, LoadedLayerFactory, StackConfig};
    use std::sync::Arc;
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
        "200 OK", "payload",
    )));
    let config = StackConfig {
        root: Some("web".into()),
        content_cache: Some(ContentCacheTable {
            url: proxy.endpoint().into(),
            tls_verify: true,
        }),
        layers: HashMap::from([(
            "web".into(),
            LayerTable {
                kind: Some("http".into()),
                config: HashMap::from([("root_url".into(), "https://unreachable.invalid/".into())]),
                ..Default::default()
            },
        )]),
        ..Default::default()
    };
    let stack = ovstorage::host::build_stack(
        &config,
        vec![LoadedLayerFactory::Backend(Arc::new(
            HttpBackendLayerFactory::default(),
        ))],
    )
    .await
    .unwrap();
    assert!(
        HttpBackendLayerFactory::default()
            .descriptor()
            .config_schema
            .iter()
            .any(|field| field.key == URL_KEY)
    );
    let descriptors = ovstorage::ext::LayerExt::list_backend_kinds(stack.as_ref()).unwrap();
    assert!(descriptors.iter().all(|descriptor| {
        descriptor
            .config_schema
            .iter()
            .all(|field| !ovstorage_plugin::content_cache::is_host_owned_key(&field.key))
    }));
    assert_eq!(
        read_with(
            stack.as_ref(),
            "https://unreachable.invalid/object",
            ReadOptions::default()
        )
        .await
        .unwrap(),
        b"payload"
    );
    stat(stack.as_ref(), "https://unreachable.invalid/object")
        .await
        .unwrap();
    let requests = proxy.requests();
    assert_eq!(requests.len(), 2);
    assert!(!request_has_header(
        &requests[0],
        "Cache-Control",
        "no-cache, no-store"
    ));
    assert!(request_has_header(
        &requests[1],
        "Cache-Control",
        "no-cache, no-store"
    ));
}
