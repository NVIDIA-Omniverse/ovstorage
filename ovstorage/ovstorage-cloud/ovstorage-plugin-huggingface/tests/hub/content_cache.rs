// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Content-cache routing through the Hugging Face layer: which hops ride the
//! proxy, what they carry, how TLS trust is scoped to the proxy hop, and how a
//! flaky hop is retried. Every fixture is loopback.

use crate::support;

use std::collections::HashMap;
use std::time::Duration;

use futures::StreamExt;
use ovstorage_plugin::{
    BackendFactory, Body, ByteRange, ConfigValue, ConnectionRequest, DeleteOptions, DeleteRequest,
    ErrorCode, ErrorContext, LayerConfig, LayerConnectionRequest, LayerHandle, ListOptions,
    ListRequest, ObjectInfo, ObjectKind, ReadOptions, ReadRequest, ReadResult, Request,
    SecretBundle, SecretBytes, SecretValue, StatOptions, StatRequest, WriteOptions, WriteRequest,
    address,
};
use ovstorage_plugin_huggingface::HfLayerFactory;
use ovstorage_plugin_test::{
    CannedHttpResponse, ProxyMode, ScriptedForwardProxy, ScriptedHttpServer, UpstreamCacheStatus,
    request_has_header, request_header_names, request_target,
};
use ovstorage_test_log::ThreadLogs;
use sha2::Digest as _;

const LFS_SHA256: &str = "b43f4c2ea569da1d66ca74e26ca8ea4430dfc29195e97144b2d0b4f3f6cafa1c";
const CDN_URL: &str = "https://cdn.example/repos/ab/cd/blob?Signature=signed";
/// The same signed URL as the proxy sees it: cleartext absolute-form.
const CDN_TRANSMIT_TARGET: &str = "http://cdn.example/repos/ab/cd/blob?Signature=signed";
const ROOT_ADDRESS: &str = "hf://models/acme/demo/";
const FILE_ADDRESS: &str = "hf://models/acme/demo/weights/model.bin";
/// The authority every CDN hop addresses; the caching fixture routes it to a
/// loopback stand-in the way nginx routes on `Host`.
const CDN_AUTHORITY: &str = "cdn.example";
/// The same file after a new commit: a new content sha, and with it a new
/// signed URL, because the sha names the CDN path.
const NEW_LFS_SHA256: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0";
const NEW_CDN_URL: &str = "https://cdn.example/repos/ef/01/blob?Signature=resigned";
const NEW_CDN_TRANSMIT_TARGET: &str = "http://cdn.example/repos/ef/01/blob?Signature=resigned";
/// One flat tree page: a directory and a file at the repository root.
const TREE: &str = r#"[
    {"type":"directory","oid":"d1","size":0,"path":"team"},
    {"type":"file","oid":"t1","size":5,"path":"top.txt"}
]"#;
const PATHS_INFO: &str = r#"[{"type":"file","oid":"f1","size":11,"path":"weights/model.bin"}]"#;
/// The `preupload` answer classing the file as a regular (non-LFS) blob.
const PREUPLOAD_REGULAR: &str =
    r#"{"files":[{"path":"weights/model.bin","uploadMode":"regular","shouldIgnore":false}]}"#;
/// The `preupload` answer classing the file as an LFS upload.
const PREUPLOAD_LFS: &str =
    r#"{"files":[{"path":"weights/model.bin","uploadMode":"lfs","shouldIgnore":false}]}"#;
/// The commit a write or a delete lands as.
const COMMIT_OID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const COMMITTED: &str = r#"{"commitOid":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#;
/// The written file as `paths-info` reports it at [`COMMIT_OID`] with the
/// commit facts a write's read-back asks for.
const PATHS_INFO_AT_COMMIT: &str = concat!(
    r#"[{"type":"file","oid":"n1","size":9,"path":"weights/model.bin","#,
    r#""lastCommit":{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","#,
    r#""title":"Upload weights/model.bin with ovstorage","#,
    r#""date":"2026-11-13T00:30:32.000Z"}}]"#,
);

fn token_bundle(token: &str) -> SecretBundle {
    let mut bundle = SecretBundle::default();
    bundle.fields.insert(
        "token".into(),
        SecretValue::Bytes(SecretBytes(token.as_bytes().to_vec())),
    );
    bundle
}

/// The `whoami-v2` answer the connection-time credential check consumes.
fn whoami_ok() -> Option<CannedHttpResponse> {
    Some(CannedHttpResponse::json("200 OK", r#"{"name":"tester"}"#))
}

/// A `resolve` 302 to the signed CDN URL, carrying the LFS identity headers.
fn lfs_redirect() -> Option<CannedHttpResponse> {
    lfs_redirect_to(CDN_URL, LFS_SHA256)
}

/// A `resolve` 302 to `cdn_url` whose linked identity is `sha256`.
fn lfs_redirect_to(cdn_url: &str, sha256: &str) -> Option<CannedHttpResponse> {
    Some(
        CannedHttpResponse::new("302 Found", "")
            .with_header("Location", cdn_url)
            .with_header("x-linked-etag", format!("\"{sha256}\""))
            .with_header("x-linked-size", "11")
            .with_header("x-repo-commit", "deadbeef"),
    )
}

fn relay_through(origin: &ScriptedHttpServer) -> ScriptedForwardProxy {
    ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_owned(),
    })
}

/// `origin` as an `https` Hub endpoint. Only an `https` origin takes the cache
/// route (a cache cannot tell a plain-`http` origin from a rewritten `https`
/// one), so a test of cache-routed hops configures this form, and the relay
/// serves those hops from the plaintext fixture. A direct request would open
/// TLS to that plaintext port, so it must not be one the test expects to
/// succeed.
fn https_endpoint(origin: &ScriptedHttpServer) -> String {
    origin.endpoint().replacen("http://", "https://", 1)
}

/// An `https` Hub endpoint that refuses every connection, for a test whose
/// connection makes direct requests: the connection-time credential check is
/// refused at once and passes leniently, as any transport failure does, and
/// the cache-routed hops reach the origin through a relay that serves them
/// whatever their `Host`, or one routed on [`authority`].
fn refusing_https_hub() -> String {
    ScriptedForwardProxy::spawn_down().replacen("http://", "https://", 1)
}

/// `host:port` of a loopback endpoint, as its `Host` header names it.
fn authority(endpoint: &str) -> &str {
    endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
        .expect("loopback endpoint")
}

/// The nginx-like store in front of `origin`, relaying only requests whose
/// `Host` is `hub`'s authority — a hop addressed at the proxy itself would be
/// refused and recorded, as `proxy_pass https://$http_host` would.
fn caching_relay_through(hub: &str, origin: &ScriptedHttpServer) -> ScriptedForwardProxy {
    ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
        upstream: origin.endpoint().to_owned(),
    })
    .expect_authority(authority(hub))
}

/// [`caching_relay_through`] with a second authority: the CDN the Hub's 302
/// points at, routed on `Host` to its own loopback stand-in so the off-origin
/// hop is followed THROUGH the proxy rather than around it.
fn caching_relay(
    hub: &str,
    origin: &ScriptedHttpServer,
    cdn: &ScriptedHttpServer,
) -> ScriptedForwardProxy {
    ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
        upstream: origin.endpoint().to_owned(),
    })
    .route_host(authority(hub), origin.endpoint())
    .route_host(CDN_AUTHORITY, cdn.endpoint())
}

async fn connected_layer(endpoint: &str, proxy: &str, credentials: SecretBundle) -> LayerHandle {
    connected_layer_with_tls(endpoint, proxy, true, credentials).await
}

async fn connected_layer_with_tls(
    endpoint: &str,
    proxy: &str,
    tls_verify: bool,
    credentials: SecretBundle,
) -> LayerHandle {
    connected_layer_of(endpoint, proxy, tls_verify, credentials, None).await
}

/// [`connected_layer`] for the Storage Bucket `acme/demo`: the same cache
/// configuration on a `repo_type = bucket` connection.
async fn connected_bucket_layer(
    endpoint: &str,
    proxy: &str,
    credentials: SecretBundle,
) -> LayerHandle {
    connected_layer_of(endpoint, proxy, true, credentials, Some("bucket")).await
}

async fn connected_layer_of(
    endpoint: &str,
    proxy: &str,
    tls_verify: bool,
    credentials: SecretBundle,
    repo_type: Option<&str>,
) -> LayerHandle {
    let layer = HfLayerFactory::default()
        .create_backend("huggingface", &LayerConfig::new(), None)
        .await
        .unwrap();
    let mut config = HashMap::from([
        (
            "repo_id".to_string(),
            ConfigValue::String("acme/demo".into()),
        ),
        ("endpoint".to_string(), ConfigValue::String(endpoint.into())),
        (
            ovstorage_plugin::content_cache::URL_KEY.to_string(),
            ConfigValue::String(proxy.into()),
        ),
        (
            ovstorage_plugin::content_cache::TLS_VERIFY_KEY.to_string(),
            ConfigValue::Bool(tls_verify),
        ),
    ]);
    if let Some(repo_type) = repo_type {
        config.insert(
            "repo_type".to_string(),
            ConfigValue::String(repo_type.into()),
        );
    }
    layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "huggingface".into(),
                connection: ConnectionRequest {
                    backend_kind: "huggingface".into(),
                    config,
                    credentials,
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .unwrap();
    layer
}

/// The attempt budget [`host_cached_layer`] sets on its `retry` layer. The
/// content-cache table does not change a retry layer's budget, so this is the
/// whole of it.
const HOST_RETRY_ATTEMPTS: u32 = 6;

/// A real host config with a statically configured backend layer. No flat
/// cache keys are supplied by the test; the host must stamp them.
async fn host_cached_layer(endpoint: &str, proxy: &str) -> LayerHandle {
    use ovstorage::{ContentCacheTable, LayerTable, LoadedLayerFactory, StackConfig};
    use std::sync::Arc;
    let config = StackConfig {
        root: Some("retry".into()),
        product_name: None,
        product_version: None,
        content_cache: Some(ContentCacheTable {
            url: proxy.into(),
            tls_verify: true,
        }),
        layers: HashMap::from([
            (
                "retry".into(),
                LayerTable {
                    kind: Some("retry".into()),
                    inner: Some("hub".into()),
                    config: HashMap::from([
                        ("initial_delay_ms".into(), 0.into()),
                        ("max_attempts".into(), i64::from(HOST_RETRY_ATTEMPTS).into()),
                    ]),
                    ..Default::default()
                },
            ),
            (
                "hub".into(),
                LayerTable {
                    kind: Some("huggingface".into()),
                    config: HashMap::from([
                        ("repo_id".into(), "acme/demo".into()),
                        ("endpoint".into(), endpoint.into()),
                    ]),
                    ..Default::default()
                },
            ),
        ]),
        ..Default::default()
    };
    ovstorage::host::build_stack(
        &config,
        vec![
            LoadedLayerFactory::Backend(Arc::new(HfLayerFactory::default())),
            LoadedLayerFactory::Wrapper(Arc::new(ovstorage_plugin_core::RetryWrapperFactory)),
        ],
    )
    .await
    .unwrap()
}

async fn stat(layer: &LayerHandle, address: &str) -> ovstorage_plugin::Result<ObjectInfo> {
    layer
        .stat(
            Request::new(StatRequest {
                address: address::parse(address).unwrap(),
                options: StatOptions::default(),
            }),
            None,
        )
        .await
}

async fn read(
    layer: &LayerHandle,
    address: &str,
    options: ReadOptions,
) -> ovstorage_plugin::Result<ReadResult> {
    layer
        .read(
            Request::new(ReadRequest {
                address: address::parse(address).unwrap(),
                options,
            }),
            None,
        )
        .await
}

async fn drain(result: ReadResult) -> (Vec<u8>, ObjectInfo) {
    match result {
        ReadResult::Stream { mut stream, info } => {
            let mut bytes = Vec::new();
            while let Some(chunk) = stream.next().await {
                bytes.extend_from_slice(&chunk.unwrap());
            }
            (bytes, info)
        }
        ReadResult::Bytes { bytes, info } => (bytes, info),
        other => panic!("expected streamed or buffered bytes, got {other:?}"),
    }
}

async fn list(layer: &LayerHandle, prefix: &str) -> ovstorage_plugin::Result<Vec<ObjectInfo>> {
    let stream = layer
        .list_stream(
            Request::new(ListRequest {
                prefix: address::parse(prefix).unwrap(),
                options: ListOptions::default(),
            }),
            None,
        )
        .await?;
    ovstorage_plugin::collect_complete_list_stream(stream, usize::MAX).await
}

/// A `Body::Bytes` write of `content` at the LFS file's address.
async fn write_bytes(
    layer: &LayerHandle,
    content: &[u8],
) -> ovstorage_plugin::Result<ovstorage_plugin::WriteResult> {
    layer
        .write(
            Request::new(WriteRequest {
                address: address::parse(FILE_ADDRESS).unwrap(),
                body: Body::Bytes(content.to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
}

/// An unguarded delete of the LFS file's address.
async fn delete_file(layer: &LayerHandle) -> ovstorage_plugin::Result<()> {
    layer
        .delete(
            Request::new(DeleteRequest {
                address: address::parse(FILE_ADDRESS).unwrap(),
                options: DeleteOptions::default(),
            }),
            None,
        )
        .await
}

/// Read options pinned to `if_match`.
fn pinned(if_match: &str) -> ReadOptions {
    ReadOptions {
        if_match: Some(if_match.into()),
        ..ReadOptions::default()
    }
}

/// The bytes of a whole-object read of the LFS file.
async fn read_payload(layer: &LayerHandle) -> Vec<u8> {
    drain(
        read(layer, FILE_ADDRESS, ReadOptions::default())
            .await
            .unwrap(),
    )
    .await
    .0
}

fn has_header_named(raw: &str, name: &str) -> bool {
    request_header_names(raw)
        .iter()
        .any(|header| header.eq_ignore_ascii_case(name))
}

/// Whether `raw` is an absolute-form request for `path` on the `https` Hub
/// endpoint `hub`, as the proxy receives it: the scheme flipped to `http`.
fn is_absolute_form_for(raw: &str, hub: &str, path: &str) -> bool {
    let transmit = hub.replacen("https://", "http://", 1);
    request_target(raw).is_some_and(|target| target.starts_with(&format!("{transmit}{path}")))
}

/// Whether the connection-time credential check went direct to the Hub and
/// was refused there, which [`refusing_https_hub`] makes it.
fn the_check_was_refused_direct(capture: &ThreadLogs) -> bool {
    capture.events().into_iter().any(|event| {
        event.field_text("message") == Some("huggingface verify: transport failure treated as pass")
    })
}

#[test]
fn descriptor_declares_content_cache_connection_fields() {
    let descriptor = HfLayerFactory::default().descriptor();
    let keys: Vec<_> = descriptor
        .config_schema
        .iter()
        .map(|field| field.key.as_str())
        .collect();
    assert!(keys.contains(&ovstorage_plugin::content_cache::URL_KEY));
    assert!(keys.contains(&ovstorage_plugin::content_cache::TLS_VERIFY_KEY));
}

#[tokio::test]
async fn api_resolve_and_cdn_hops_use_the_expected_cache_policy() {
    let capture = ThreadLogs::start();
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::json("200 OK", r#"{"sha":"deadbeef"}"#)),
        lfs_redirect(),
        Some(CannedHttpResponse::new("200 OK", "lfs payload")),
    ]);
    let proxy = relay_through(&origin).inject_header("X-Cache-Status", "HIT");
    let hub = refusing_https_hub();
    let layer = connected_layer(&hub, proxy.endpoint(), token_bundle("hf_secret")).await;

    // The request shape of the direct check is pinned by
    // `the_credential_check_bypasses_the_content_cache`.
    assert_eq!(proxy.hits(), 0, "credential verification stays direct");
    assert!(
        the_check_was_refused_direct(&capture),
        "the check was sent to the Hub itself: {:#?}",
        capture.events()
    );
    assert_eq!(origin.hits(), 0);

    let repo = stat(&layer, ROOT_ADDRESS).await.unwrap();
    assert_eq!(repo.kind, ObjectKind::Directory);

    let (bytes, info) = drain(
        read(&layer, FILE_ADDRESS, ReadOptions::default())
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(bytes, b"lfs payload");
    assert_eq!(info.etag.as_deref(), Some(LFS_SHA256));
    assert_eq!(info.version.as_deref(), Some("deadbeef"));

    let requests = proxy.requests();
    assert_eq!(requests.len(), 3, "API, resolve, then CDN: {requests:?}");
    assert!(
        is_absolute_form_for(&requests[0], &hub, "/api/models/acme/demo/revision/main"),
        "API request is absolute-form: {}",
        requests[0]
    );
    assert!(
        is_absolute_form_for(
            &requests[1],
            &hub,
            "/acme/demo/resolve/main/weights/model.bin"
        ),
        "resolve request is absolute-form: {}",
        requests[1]
    );
    for request in &requests[..2] {
        assert!(request_has_header(
            request,
            "Cache-Control",
            "no-cache, no-store"
        ));
        assert!(request_has_header(
            request,
            "Authorization",
            "Bearer hf_secret"
        ));
    }

    assert_eq!(
        request_target(&requests[2]),
        Some(CDN_TRANSMIT_TARGET),
        "the signed URL is rewritten only for cleartext proxy transmit"
    );
    assert!(
        !has_header_named(&requests[2], "cache-control"),
        "the data hop has no metadata cache directive: {}",
        requests[2]
    );
    assert!(
        !has_header_named(&requests[2], "authorization"),
        "the off-origin data hop has no bearer: {}",
        requests[2]
    );
}

/// The connection-time `whoami-v2` check is an authentication round trip, so it
/// never rides the content cache — the same bypass Azure's token exchange and
/// GCS's authenticator observe. Against an `https` Hub, whose metadata does
/// ride the cache, the check still goes to the Hub itself; against a
/// plain-`http` one, which every request reaches direct, the origin shows what
/// that direct check carries.
#[tokio::test]
async fn the_credential_check_bypasses_the_content_cache() {
    let capture = ThreadLogs::start();
    let unreached = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", "{}"));
    let proxy = relay_through(&unreached);
    let _layer = connected_layer(
        &refusing_https_hub(),
        proxy.endpoint(),
        token_bundle("hf_secret"),
    )
    .await;
    assert_eq!(proxy.hits(), 0, "the token check never reaches the cache");
    assert!(
        the_check_was_refused_direct(&capture),
        "the check was sent to the Hub itself: {:#?}",
        capture.events()
    );

    let origin = ScriptedHttpServer::spawn_sequence(vec![whoami_ok()]);
    let proxy = relay_through(&origin);
    let _layer = connected_layer(
        origin.endpoint(),
        proxy.endpoint(),
        token_bundle("hf_secret"),
    )
    .await;

    assert_eq!(proxy.hits(), 0, "the token check never reaches the cache");
    let direct = origin.requests();
    assert_eq!(direct.len(), 1, "exactly one direct verify: {direct:?}");
    assert_eq!(request_target(&direct[0]), Some("/api/whoami-v2"));
    assert!(request_has_header(
        &direct[0],
        "Authorization",
        "Bearer hf_secret"
    ));
    assert!(
        !has_header_named(&direct[0], "Cache-Control"),
        "a direct request carries no cache directive: {}",
        direct[0]
    );
}

/// `tls_verify = false` relaxes verification for the TLS connection to the
/// proxy and nothing else: the cache-routed hops accept the fixture's
/// self-signed certificate while the request line inside the tunnel stays
/// cleartext absolute-form; with the default `tls_verify = true` the same
/// proxy is refused before any HTTP request is written.
#[tokio::test]
async fn tls_verify_toggle_is_scoped_to_the_https_proxy_hop() {
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        lfs_redirect(),
        Some(CannedHttpResponse::new("200 OK", "lfs payload")),
    ]);
    let permissive = ScriptedForwardProxy::spawn_https(ProxyMode::Relay {
        upstream: origin.endpoint().to_owned(),
    });
    let hub = https_endpoint(&origin);
    let layer =
        connected_layer_with_tls(&hub, permissive.endpoint(), false, SecretBundle::default()).await;
    let (bytes, info) = drain(
        read(&layer, FILE_ADDRESS, ReadOptions::default())
            .await
            .expect("disabled proxy-hop verification accepts the fixture certificate"),
    )
    .await;
    assert_eq!(bytes, b"lfs payload");
    assert_eq!(info.etag.as_deref(), Some(LFS_SHA256));
    let requests = permissive.requests();
    assert_eq!(
        requests.len(),
        2,
        "resolve then CDN, both through the TLS proxy: {requests:?}"
    );
    assert!(
        is_absolute_form_for(
            &requests[0],
            &hub,
            "/acme/demo/resolve/main/weights/model.bin"
        ),
        "the resolve hop is cleartext absolute-form inside the TLS proxy hop: {}",
        requests[0]
    );
    assert_eq!(
        request_target(&requests[1]),
        Some(CDN_TRANSMIT_TARGET),
        "the CDN hop is cleartext absolute-form inside the TLS proxy hop"
    );

    let strict_origin =
        ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "never served"));
    let strict = ScriptedForwardProxy::spawn_https(ProxyMode::Relay {
        upstream: strict_origin.endpoint().to_owned(),
    });
    let layer = connected_layer_with_tls(
        &https_endpoint(&strict_origin),
        strict.endpoint(),
        true,
        SecretBundle::default(),
    )
    .await;
    let error = read(&layer, FILE_ADDRESS, ReadOptions::default())
        .await
        .expect_err("default proxy-hop verification rejects the fixture certificate");
    assert_eq!(error.code(), ErrorCode::Transient);
    assert!(
        error.message().contains("certificate"),
        "the failure names the certificate: {}",
        error.message()
    );
    assert_eq!(
        strict.hits(),
        0,
        "verification fails before an HTTP request reaches the proxy"
    );
    assert_eq!(
        strict_origin.hits(),
        0,
        "and the read never falls back to origin"
    );
}

/// The direct client the credential check uses keeps full certificate
/// verification even while the cache client, under `tls_verify = false`,
/// accepts the very same fixture certificate.
#[tokio::test]
async fn the_credential_check_still_verifies_the_certificate_the_cache_hop_accepts() {
    let capture = ThreadLogs::start();
    // The TLS fixture is both the endpoint (so the direct check must complete
    // a handshake with it) and the cache (so cache-routed hops accept its
    // certificate under `tls_verify = false`).
    let proxy = ScriptedForwardProxy::spawn_https(ProxyMode::Canned(CannedHttpResponse::json(
        "200 OK",
        r#"{"sha":"deadbeef"}"#,
    )));
    let layer = connected_layer_with_tls(
        proxy.endpoint(),
        proxy.endpoint(),
        false,
        token_bundle("hf_secret"),
    )
    .await;

    assert_eq!(
        proxy.hits(),
        0,
        "the direct client rejected the fixture certificate before any HTTP"
    );
    let lenient_passes: Vec<_> = capture
        .events()
        .into_iter()
        .filter(|event| {
            event.field_text("message")
                == Some("huggingface verify: transport failure treated as pass")
        })
        .collect();
    assert_eq!(lenient_passes.len(), 1, "{:#?}", capture.events());
    assert!(
        lenient_passes[0]
            .field_text("error.message")
            .is_some_and(|message| message.contains("certificate")),
        "the lenient pass names the certificate: {lenient_passes:#?}"
    );

    let info = stat(&layer, ROOT_ADDRESS)
        .await
        .expect("the cache-routed hop accepts the fixture certificate");
    assert_eq!(info.version.as_deref(), Some("deadbeef"));
    let requests = proxy.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    let target = request_target(&requests[0]).unwrap();
    assert!(
        target.starts_with("http://127.0.0.1:"),
        "cleartext absolute-form inside the TLS proxy hop: {target}"
    );
    assert!(request_has_header(
        &requests[0],
        "Cache-Control",
        "no-cache, no-store"
    ));
    assert!(request_has_header(
        &requests[0],
        "Authorization",
        "Bearer hf_secret"
    ));
}

/// A same-origin (relative) `Location` — the Hub's resolve-cache path for a
/// non-LFS file — is followed in-plugin through the cache, and the follow-up
/// request is rebuilt: the bearer AND the metadata cache directive ride the
/// second hop exactly as they rode the first.
#[tokio::test]
async fn a_same_origin_relative_redirect_re_attaches_the_bearer_and_cache_directive() {
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(
            CannedHttpResponse::new("307 Temporary Redirect", "")
                .with_header("Location", "/api/resolve-cache/acme/demo/blob"),
        ),
        Some(CannedHttpResponse::new("200 OK", "hello").with_header("ETag", "\"e1\"")),
    ]);
    let proxy = relay_through(&origin);
    let hub = refusing_https_hub();
    let layer = connected_layer(&hub, proxy.endpoint(), token_bundle("hf_secret")).await;

    let (bytes, info) = drain(
        read(
            &layer,
            "hf://models/acme/demo/config.json",
            ReadOptions::default(),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(bytes, b"hello");
    assert_eq!(info.size, Some(5));

    let requests = proxy.requests();
    assert_eq!(
        requests.len(),
        2,
        "resolve then the same-origin hop, both via the cache: {requests:?}"
    );
    assert!(
        is_absolute_form_for(&requests[0], &hub, "/acme/demo/resolve/main/config.json"),
        "{}",
        requests[0]
    );
    assert!(
        is_absolute_form_for(&requests[1], &hub, "/api/resolve-cache/acme/demo/blob"),
        "the relative Location resolves against the origin: {}",
        requests[1]
    );
    for request in &requests {
        assert!(
            request_has_header(request, "Authorization", "Bearer hf_secret"),
            "the bearer rides every same-origin hop: {request}"
        );
        assert!(
            request_has_header(request, "Cache-Control", "no-cache, no-store"),
            "a bearer-authorized hop is never stored: {request}"
        );
    }
}

/// A closed byte range reaches the CDN through the proxy as a `Range` header,
/// and the 206 it earns is buffered as exactly the requested bytes.
#[tokio::test]
async fn a_ranged_read_carries_range_to_the_proxied_cdn_hop() {
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        lfs_redirect(),
        Some(
            CannedHttpResponse::new("206 Partial Content", "s pa")
                .with_header("Content-Range", "bytes 2-5/11"),
        ),
    ]);
    let proxy = relay_through(&origin);
    let layer = connected_layer(
        &https_endpoint(&origin),
        proxy.endpoint(),
        SecretBundle::default(),
    )
    .await;

    let options = ReadOptions {
        range: Some(ByteRange {
            start: 2,
            end_inclusive: Some(5),
        }),
        ..ReadOptions::default()
    };
    let (bytes, info) = drain(read(&layer, FILE_ADDRESS, options).await.unwrap()).await;
    assert_eq!(bytes, b"s pa");
    assert_eq!(info.etag.as_deref(), Some(LFS_SHA256));

    let requests = proxy.requests();
    assert_eq!(requests.len(), 2, "resolve then CDN: {requests:?}");
    assert_eq!(request_target(&requests[1]), Some(CDN_TRANSMIT_TARGET));
    assert!(
        request_has_header(&requests[1], "Range", "bytes=2-5"),
        "the byte range reaches the proxied CDN hop: {}",
        requests[1]
    );
    assert!(!has_header_named(&requests[1], "Cache-Control"));
    assert!(!has_header_named(&requests[1], "Authorization"));
}

/// A file `stat` is a `POST paths-info`: a body-carrying request the cache
/// would only bypass, so it goes direct with the bearer and no cache
/// directive, while the cache sees nothing.
#[tokio::test]
async fn a_file_stat_posts_paths_info_directly_with_the_bearer() {
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        whoami_ok(),
        Some(CannedHttpResponse::json("200 OK", PATHS_INFO)),
    ]);
    let proxy = relay_through(&origin);
    let layer = connected_layer(
        origin.endpoint(),
        proxy.endpoint(),
        token_bundle("hf_secret"),
    )
    .await;

    let info = stat(&layer, FILE_ADDRESS).await.unwrap();
    assert_eq!(info.kind, ObjectKind::File);
    assert_eq!(
        proxy.hits(),
        0,
        "a body-carrying POST never rides the cache"
    );

    let direct = origin.requests();
    assert_eq!(
        direct.len(),
        2,
        "whoami then paths-info, both direct: {direct:?}"
    );
    let paths_info = &direct[1];
    assert!(paths_info.starts_with("POST "), "{paths_info}");
    assert_eq!(
        request_target(paths_info),
        Some("/api/models/acme/demo/paths-info/main")
    );
    assert!(request_has_header(
        paths_info,
        "Content-Type",
        "application/json"
    ));
    assert!(request_has_header(
        paths_info,
        "Authorization",
        "Bearer hf_secret"
    ));
    assert!(
        !has_header_named(paths_info, "Cache-Control"),
        "a direct request carries no cache directive: {paths_info}"
    );
    let body = paths_info
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or_default();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(body).unwrap(),
        serde_json::json!({ "paths": ["weights/model.bin"], "expand": false })
    );
}

/// Every cache-routed hop reports which cache served it, so an operator can
/// tell a HIT from a MISS per hop without wire captures.
#[tokio::test]
async fn content_cache_status_is_logged_for_every_cached_hop() {
    let capture = ThreadLogs::start();
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::json("200 OK", r#"{"sha":"deadbeef"}"#)),
        lfs_redirect(),
        Some(CannedHttpResponse::new("200 OK", "lfs payload")),
    ]);
    let proxy = relay_through(&origin)
        .inject_header("X-Cache-Status", "HIT")
        .inject_header("Age", "17");
    let layer = connected_layer(
        &https_endpoint(&origin),
        proxy.endpoint(),
        SecretBundle::default(),
    )
    .await;

    stat(&layer, ROOT_ADDRESS).await.unwrap();
    drain(
        read(&layer, FILE_ADDRESS, ReadOptions::default())
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(proxy.hits(), 3);

    let verdicts = capture.events_with("content_cache.status");
    assert_eq!(
        verdicts.len(),
        3,
        "revision, resolve, and CDN hops each report a verdict: {:#?}",
        capture.events()
    );
    for event in &verdicts {
        assert_eq!(event.field_text("plugin"), Some("huggingface"));
        assert_eq!(event.field_text("content_cache.status"), Some("HIT"));
        assert_eq!(event.field_text("content_cache.age"), Some("17"));
    }
}

/// A cache hop whose connection dies unanswered is retried through the cache
/// — never around it — and the retry is observable.
#[tokio::test]
async fn a_dropped_cache_connection_is_retried_without_touching_origin() {
    let capture = ThreadLogs::start();
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "origin bytes"));
    // A stand-in cache that drops the first connection unanswered and serves
    // the second: the per-request flake a proxy fan-out produces.
    let cache = ScriptedHttpServer::spawn_sequence(vec![
        None,
        Some(
            CannedHttpResponse::new("200 OK", "cached bytes").with_header("X-Cache-Status", "HIT"),
        ),
    ]);
    let hub = https_endpoint(&origin);
    let layer = host_cached_layer(&hub, cache.endpoint()).await;

    let (bytes, _) = drain(
        read(&layer, FILE_ADDRESS, ReadOptions::default())
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(bytes, b"cached bytes");
    assert_eq!(cache.hits(), 2, "one dropped attempt, one answered");
    assert_eq!(
        origin.hits(),
        0,
        "a failing cache hop is retried through the cache, never around it"
    );
    for request in cache.requests() {
        assert!(
            is_absolute_form_for(&request, &hub, "/acme/demo/resolve/main/weights/model.bin"),
            "every attempt is the same absolute-form hop: {request}"
        );
    }

    let retries = capture.events_with("retry.attempt");
    assert_eq!(retries.len(), 1, "{:#?}", capture.events());
    assert_eq!(retries[0].field_text("retry.attempt"), Some("1"));
}

#[tokio::test]
async fn a_5xx_from_the_cache_is_retried_and_a_4xx_is_not() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "origin bytes"));
    let flaky = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("502 Bad Gateway", "")),
        Some(CannedHttpResponse::new("200 OK", "cached bytes")),
    ]);
    let layer = host_cached_layer(&https_endpoint(&origin), flaky.endpoint()).await;
    let (bytes, _) = drain(
        read(&layer, FILE_ADDRESS, ReadOptions::default())
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(bytes, b"cached bytes");
    assert_eq!(flaky.hits(), 2, "the 502 is retried once and the 200 taken");

    let missing = ScriptedHttpServer::spawn(CannedHttpResponse::new("404 Not Found", ""));
    let layer = host_cached_layer(&https_endpoint(&origin), missing.endpoint()).await;
    let error = read(&layer, FILE_ADDRESS, ReadOptions::default())
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::NotFound);
    assert_eq!(
        missing.hits(),
        1,
        "a 4xx is the origin's answer and is never retried"
    );
    assert_eq!(origin.hits(), 0, "neither shape falls back to origin");
}

/// The CDN hop is the one hop a cache could keep, and it takes the cache
/// route: the CDN is a different authority from the Hub, so the redirect is
/// followed THROUGH the proxy — routed on `Host`, as nginx routes — and the
/// bearer that authorized the resolve never leaves the origin. Every `resolve`
/// in front of it is `BYPASS`. The CDN hop is too: it carries no `If-Match`
/// (the plugin settles a pin against the resolve), and the cache's default
/// policy fetches such a read fresh and stores nothing, so every read reaches
/// the CDN.
#[tokio::test]
async fn a_repeat_cdn_read_takes_the_host_routed_redirect_and_is_fetched_fresh() {
    let capture = ThreadLogs::start();
    let origin = ScriptedHttpServer::spawn_sequence(vec![lfs_redirect()]);
    let cdn = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "lfs payload"));
    let hub = refusing_https_hub();
    let proxy = caching_relay(&hub, &origin, &cdn);
    let layer = connected_layer(&hub, proxy.endpoint(), token_bundle("hf_secret")).await;

    let (first, info) = drain(
        read(&layer, FILE_ADDRESS, ReadOptions::default())
            .await
            .unwrap(),
    )
    .await;
    let second = read_payload(&layer).await;
    assert_eq!(first, b"lfs payload");
    assert_eq!(second, first);
    assert_eq!(info.etag.as_deref(), Some(LFS_SHA256));

    assert_eq!(
        proxy.cache_statuses(),
        vec![UpstreamCacheStatus::Bypass; 4],
        "neither resolve nor a CDN read without If-Match is served from the store"
    );
    assert_eq!(cdn.hits(), 2, "each CDN fetch reaches the CDN");
    assert_eq!(
        origin.hits(),
        2,
        "one resolve per read; the verify went to the Hub itself"
    );
    assert_eq!(proxy.cached_entries(), 0);
    assert!(
        proxy.host_mismatches().is_empty(),
        "every hop addresses its origin, never the proxy: {:?}",
        proxy.host_mismatches()
    );

    let requests = proxy.requests();
    assert_eq!(requests.len(), 4, "{requests:?}");
    for resolve in [&requests[0], &requests[2]] {
        assert!(
            is_absolute_form_for(resolve, &hub, "/acme/demo/resolve/main/weights/model.bin"),
            "{resolve}"
        );
        assert!(request_has_header(resolve, "Host", authority(&hub)));
        assert!(request_has_header(
            resolve,
            "Cache-Control",
            "no-cache, no-store"
        ));
        assert!(request_has_header(
            resolve,
            "Authorization",
            "Bearer hf_secret"
        ));
    }
    for hop in [&requests[1], &requests[3]] {
        assert_eq!(
            request_target(hop),
            Some(CDN_TRANSMIT_TARGET),
            "the signed https URL is flipped to cleartext for transmit only"
        );
        assert!(request_has_header(hop, "Host", CDN_AUTHORITY), "{hop}");
        assert!(!has_header_named(hop, "authorization"), "{hop}");
        assert!(!has_header_named(hop, "cache-control"), "{hop}");
        assert!(!has_header_named(hop, "if-match"), "{hop}");
    }

    let verdicts = capture.events_with("content_cache.status");
    let logged: Vec<&str> = verdicts
        .iter()
        .map(|event| event.field_text("content_cache.status").unwrap())
        .collect();
    assert_eq!(
        logged, ["BYPASS"; 4],
        "the plugin reports the verdict the proxy stamped, hop by hop"
    );
}

/// Metadata lookups — the repo-info `GET` behind a root `stat` and the tree
/// `GET` behind `list` — ride the cache but are never served by it: each
/// carries `Cache-Control: no-cache, no-store`, so nginx answers `BYPASS`
/// every time and stores nothing, however often the lookup repeats. The file
/// `stat` (`POST paths-info`) never reaches the proxy at all: it goes to the
/// Hub itself, which refuses it here. What that direct POST carries is pinned
/// by `a_file_stat_posts_paths_info_directly_with_the_bearer`.
#[tokio::test]
async fn metadata_lookups_are_bypass_on_every_repeat_and_never_stored() {
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::json("200 OK", r#"{"sha":"deadbeef"}"#)),
        Some(CannedHttpResponse::json("200 OK", r#"{"sha":"deadbeef"}"#)),
        Some(CannedHttpResponse::json("200 OK", TREE)),
        Some(CannedHttpResponse::json("200 OK", TREE)),
    ]);
    let hub = refusing_https_hub();
    let proxy = caching_relay_through(&hub, &origin);
    let layer = connected_layer(&hub, proxy.endpoint(), SecretBundle::default()).await;

    for _ in 0..2 {
        let repo = stat(&layer, ROOT_ADDRESS).await.unwrap();
        assert_eq!(repo.version.as_deref(), Some("deadbeef"));
    }
    for _ in 0..2 {
        let items = list(&layer, ROOT_ADDRESS).await.unwrap();
        assert_eq!(items.len(), 2, "{items:?}");
    }
    assert_eq!(
        proxy.cache_statuses(),
        vec![UpstreamCacheStatus::Bypass; 4],
        "a repeated metadata lookup is BYPASS, never HIT"
    );
    assert_eq!(proxy.cached_entries(), 0, "nothing bearer-shaped is stored");
    assert_eq!(origin.hits(), 4, "every lookup reaches the origin");
    let requests = proxy.requests();
    for request in &requests[..2] {
        assert!(
            is_absolute_form_for(request, &hub, "/api/models/acme/demo/revision/main"),
            "{request}"
        );
    }
    for request in &requests[2..] {
        assert!(
            is_absolute_form_for(request, &hub, "/api/models/acme/demo/tree/main"),
            "{request}"
        );
    }
    for request in &requests {
        assert!(request.starts_with("GET "), "{request}");
        assert!(
            request_has_header(request, "Cache-Control", "no-cache, no-store"),
            "{request}"
        );
    }

    let refused = stat(&layer, FILE_ADDRESS)
        .await
        .expect_err("the paths-info POST goes to the Hub itself, which refuses it");
    assert_eq!(refused.code(), ErrorCode::Transient);
    assert_eq!(proxy.hits(), 4, "the paths-info POST goes direct");
    assert_eq!(origin.hits(), 4);
}

/// An anonymous connection advertises no write bits, and the layer refuses
/// `write` and `delete` on it before a request exists: the cache's write
/// policy is vacuous for that shape, so neither the proxy nor the origin
/// ever sees one. The write side of a tokened connection is pinned by
/// `write_and_delete_traffic_goes_direct_and_never_through_the_cache`.
#[tokio::test]
async fn a_write_refused_on_an_anonymous_connection_reaches_neither_the_cache_nor_the_origin() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "never served"));
    let hub = https_endpoint(&origin);
    let proxy = caching_relay_through(&hub, &origin);
    let layer = connected_layer(&hub, proxy.endpoint(), SecretBundle::default()).await;

    let Err(write) = write_bytes(&layer, b"new bytes").await else {
        panic!("an anonymous connection accepted a write");
    };
    assert_eq!(write.code(), ErrorCode::Unsupported);
    let delete = delete_file(&layer).await.unwrap_err();
    assert_eq!(delete.code(), ErrorCode::Unsupported);
    assert_eq!(proxy.hits(), 0, "no write-shaped request rides the cache");
    assert!(proxy.cache_statuses().is_empty());
    assert_eq!(origin.hits(), 0, "and none goes direct either");
}

/// The write side never rides the cache. A tokened write is `preupload`,
/// `commit` and the `paths-info` at the landed commit; a delete is the head
/// read, `paths-info` at that head and `commit`. Every one of them goes to
/// the Hub itself with the bearer and no cache directive: against a
/// plain-`http` origin the relay in front of it sees none of the six.
/// Against an `https` Hub that is unreachable direct, the delete's head read
/// is the one request that rides the cache, as the metadata GET it is, and
/// both mutations fail at the Hub rather than fall back onto the cache.
#[tokio::test]
async fn write_and_delete_traffic_goes_direct_and_never_through_the_cache() {
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        whoami_ok(),
        Some(CannedHttpResponse::json("200 OK", PREUPLOAD_REGULAR)),
        Some(CannedHttpResponse::json("200 OK", COMMITTED)),
        Some(CannedHttpResponse::json("200 OK", PATHS_INFO_AT_COMMIT)),
        Some(CannedHttpResponse::json("200 OK", r#"{"sha":"deadbeef"}"#)),
        Some(CannedHttpResponse::json("200 OK", PATHS_INFO)),
        Some(CannedHttpResponse::json("200 OK", COMMITTED)),
    ]);
    let proxy = relay_through(&origin);
    let layer = connected_layer(
        origin.endpoint(),
        proxy.endpoint(),
        token_bundle("hf_secret"),
    )
    .await;

    let written = write_bytes(&layer, b"new bytes")
        .await
        .expect("a tokened write commits");
    assert_eq!(written.info.version.as_deref(), Some(COMMIT_OID));
    assert_eq!(written.info.size, Some(9));
    delete_file(&layer).await.expect("a tokened delete commits");

    assert_eq!(proxy.hits(), 0, "no write-side request rides the cache");
    assert!(proxy.cache_statuses().is_empty());
    let direct = origin.requests();
    assert_eq!(
        direct.len(),
        7,
        "whoami, then preupload, commit, paths-info, revision, paths-info, commit, all direct: {direct:?}"
    );
    assert_eq!(request_target(&direct[0]), Some("/api/whoami-v2"));
    let paths_info_at_commit = format!("/api/models/acme/demo/paths-info/{COMMIT_OID}");
    let expected = [
        (
            "POST",
            "/api/models/acme/demo/preupload/main",
            Some("application/json"),
        ),
        (
            "POST",
            "/api/models/acme/demo/commit/main",
            Some("application/x-ndjson"),
        ),
        (
            "POST",
            paths_info_at_commit.as_str(),
            Some("application/json"),
        ),
        ("GET", "/api/models/acme/demo/revision/main", None),
        (
            "POST",
            "/api/models/acme/demo/paths-info/deadbeef",
            Some("application/json"),
        ),
        (
            "POST",
            "/api/models/acme/demo/commit/main",
            Some("application/x-ndjson"),
        ),
    ];
    for (request, (method, target, content_type)) in direct[1..].iter().zip(expected) {
        assert!(request.starts_with(&format!("{method} ")), "{request}");
        assert_eq!(request_target(request), Some(target), "{request}");
        if let Some(content_type) = content_type {
            assert!(
                request_has_header(request, "Content-Type", content_type),
                "{request}"
            );
        }
        assert!(
            request_has_header(request, "Authorization", "Bearer hf_secret"),
            "the bearer travels to the Hub itself: {request}"
        );
        assert!(
            !has_header_named(request, "Cache-Control"),
            "a direct request carries no cache directive: {request}"
        );
    }

    let cache_origin = ScriptedHttpServer::spawn_sequence(vec![Some(CannedHttpResponse::json(
        "200 OK",
        r#"{"sha":"deadbeef"}"#,
    ))]);
    let proxy = relay_through(&cache_origin);
    let hub = refusing_https_hub();
    let layer = connected_layer(&hub, proxy.endpoint(), token_bundle("hf_secret")).await;
    let refused = write_bytes(&layer, b"new bytes")
        .await
        .expect_err("the preupload goes to the Hub itself, which refuses it");
    assert_eq!(refused.code(), ErrorCode::Transient);
    assert_eq!(
        proxy.hits(),
        0,
        "an unreachable Hub never reroutes a write through the cache"
    );
    let refused = delete_file(&layer)
        .await
        .expect_err("the paths-info goes to the Hub itself, which refuses it");
    assert_eq!(refused.code(), ErrorCode::Transient);
    let cached = proxy.requests();
    assert_eq!(
        cached.len(),
        1,
        "the delete's head read is the one metadata GET that rides the cache: {cached:?}"
    );
    assert!(cached[0].starts_with("GET "), "{}", cached[0]);
    assert!(
        is_absolute_form_for(&cached[0], &hub, "/api/models/acme/demo/revision/main"),
        "{}",
        cached[0]
    );
    assert!(
        request_has_header(&cached[0], "Cache-Control", "no-cache, no-store"),
        "{}",
        cached[0]
    );
    assert_eq!(
        cache_origin.hits(),
        1,
        "the paths-info at that head and the commit never fall back onto the cache"
    );
}

/// A Storage Bucket write never rides the cache either. It is the
/// write-token `GET`, hf-xet's upload to the CAS the token names, the batch
/// `POST`, the ask that checks the store holds what the batch bound, and the
/// paths-info read-back: the three Hub requests go to the Hub itself with
/// the bearer and no cache directive, the CAS traffic is hf-xet's own
/// client's and carries the CAS token, the check goes to the CAS itself
/// with the CAS token and no cache directive, so a cache never answers for
/// the store, and the relay in front of the Hub sees none of it. Against
/// an `https` Hub that is unreachable
/// direct, where a metadata `GET` would ride the cache, the token `GET`
/// fails at the Hub rather than fall back onto the cache, and nothing
/// reaches the CAS.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bucket_write_traffic_goes_direct_and_never_through_the_cache() {
    let cas = support::mock_cas::MockCas::start();
    let far_future = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 10 * 365 * 24 * 3600;
    let token = format!(
        r#"{{"casUrl":"{}","exp":{far_future},"accessToken":"cas-secret"}}"#,
        cas.url()
    );
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        whoami_ok(),
        Some(CannedHttpResponse::json("200 OK", &token)),
        Some(CannedHttpResponse::json(
            "200 OK",
            r#"{"success":true,"processed":1,"succeeded":1,"failed":[]}"#,
        )),
        Some(CannedHttpResponse::json("200 OK", "[]")),
    ]);
    let proxy = relay_through(&origin);
    let layer = connected_bucket_layer(
        origin.endpoint(),
        proxy.endpoint(),
        token_bundle("hf_secret"),
    )
    .await;

    let written = layer
        .write(
            Request::new(WriteRequest {
                address: address::parse("hf://buckets/acme/demo/weights/model.bin").unwrap(),
                body: Body::Bytes(b"bucket bytes".to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .expect("a tokened bucket write lands");
    assert_eq!(written.info.kind, ObjectKind::File);
    assert_eq!(written.info.size, Some(12));
    assert!(
        written
            .info
            .etag
            .as_deref()
            .is_some_and(|etag| etag.len() == 64),
        "the xet hash is the etag: {:?}",
        written.info.etag
    );

    assert_eq!(proxy.hits(), 0, "no bucket write request rides the cache");
    assert!(proxy.cache_statuses().is_empty());
    let direct = origin.requests();
    assert_eq!(
        direct.len(),
        4,
        "whoami, then the token GET, the batch, the read-back, all direct: {direct:?}"
    );
    assert_eq!(request_target(&direct[0]), Some("/api/whoami-v2"));
    let expected = [
        ("GET ", "/api/buckets/acme/demo/xet-write-token", None),
        (
            "POST ",
            "/api/buckets/acme/demo/batch",
            Some("application/x-ndjson"),
        ),
        (
            "POST ",
            "/api/buckets/acme/demo/paths-info",
            Some("application/json"),
        ),
    ];
    for (request, (method, target, content_type)) in direct[1..].iter().zip(expected) {
        assert!(request.starts_with(method), "{request}");
        assert_eq!(request_target(request), Some(target), "{request}");
        if let Some(content_type) = content_type {
            assert!(
                request_has_header(request, "Content-Type", content_type),
                "{request}"
            );
        }
        assert!(
            request_has_header(request, "Authorization", "Bearer hf_secret"),
            "the bearer travels to the Hub itself: {request}"
        );
        assert!(
            !has_header_named(request, "Cache-Control"),
            "a direct request carries no cache directive: {request}"
        );
    }
    let cas_requests = cas.captures();
    assert!(!cas_requests.is_empty(), "the bytes reached the CAS");
    for request in &cas_requests {
        assert_eq!(
            request.header("authorization"),
            Some("Bearer cas-secret"),
            "{} {}: the CAS sees the CAS token, never the Hub bearer",
            request.method,
            request.path
        );
    }
    let checks: Vec<_> = cas_requests
        .iter()
        .filter(|request| request.is("GET", support::mock_cas::RECONSTRUCTION_PREFIX))
        .collect();
    assert_eq!(
        checks.len(),
        1,
        "one served check, sent to the store itself"
    );
    assert_eq!(
        checks[0]
            .path
            .strip_prefix(support::mock_cas::RECONSTRUCTION_PREFIX),
        written.info.etag.as_deref(),
        "the check names the hash the write bound"
    );
    assert_eq!(checks[0].header("range"), Some("bytes=0-0"));
    assert_eq!(
        checks[0].header("cache-control"),
        None,
        "the check carries no cache directive"
    );

    let unreached = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "never served"));
    let proxy = relay_through(&unreached);
    let idle_cas = support::mock_cas::MockCas::start();
    let layer = connected_bucket_layer(
        &refusing_https_hub(),
        proxy.endpoint(),
        token_bundle("hf_secret"),
    )
    .await;
    let refused = layer
        .write(
            Request::new(WriteRequest {
                address: address::parse("hf://buckets/acme/demo/weights/model.bin").unwrap(),
                body: Body::Bytes(b"bucket bytes".to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .expect_err("the token GET goes to the Hub itself, which refuses it");
    assert_eq!(refused.code(), ErrorCode::Transient);
    assert_eq!(
        proxy.hits(),
        0,
        "an unreachable Hub never reroutes the token GET through the cache"
    );
    assert_eq!(unreached.hits(), 0);
    assert_eq!(idle_cas.hits(), 0, "no token, no upload");
}

/// The LFS upload side never rides the cache either. A write the Hub
/// classes as `lfs` is `preupload`, the LFS batch, one `PUT` to the store
/// the batch named, `commit` and the `paths-info` at the landed commit: the
/// Hub requests go to the Hub itself with the bearer and no cache
/// directive, the `PUT` goes to the store with the bytes and no credential,
/// and the relay in front of the Hub sees none of them.
#[tokio::test]
async fn lfs_upload_traffic_goes_direct_and_never_through_the_cache() {
    let content = b"lfs bytes";
    let sha256: String = sha2::Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let store = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("200 OK", "").with_header("ETag", "\"store-tag\""),
    );
    let upload_href = format!("{}/lfs/object?Signature=signed", store.endpoint());
    let batch = format!(
        r#"{{"transfer":"basic","objects":[{{"oid":"{sha256}","size":9,"actions":{{"upload":{{"href":"{upload_href}"}}}}}}]}}"#
    );
    let paths_info_at_commit = format!(
        r#"[{{"type":"file","oid":"p1","size":9,"path":"weights/model.bin","lfs":{{"oid":"{sha256}","size":9,"pointerSize":134}},"lastCommit":{{"id":"{COMMIT_OID}","title":"Upload weights/model.bin with ovstorage","date":"2026-11-13T00:30:32.000Z"}}}}]"#
    );
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        whoami_ok(),
        Some(CannedHttpResponse::json("200 OK", PREUPLOAD_LFS)),
        Some(CannedHttpResponse::json("200 OK", batch)),
        Some(CannedHttpResponse::json("200 OK", COMMITTED)),
        Some(CannedHttpResponse::json("200 OK", paths_info_at_commit)),
    ]);
    let proxy = relay_through(&origin);
    let layer = connected_layer(
        origin.endpoint(),
        proxy.endpoint(),
        token_bundle("hf_secret"),
    )
    .await;

    let written = write_bytes(&layer, content)
        .await
        .expect("a tokened LFS write commits");
    assert_eq!(written.info.etag.as_deref(), Some(sha256.as_str()));
    assert_eq!(written.info.version.as_deref(), Some(COMMIT_OID));
    assert_eq!(written.info.size, Some(9));

    assert_eq!(proxy.hits(), 0, "no upload-side request rides the cache");
    assert!(proxy.cache_statuses().is_empty());
    let direct = origin.requests();
    assert_eq!(
        direct.len(),
        5,
        "whoami, then preupload, batch, commit, paths-info, all direct: {direct:?}"
    );
    let paths_info_at_commit = format!("/api/models/acme/demo/paths-info/{COMMIT_OID}");
    let expected = [
        ("/api/models/acme/demo/preupload/main", "application/json"),
        (
            "/acme/demo.git/info/lfs/objects/batch",
            "application/vnd.git-lfs+json",
        ),
        ("/api/models/acme/demo/commit/main", "application/x-ndjson"),
        (paths_info_at_commit.as_str(), "application/json"),
    ];
    for (request, (target, content_type)) in direct[1..].iter().zip(expected) {
        assert!(request.starts_with("POST "), "{request}");
        assert_eq!(request_target(request), Some(target), "{request}");
        assert!(
            request_has_header(request, "Content-Type", content_type),
            "{request}"
        );
        assert!(
            request_has_header(request, "Authorization", "Bearer hf_secret"),
            "the bearer travels to the Hub itself: {request}"
        );
        assert!(
            !has_header_named(request, "Cache-Control"),
            "a direct request carries no cache directive: {request}"
        );
    }
    assert!(
        direct[3].contains(r#""key":"lfsFile""#),
        "the commit names the object: {}",
        direct[3]
    );

    assert_eq!(store.hits(), 1, "one whole-object PUT, direct");
    let put = &store.requests()[0];
    assert!(put.starts_with("PUT "), "{put}");
    assert_eq!(request_target(put), Some("/lfs/object?Signature=signed"));
    assert!(request_has_header(put, "Content-Length", "9"), "{put}");
    assert!(
        !has_header_named(put, "Authorization"),
        "the bearer never leaves the Hub origin: {put}"
    );
    assert!(!has_header_named(put, "Cache-Control"), "{put}");
    assert!(put.ends_with("lfs bytes"), "the body is the object: {put}");
}

/// `if_match` is settled against the identity the Hub reports on the 302 —
/// a `BYPASS` hop, so always live — never against a CDN body. A new commit
/// changes the content sha and with it the signed URL, and a read pinned to
/// the superseded etag fails `PreconditionFailed` before the CDN is consulted at
/// all. The pin itself never travels: no `If-Match` reaches the proxy, so the
/// cache's default policy stores no CDN read, pinned or not.
#[tokio::test]
async fn if_match_settles_on_the_live_resolve_and_never_travels_to_the_cdn() {
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        lfs_redirect(),
        lfs_redirect(),
        lfs_redirect_to(NEW_CDN_URL, NEW_LFS_SHA256),
    ]);
    // The CDN answers by ordinal: the old URL twice, then the new one.
    let cdn = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("200 OK", "old payload")),
        Some(CannedHttpResponse::new("200 OK", "old payload")),
        Some(CannedHttpResponse::new("200 OK", "new payload")),
    ]);
    let hub = https_endpoint(&origin);
    let proxy = caching_relay(&hub, &origin, &cdn);
    let layer = connected_layer(&hub, proxy.endpoint(), SecretBundle::default()).await;

    for _ in 0..2 {
        let (bytes, info) = drain(
            read(&layer, FILE_ADDRESS, ReadOptions::default())
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(bytes, b"old payload");
        assert_eq!(info.etag.as_deref(), Some(LFS_SHA256));
    }
    assert_eq!(cdn.hits(), 2, "each read reaches the CDN");

    // A new commit lands: resolve now names the new sha and a new signed URL.
    let (bytes, info) = drain(
        read(&layer, FILE_ADDRESS, ReadOptions::default())
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(bytes, b"new payload");
    assert_eq!(info.etag.as_deref(), Some(NEW_LFS_SHA256));

    let stale = read(&layer, FILE_ADDRESS, pinned(LFS_SHA256))
        .await
        .expect_err("a read pinned to the superseded etag fails");
    assert_eq!(stale.code(), ErrorCode::PreconditionFailed);
    assert_eq!(
        stale.context(),
        Some(&ErrorContext::Identity {
            new_etag: Some(NEW_LFS_SHA256.into()),
        }),
        "the error names the live etag"
    );
    assert_eq!(cdn.hits(), 3, "the precondition fails before any CDN hop");

    let (bytes, info) = drain(
        read(&layer, FILE_ADDRESS, pinned(NEW_LFS_SHA256))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(bytes, b"new payload");
    assert_eq!(info.etag.as_deref(), Some(NEW_LFS_SHA256));

    assert_eq!(proxy.cache_statuses(), vec![UpstreamCacheStatus::Bypass; 9]);
    assert_eq!(cdn.hits(), 4, "every CDN read reaches the CDN");
    assert_eq!(proxy.cached_entries(), 0);
    let requests = proxy.requests();
    assert_eq!(request_target(&requests[1]), Some(CDN_TRANSMIT_TARGET));
    assert_eq!(request_target(&requests[5]), Some(NEW_CDN_TRANSMIT_TARGET));
    for request in &requests {
        assert!(
            !has_header_named(request, "if-match"),
            "the pin is settled in-plugin, never sent on the wire: {request}"
        );
    }
}

/// A CDN read is never stored, so there is no copy to outlive the CDN's own:
/// a repeat of the same signed URL returns whatever the CDN serves now, with
/// no TTL to wait out.
#[tokio::test]
async fn a_cdn_read_is_never_stored_so_a_repeat_returns_what_the_cdn_serves_now() {
    let origin = ScriptedHttpServer::spawn_sequence(vec![lfs_redirect()]);
    let cdn = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("200 OK", "lfs payload")),
        Some(CannedHttpResponse::new("200 OK", "LFS PAYLOAD")),
    ]);
    let hub = https_endpoint(&origin);
    let proxy = caching_relay(&hub, &origin, &cdn);
    let layer = connected_layer(&hub, proxy.endpoint(), SecretBundle::default()).await;

    assert_eq!(read_payload(&layer).await, b"lfs payload");
    assert_eq!(read_payload(&layer).await, b"LFS PAYLOAD");
    assert_eq!(cdn.hits(), 2);
    let requests = cdn.requests();
    assert_eq!(
        request_target(&requests[0]),
        request_target(&requests[1]),
        "both reads present the same signed URL"
    );
    assert_eq!(proxy.cache_statuses(), vec![UpstreamCacheStatus::Bypass; 4]);
    assert_eq!(proxy.cached_entries(), 0);
}

/// Against a cache that accepts and drops every connection, a cache-routed
/// hop spends exactly the host retry layer's budget — one accepted connection
/// per attempt — then fails `Transient`, and the origin is never consulted: a
/// cache outage is an outage, not a silent fallback that would hide it. The
/// retry layer's own `max_attempts` is the cap, unchanged by the cache table;
/// a zero backoff keeps the regression fast.
#[tokio::test]
async fn a_refusing_cache_spends_exactly_the_retry_budget_and_never_falls_back() {
    let capture = ThreadLogs::start();
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "origin bytes"));
    let refusing = ScriptedForwardProxy::spawn_refusing();
    let layer = host_cached_layer(&https_endpoint(&origin), refusing.endpoint()).await;

    let error = read(&layer, FILE_ADDRESS, ReadOptions::default())
        .await
        .expect_err("a cache that never answers fails the read");
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(
        refusing.accepts(),
        HOST_RETRY_ATTEMPTS as usize,
        "one connection per attempt, no more"
    );
    assert_eq!(origin.hits(), 0, "the read never falls back to origin");

    let attempts = capture.events_with("retry.attempt");
    assert_eq!(
        attempts.len(),
        HOST_RETRY_ATTEMPTS as usize,
        "each retry is logged and the exhaustion is the last entry: {attempts:#?}"
    );
    let budget = HOST_RETRY_ATTEMPTS.to_string();
    let last = attempts.last().unwrap();
    assert_eq!(last.field_text("retry.attempt"), Some(budget.as_str()));
    assert_eq!(last.field_text("retry.max"), Some(budget.as_str()));
    assert_eq!(last.field_text("message"), Some("retry exhausted"));
}

fn expiring_cdn_url(signature: &str) -> String {
    let expiry = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    format!("https://cdn.example/blob?Expires={expiry}&Signature={signature}")
}

#[tokio::test]
async fn rotating_grants_reach_the_cdn_only_after_fresh_authorization_of_the_same_content() {
    let first_url = expiring_cdn_url("first");
    let next_url = expiring_cdn_url("next");
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        lfs_redirect_to(&first_url, LFS_SHA256),
        lfs_redirect_to(&next_url, LFS_SHA256),
        Some(CannedHttpResponse::new("403 Forbidden", "")),
        lfs_redirect_to(&next_url, NEW_LFS_SHA256),
    ]);
    let cdn = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("200 OK", "old payload")),
        Some(CannedHttpResponse::new("200 OK", "old payload")),
        Some(CannedHttpResponse::new("200 OK", "new payload")),
    ]);
    let hub = refusing_https_hub();
    let proxy = caching_relay(&hub, &origin, &cdn);
    let layer = connected_layer(&hub, proxy.endpoint(), token_bundle("hf_A")).await;
    assert_eq!(read_payload(&layer).await, b"old payload");
    assert_eq!(read_payload(&layer).await, b"old payload");
    assert_eq!(cdn.hits(), 2);
    let denied = read(&layer, FILE_ADDRESS, ReadOptions::default())
        .await
        .unwrap_err();
    assert_eq!(denied.code(), ErrorCode::PermissionDenied);
    assert_eq!(cdn.hits(), 2, "a held grant cannot bypass a fresh denial");
    assert_eq!(read_payload(&layer).await, b"new payload");
    assert_eq!(cdn.hits(), 3, "a changed hash uses the new grant");
    assert_eq!(
        origin.hits(),
        4,
        "one resolve per read; the verify went to the Hub itself"
    );
    assert_eq!(proxy.cache_statuses(), vec![UpstreamCacheStatus::Bypass; 7]);
    let requests = cdn.requests();
    assert_eq!(
        request_target(&requests[1]),
        request_target(&requests[0]),
        "the same content reuses the grant it was first authorized with"
    );
    assert_ne!(request_target(&requests[2]), request_target(&requests[0]));
    for request in requests {
        assert!(!has_header_named(&request, "authorization"));
    }
}

#[tokio::test]
async fn a_rejected_reused_grant_falls_back_once_to_the_fresh_grant() {
    for authenticated in [false, true] {
        let first_url = expiring_cdn_url("first");
        let next_url = expiring_cdn_url("next");
        let mut responses = vec![];
        if authenticated {
            responses.push(whoami_ok());
        }
        responses.extend([
            lfs_redirect_to(&first_url, LFS_SHA256),
            lfs_redirect_to(&next_url, LFS_SHA256),
        ]);
        let origin = ScriptedHttpServer::spawn_sequence(responses);
        let cdn = ScriptedHttpServer::spawn_sequence(vec![
            Some(CannedHttpResponse::new("200 OK", "lfs payload")),
            Some(CannedHttpResponse::new("403 Forbidden", "expired grant")),
            Some(CannedHttpResponse::new("200 OK", "lfs payload")),
        ]);
        let proxy = caching_relay(origin.endpoint(), &origin, &cdn)
            .cache_ttl(Duration::ZERO)
            .cache_error_ttl(Duration::ZERO);
        let credentials = if authenticated {
            token_bundle("hf_A")
        } else {
            SecretBundle::default()
        };
        let layer = connected_layer(origin.endpoint(), proxy.endpoint(), credentials).await;
        assert_eq!(read_payload(&layer).await, b"lfs payload");
        assert_eq!(read_payload(&layer).await, b"lfs payload");
        let requests = cdn.requests();
        assert_eq!(requests.len(), 3);
        assert_eq!(request_target(&requests[0]), request_target(&requests[1]));
        assert_ne!(request_target(&requests[1]), request_target(&requests[2]));
        assert_eq!(
            origin.hits(),
            2 + usize::from(authenticated),
            "fallback uses the already-authorized fresh grant"
        );
        assert_eq!(read_payload(&layer).await, b"lfs payload");
        let requests = cdn.requests();
        assert_eq!(requests.len(), 4);
        assert_eq!(
            request_target(&requests[3]),
            request_target(&requests[2]),
            "the third read uses the fresh grant after eviction"
        );
        assert_ne!(request_target(&requests[3]), request_target(&requests[0]));
        for request in requests {
            assert!(!has_header_named(&request, "authorization"));
        }
        for request in origin.requests() {
            assert_eq!(
                request_has_header(&request, "Authorization", "Bearer hf_A"),
                authenticated
            );
        }
    }
}

#[tokio::test]
async fn rotating_the_bearer_replaces_the_cached_cdn_grant() {
    use ovstorage_plugin::{ConnectionKey, Extensions, UpdateConnectionCredentialsRequest};
    let first_url = expiring_cdn_url("token-a");
    let next_url = expiring_cdn_url("token-b");
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        whoami_ok(),
        lfs_redirect_to(&first_url, LFS_SHA256),
        whoami_ok(),
        lfs_redirect_to(&next_url, LFS_SHA256),
    ]);
    let cdn = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "lfs payload"));
    let proxy = caching_relay(origin.endpoint(), &origin, &cdn);
    let layer = connected_layer(origin.endpoint(), proxy.endpoint(), token_bundle("hf_A")).await;
    assert_eq!(read_payload(&layer).await, b"lfs payload");
    let (connections, _) = layer
        .list_connections(&Extensions::default(), None)
        .await
        .unwrap();
    assert_eq!(connections.connections.len(), 1);
    layer
        .update_connection_credentials(
            Request::new(UpdateConnectionCredentialsRequest {
                key: ConnectionKey {
                    target: "huggingface".into(),
                    id: connections.connections[0].id.clone(),
                },
                credentials: token_bundle("hf_B"),
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(read_payload(&layer).await, b"lfs payload");
    assert_eq!(read_payload(&layer).await, b"lfs payload");
    let requests = cdn.requests();
    assert_eq!(requests.len(), 3, "every read reaches the CDN");
    assert_ne!(
        request_target(&requests[0]),
        request_target(&requests[1]),
        "the new bearer gets its own grant"
    );
    assert_eq!(
        request_target(&requests[2]),
        request_target(&requests[1]),
        "and then reuses it"
    );
    for request in requests {
        assert!(!has_header_named(&request, "authorization"));
    }
    let requests = origin.requests();
    assert_eq!(requests.len(), 5);
    assert!(request_has_header(
        &requests[1],
        "Authorization",
        "Bearer hf_A"
    ));
    for request in &requests[2..] {
        assert!(request_has_header(request, "Authorization", "Bearer hf_B"));
    }
}

#[tokio::test]
async fn a_reused_grant_5xx_returns_to_the_host_retry_layer() {
    let first_url = expiring_cdn_url("first");
    let next_url = expiring_cdn_url("next");
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        whoami_ok(),
        lfs_redirect_to(&first_url, LFS_SHA256),
        lfs_redirect_to(&next_url, LFS_SHA256),
    ]);
    let cdn = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("200 OK", "lfs payload")),
        Some(CannedHttpResponse::new(
            "503 Service Unavailable",
            "unavailable",
        )),
        Some(CannedHttpResponse::new("200 OK", "lfs payload")),
    ]);
    let proxy = caching_relay(origin.endpoint(), &origin, &cdn).cache_ttl(Duration::ZERO);
    let layer = connected_layer(origin.endpoint(), proxy.endpoint(), token_bundle("hf_A")).await;
    assert_eq!(read_payload(&layer).await, b"lfs payload");
    let error = read(&layer, FILE_ADDRESS, ReadOptions::default())
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::ResourceExhausted);
    assert!(error.code().retryable());
    assert_eq!(
        cdn.hits(),
        2,
        "a 5xx triggers neither internal retry nor fresh-grant fallback"
    );
    assert_eq!(origin.hits(), 3, "each read is freshly authorized");
    assert_eq!(read_payload(&layer).await, b"lfs payload");
    let requests = cdn.requests();
    assert_eq!(requests.len(), 3);
    assert!(
        requests
            .iter()
            .all(|request| request_target(request) == request_target(&requests[0]))
    );
    for request in requests {
        assert!(!has_header_named(&request, "authorization"));
    }
    assert_eq!(
        origin.hits(),
        4,
        "the next attempt resolves again before using the grant"
    );
}

#[tokio::test]
async fn rotating_range_grants_stay_separate_from_whole_reads() {
    let first_url = expiring_cdn_url("whole");
    let range_url = expiring_cdn_url("range");
    let next_url = expiring_cdn_url("range-next");
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        lfs_redirect_to(&first_url, LFS_SHA256),
        lfs_redirect_to(&range_url, LFS_SHA256),
        lfs_redirect_to(&next_url, LFS_SHA256),
    ]);
    let cdn = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("200 OK", "lfs payload")),
        Some(
            CannedHttpResponse::new("206 Partial Content", "pay")
                .with_header("Content-Range", "bytes 4-6/11"),
        ),
    ]);
    let proxy = caching_relay(origin.endpoint(), &origin, &cdn);
    let layer = connected_layer(origin.endpoint(), proxy.endpoint(), SecretBundle::default()).await;
    assert_eq!(read_payload(&layer).await, b"lfs payload");
    for _ in 0..2 {
        let result = read(
            &layer,
            FILE_ADDRESS,
            ReadOptions {
                range: Some(ByteRange {
                    start: 4,
                    end_inclusive: Some(6),
                }),
                ..ReadOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(drain(result).await.0, b"pay");
    }
    assert_eq!(cdn.hits(), 3);
    assert!(
        proxy
            .cache_statuses()
            .iter()
            .all(|status| *status == UpstreamCacheStatus::Bypass)
    );
    let requests = cdn.requests();
    assert_ne!(
        request_target(&requests[0]),
        request_target(&requests[1]),
        "a range read gets its own grant, apart from the whole read's"
    );
    assert_eq!(
        request_target(&requests[2]),
        request_target(&requests[1]),
        "and the repeat range read reuses it"
    );
    for range_request in &requests[1..] {
        assert!(request_has_header(range_request, "Range", "bytes=4-6"));
    }
}

/// A bucket watch's events stream goes direct to the Hub and never through
/// the content cache: a response that stays open for as long as the Hub
/// keeps it cannot pass a hop that buffers or idles out.
///
/// The Hub here is plaintext and the connection names it `https`, so the
/// route a request takes shows in where it lands: one that rides the cache
/// reaches the relay, which serves it from the plaintext Hub, and one that
/// goes direct opens TLS to the Hub and is refused there. The bucket root's
/// `stat` rides the cache, which shows the connection has one; the watch's
/// request then reaches neither the relay nor, as a readable request, the
/// Hub.
#[tokio::test]
async fn the_events_stream_goes_direct_and_never_through_the_cache() {
    use ovstorage_plugin::{WatchDirectoryOptions, WatchDirectoryRequest};
    use support::mock_events::{EVENTS_PATH, EventsHub, INFO_PATH, status_answer};

    let hub = EventsHub::start();
    hub.answer_bucket_info(vec![ovstorage_plugin_test::ScriptedResponse {
        status: 200,
        headers: vec![("content-type".into(), "application/json".into())],
        body: br#"{"id":"acme/demo","private":false,"createdAt":"2026-08-01T10:00:00.000Z",
            "updatedAt":"2026-08-04T15:55:34.421Z","size":692,"totalFiles":4,"repoType":"bucket"}"#
            .to_vec(),
    }]);
    // Were the events request to ride the cache, the relay would be handed
    // this answer and the watch a different error from the one asserted.
    hub.answer_next_stream(status_answer(403, &[]));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: hub.origin().to_owned(),
    });
    let https_hub = hub.origin().replacen("http://", "https://", 1);
    let layer =
        connected_bucket_layer(&https_hub, proxy.endpoint(), token_bundle("hf_secret")).await;
    assert_eq!(proxy.hits(), 0, "credential verification stays direct");

    let root = stat(&layer, "hf://buckets/acme/demo/").await.unwrap();
    assert_eq!(root.kind, ObjectKind::Directory);
    assert_eq!(proxy.hits(), 1, "the bucket root's stat rides the cache");
    assert_eq!(hub.hits(INFO_PATH), 1);

    let error = layer
        .watch_directory(
            Request::new(WatchDirectoryRequest {
                prefix: address::parse("hf://buckets/acme/demo/").unwrap(),
                options: WatchDirectoryOptions::default(),
            }),
            None,
        )
        .await
        .expect_err("a direct request to a plaintext port named `https` fails");

    assert_eq!(error.code(), ErrorCode::Transient, "{error}");
    assert_eq!(
        proxy.hits(),
        1,
        "the events request did not ride the cache: {:?}",
        proxy.requests()
    );
    assert_eq!(hub.hits(EVENTS_PATH), 0, "{:?}", hub.wire());
    assert_eq!(
        hub.hits(INFO_PATH),
        1,
        "the watch asked nothing through the cache"
    );
}
