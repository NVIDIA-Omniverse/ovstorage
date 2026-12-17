// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Hermetic wire-shape coverage for Azure content-cache routing.

use crate::support;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ovstorage_plugin::connection::promotion::OperationEvidence;
use ovstorage_plugin::content_cache::reqwest::CacheClient;
use ovstorage_plugin::content_cache::{
    CacheStatus, ContentCache, RequestClass, header_name_survives_proxy,
};
use ovstorage_plugin::{
    BodyStream, ConfigValue, DeleteOptions, ErrorCode, ListOptions, ObjectInfo, ReadOptions,
    ReadRedirect, ReadResult, SecretBundle, SecretBytes, SecretValue, StatOptions,
    WatchDirectoryOptions, WriteOptions,
};
use ovstorage_plugin_azure::{AzureBackend, AzureConnectionConfig};
use ovstorage_plugin_test::UpstreamCacheStatus::{Bypass, Hit, Miss};
use ovstorage_plugin_test::{
    CannedHttpResponse, HANG_GUARD, ProxyMode, ScriptedForwardProxy, ScriptedHttpServer,
    request_has_header, request_header_names, request_target,
};
use ovstorage_test_log::ThreadLogs;
use support::{SharedKeySigner, SharedKeyVerdict, target, verify_shared_key};

const ACCOUNT: &str = "acct";
const CONTAINER: &str = "assets";
const OBJECT: &str = "models/scene.usd";
/// An origin that must never be resolved: every request to it is expected to
/// reach a proxy fixture instead, in absolute form.
const LOGICAL_AUTHORITY: &str = "acct.blob.example.invalid";
const LOGICAL_ORIGIN: &str = "https://acct.blob.example.invalid";
const EMPTY_LIST: &str = concat!(
    "<?xml version=\"1.0\" encoding=\"utf-8\"?>",
    "<EnumerationResults><Blobs></Blobs><NextMarker /></EnumerationResults>",
);
const EMPTY_DFS_LIST: &str = r#"{"paths":[]}"#;

fn configured_backend(
    blob_endpoint: &str,
    proxy_endpoint: &str,
    credentials: SecretBundle,
) -> Arc<AzureBackend> {
    configured_backend_with(
        &[blob_endpoint_pair(blob_endpoint)],
        proxy_endpoint,
        true,
        credentials,
    )
}

/// A backend over `pairs` — which name at least one endpoint — with the
/// content cache at `proxy_endpoint`.
fn configured_backend_with(
    pairs: &[(&str, ConfigValue)],
    proxy_endpoint: &str,
    tls_verify: bool,
    credentials: SecretBundle,
) -> Arc<AzureBackend> {
    let config = parsed_config_with(pairs, proxy_endpoint, tls_verify);
    Arc::new(
        ovstorage_plugin_azure::__test_only_with_credentials(config, credentials)
            .expect("Azure backend builds"),
    )
}

/// A Shared Key backend whose only reachable endpoint is `proxy`.
fn cached_backend(proxy: &ScriptedForwardProxy) -> Arc<AzureBackend> {
    configured_backend(
        LOGICAL_ORIGIN,
        proxy.endpoint(),
        support::shared_key_bundle(),
    )
}

fn parsed_config(blob_endpoint: &str, proxy_endpoint: &str) -> AzureConnectionConfig {
    parsed_config_with(&[blob_endpoint_pair(blob_endpoint)], proxy_endpoint, true)
}

fn parsed_config_with(
    pairs: &[(&str, ConfigValue)],
    proxy_endpoint: &str,
    tls_verify: bool,
) -> AzureConnectionConfig {
    let mut pairs = pairs.to_vec();
    pairs.push((
        ovstorage_plugin::content_cache::URL_KEY,
        ConfigValue::String(proxy_endpoint.to_string()),
    ));
    pairs.push((
        ovstorage_plugin::content_cache::TLS_VERIFY_KEY,
        ConfigValue::Bool(tls_verify),
    ));
    // No test here measures the proxy hop's connect budget; a down proxy is
    // refused outright rather than timed out. Every proxy is loopback, so the
    // budget is the hang guard and a slow, live proxy is always reached.
    pairs.push((
        ovstorage_plugin::content_cache::TEST_CONNECT_TIMEOUT_KEY,
        ConfigValue::Int(HANG_GUARD.as_millis() as i64),
    ));
    let config = support::config_map(ACCOUNT, CONTAINER, &pairs);
    ovstorage_plugin_azure::__test_only_parse_config(&config).expect("Azure config parses")
}

fn blob_endpoint_pair(blob_endpoint: &str) -> (&'static str, ConfigValue) {
    (
        "blob_endpoint",
        ConfigValue::String(blob_endpoint.to_string()),
    )
}

/// The `Get Blob Properties` answer for [`OBJECT`], stamped with the
/// `x-ms-request-id` every Azure response carries so the promotion rule is
/// willing to judge it.
fn blob_properties(request_id: &str) -> CannedHttpResponse {
    CannedHttpResponse::new("200 OK", "")
        .with_header("x-ms-request-id", request_id)
        .with_header("ETag", "\"scene-etag\"")
        .with_header("Last-Modified", "Wed, 01 Jan 2026 00:00:00 GMT")
}

/// The `403 AuthenticationFailed` Azure answers a signature it verified and
/// rejected — the one shape that condemns a credential outright.
fn signature_refused(request_id: &str) -> CannedHttpResponse {
    CannedHttpResponse::new("403 Forbidden", "")
        .with_header("x-ms-error-code", "AuthenticationFailed")
        .with_header("x-ms-request-id", request_id)
}

/// A proxy that answers every request with `response`, marked as the cache
/// would mark it.
fn canned_proxy(response: CannedHttpResponse, cache_status: &str) -> ScriptedForwardProxy {
    ScriptedForwardProxy::spawn(ProxyMode::Canned(response))
        .inject_header("X-Cache-Status", cache_status)
}

/// An HTTPS proxy presenting the fixture's untrusted certificate.
fn https_proxy(response: CannedHttpResponse) -> ScriptedForwardProxy {
    ScriptedForwardProxy::spawn_https(ProxyMode::Canned(response))
}

async fn stat_object(backend: &AzureBackend) -> ovstorage_plugin::Result<ObjectInfo> {
    backend
        .stat(
            target(ACCOUNT, CONTAINER, OBJECT),
            StatOptions::default(),
            None,
        )
        .await
}

fn header_value(raw: &str, name: &str) -> Option<String> {
    raw.split("\r\n\r\n")
        .next()
        .unwrap_or(raw)
        .lines()
        .skip(1)
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_string())
        })
}

#[tokio::test]
async fn shared_key_list_is_rewritten_after_signing_and_survives_the_proxy() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::xml("200 OK", EMPTY_LIST));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    })
    .strip_unsafe_header_names(true);
    let https_origin = origin.endpoint().replacen("http://", "https://", 1);
    let backend = configured_backend(
        &https_origin,
        proxy.endpoint(),
        support::shared_key_bundle(),
    );

    let items = backend
        .list(
            target(ACCOUNT, CONTAINER, "models/"),
            ListOptions::default(),
            None,
        )
        .await
        .expect("the relayed Azure listing is accepted");
    assert!(items.is_empty());

    let proxied = proxy.requests();
    assert_eq!(proxied.len(), 1, "one list request reaches the proxy");
    let request = &proxied[0];
    assert!(
        request_target(request).is_some_and(|target| {
            target.starts_with(&format!("{}/{}?", origin.endpoint(), CONTAINER))
        }),
        "proxy receives a cleartext absolute-form target: {request}"
    );
    assert!(
        header_value(request, "Authorization")
            .is_some_and(|value| value.starts_with(&format!("SharedKey {ACCOUNT}:"))),
        "the post-signing request retains Shared Key authorization: {request}"
    );
    assert!(header_value(request, "x-ms-version").is_some());
    assert!(header_value(request, "x-ms-date").is_some());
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

    let relayed = origin.requests();
    assert_eq!(relayed.len(), 1, "the proxy relays exactly one request");
    assert!(request_has_header(
        &relayed[0],
        "Cache-Control",
        "no-cache, no-store"
    ));
    assert_eq!(
        verify_shared_key(&relayed[0], &SharedKeySigner::new(ACCOUNT)),
        SharedKeyVerdict::Valid,
        "the signature re-derived from the request received by the origin is valid"
    );
}

/// A property probe is metadata: absolute-form through the cache, signed as
/// sent, and marked so the cache neither serves it from store nor keeps it.
#[tokio::test]
async fn stat_head_is_cache_routed_in_absolute_form_and_never_stored() {
    let origin = ScriptedHttpServer::spawn(blob_properties("origin-head"));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    });
    let https_origin = origin.endpoint().replacen("http://", "https://", 1);
    let backend = configured_backend(
        &https_origin,
        proxy.endpoint(),
        support::shared_key_bundle(),
    );

    let info = stat_object(&backend)
        .await
        .expect("the relayed Get Blob Properties is accepted");
    assert_eq!(info.etag.as_deref(), Some("scene-etag"));

    let proxied = proxy.requests();
    assert_eq!(proxied.len(), 1, "one HEAD reaches the proxy");
    let request = &proxied[0];
    let head_line = format!(
        "HEAD {}/{CONTAINER}/{OBJECT} HTTP/1.1\r\n",
        origin.endpoint()
    );
    assert!(
        request.starts_with(&head_line),
        "proxy receives a cleartext absolute-form HEAD: {request}"
    );
    assert!(request_has_header(
        request,
        "Cache-Control",
        "no-cache, no-store"
    ));
    assert!(
        header_value(request, "Authorization")
            .is_some_and(|value| value.starts_with(&format!("SharedKey {ACCOUNT}:"))),
        "the post-signing request retains Shared Key authorization: {request}"
    );

    let relayed = origin.requests();
    assert_eq!(relayed.len(), 1, "the proxy relays exactly one request");
    assert_eq!(
        verify_shared_key(&relayed[0], &SharedKeySigner::new(ACCOUNT)),
        SharedKeyVerdict::Valid,
        "the signature re-derived from the relayed HEAD is valid"
    );
}

/// An ADLS Gen2 listing is metadata wherever the dfs tier is hosted. A
/// private-link `dfs_endpoint`, an emulator or a loopback fixture carries no
/// `dfs` host label and no `comp=` / `restype=` query, so a class read off the
/// URL called this a cacheable body and let the proxy keep the listing for its
/// data TTL. The class comes from the call site, so the host is irrelevant.
#[tokio::test]
async fn hns_listing_on_a_loopback_dfs_endpoint_is_metadata_not_data() {
    let origin = ScriptedHttpServer::spawn(
        CannedHttpResponse::json("200 OK", EMPTY_DFS_LIST)
            .with_header("x-ms-request-id", "dfs-list"),
    );
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    })
    .strip_unsafe_header_names(true);
    let https_origin = origin.endpoint().replacen("http://", "https://", 1);
    let backend = configured_backend_with(
        &[
            ("hierarchical_namespace", ConfigValue::Bool(true)),
            ("dfs_endpoint", ConfigValue::String(https_origin)),
        ],
        proxy.endpoint(),
        true,
        support::shared_key_bundle(),
    );

    let items = backend
        .list(
            target(ACCOUNT, CONTAINER, "models/"),
            ListOptions::default(),
            None,
        )
        .await
        .expect("the relayed ADLS Gen2 listing is accepted");
    assert!(items.is_empty());

    let proxied = proxy.requests();
    assert_eq!(proxied.len(), 1, "one path listing reaches the proxy");
    let request = &proxied[0];
    let listing = request_target(request).expect("absolute-form target");
    assert!(
        listing.starts_with(&format!("{}/{CONTAINER}?", origin.endpoint()))
            && listing.contains("resource=filesystem"),
        "proxy receives the cleartext absolute-form path listing: {request}"
    );
    assert!(
        request_has_header(request, "Cache-Control", "no-cache, no-store"),
        "a listing is metadata even where its host carries no `dfs` label: {request}"
    );
    assert!(
        request_header_names(request)
            .iter()
            .all(|name| header_name_survives_proxy(name)),
        "listing request contains a proxy-unsafe header name: {request}"
    );
    assert_eq!(origin.hits(), 1, "the proxy relays the listing once");
}

/// Change-feed reads are metadata: the feed's current chunk grows while it is
/// read and `Segments.json` moves as segments finalise, so a body the cache
/// kept is a window of events nobody is told about. Their URLs have the shape
/// of blob bodies — a URL-shape classifier called them data — so the class has
/// to come from the poller itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn change_feed_reads_are_metadata_and_never_stored() {
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(
        CannedHttpResponse::json("200 OK", r#"{"lastConsumable":"2026-05-12T11:00:00Z"}"#)
            .with_header("x-ms-request-id", "feed"),
    ));
    let backend = configured_backend_with(
        &[
            blob_endpoint_pair(LOGICAL_ORIGIN),
            ("change_feed_enabled", ConfigValue::Bool(true)),
            ("change_feed_segment_lag_seconds", ConfigValue::Int(0)),
            ("change_feed_poll_interval_seconds", ConfigValue::Int(1)),
        ],
        proxy.endpoint(),
        true,
        support::shared_key_bundle(),
    );

    let stream = backend
        .watch_directory(
            target(ACCOUNT, CONTAINER, "models/"),
            WatchDirectoryOptions {
                recursive: true,
                ..WatchDirectoryOptions::default()
            },
            None,
        )
        .await
        .expect("the change-feed watch starts");
    let deadline = Instant::now() + HANG_GUARD;
    while !saw_segments_read(&proxy) {
        assert!(
            Instant::now() < deadline,
            "the poller never read Segments.json through the cache: {:?}",
            proxy.requests()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(stream);

    let proxied = proxy.requests();
    let segments = proxied
        .iter()
        .find(|request| is_segments_read(request))
        .expect("captured above");
    let expected_line = format!(
        "GET {}/$blobchangefeed/meta/Segments.json HTTP/1.1\r\n",
        LOGICAL_ORIGIN.replacen("https://", "http://", 1)
    );
    assert!(
        segments.starts_with(&expected_line),
        "the feed read is a cleartext absolute-form GET: {segments}"
    );
    for request in &proxied {
        assert!(
            request_has_header(request, "Cache-Control", "no-cache, no-store"),
            "every change-feed read must forbid the cache from storing it: {request}"
        );
    }
}

fn is_segments_read(request: &str) -> bool {
    request_target(request)
        .is_some_and(|target| target.ends_with("/$blobchangefeed/meta/Segments.json"))
}

fn saw_segments_read(proxy: &ScriptedForwardProxy) -> bool {
    proxy
        .requests()
        .iter()
        .any(|request| is_segments_read(request))
}

/// `tls_verify = false` relaxes the proxy hop and nothing else: the direct
/// control client keeps verifying origin certificates, and with the default
/// the cache client rejects the proxy's certificate before any request leaves.
#[tokio::test]
async fn tls_verify_toggle_is_scoped_to_the_https_proxy_hop() {
    let permissive_proxy = https_proxy(blob_properties("permissive"));
    let backend = configured_backend_with(
        &[blob_endpoint_pair(permissive_proxy.endpoint())],
        permissive_proxy.endpoint(),
        false,
        support::shared_key_bundle(),
    );

    stat_object(&backend)
        .await
        .expect("disabled proxy-hop verification accepts the fixture certificate");
    assert_eq!(
        permissive_proxy.hits(),
        1,
        "the cache client completes one request"
    );

    let direct_error = backend
        .write(
            target(ACCOUNT, CONTAINER, OBJECT),
            b"usd bytes".to_vec(),
            WriteOptions::default(),
            None,
        )
        .await
        .expect_err("the direct control client still verifies origin certificates");
    assert_eq!(direct_error.code(), ErrorCode::Transient);
    assert!(
        direct_error
            .message()
            .to_ascii_lowercase()
            .contains("certificate"),
        "the failure names the certificate rather than only the phase: {}",
        direct_error.message()
    );
    assert_eq!(
        permissive_proxy.hits(),
        1,
        "the rejected direct TLS handshake emits no HTTP request"
    );

    let strict_proxy = https_proxy(blob_properties("strict"));
    let strict_backend = cached_backend(&strict_proxy);
    let strict_error = stat_object(&strict_backend)
        .await
        .expect_err("default proxy-hop verification rejects the fixture certificate");
    assert_eq!(strict_error.code(), ErrorCode::Transient);
    assert!(
        strict_error
            .message()
            .to_ascii_lowercase()
            .contains("certificate"),
        "the failure names the certificate rather than only the phase: {}",
        strict_error.message()
    );
    assert_eq!(
        strict_proxy.hits(),
        0,
        "verification fails before an HTTP request reaches the proxy"
    );
}

/// A `HIT` was filled by whoever asked first and is replayed to whoever asks
/// next, so its status is not a verdict on this connection's credential:
/// neither the acceptance a `200` would earn nor the refusal a `403` would
/// record may come from it. Only an answer the origin gave to THIS request
/// counts, in either direction — the `MISS` and `BYPASS` controls below.
#[tokio::test]
async fn a_cache_hit_records_no_credential_evidence_in_either_direction() {
    let hit = canned_proxy(blob_properties("neighbour"), "HIT");
    let backend = cached_backend(&hit);
    let epoch_before = backend.__test_only_refusal_epoch();
    let evidence = Arc::new(OperationEvidence::default());
    AzureBackend::__test_only_with_operation_evidence(evidence.clone(), stat_object(&backend))
        .await
        .expect("the cached properties are served");
    assert_eq!(hit.hits(), 1, "control: the answer came through the cache");
    assert!(
        !evidence.saw_acceptance(),
        "a HIT was never seen by the origin for this credential; it proves nothing"
    );
    assert_eq!(
        backend.__test_only_refusal_epoch(),
        epoch_before,
        "a HIT is nobody's refusal either"
    );

    let miss = canned_proxy(blob_properties("origin"), "MISS");
    let backend = cached_backend(&miss);
    let evidence = Arc::new(OperationEvidence::default());
    AzureBackend::__test_only_with_operation_evidence(evidence.clone(), stat_object(&backend))
        .await
        .expect("the origin's properties are served");
    assert!(
        evidence.saw_acceptance(),
        "control: the origin's own answer is proof"
    );

    // nginx keeps a 403 for a second, so a cached refusal is someone else's.
    let cached_403 = canned_proxy(signature_refused("cached"), "HIT");
    let backend = cached_backend(&cached_403);
    let epoch_before = backend.__test_only_refusal_epoch();
    let error = stat_object(&backend)
        .await
        .expect_err("the cached refusal still fails this stat");
    assert_eq!(error.code(), ErrorCode::PermissionDenied);
    assert_eq!(
        backend.__test_only_refusal_epoch(),
        epoch_before,
        "a cached 403 condemns nobody's credential"
    );

    let origin_403 = canned_proxy(signature_refused("origin"), "BYPASS");
    let backend = cached_backend(&origin_403);
    let epoch_before = backend.__test_only_refusal_epoch();
    let error = stat_object(&backend)
        .await
        .expect_err("the origin's refusal fails this stat");
    assert_eq!(error.code(), ErrorCode::PermissionDenied);
    assert_eq!(
        backend.__test_only_refusal_epoch(),
        epoch_before + 1,
        "control: the origin's own refusal condemns the credential"
    );
}

/// A cache-routed response logs which cache served it — the operator's only
/// way to tell a `HIT` that skipped the origin from a `BYPASS` that reached it.
#[tokio::test]
async fn cache_routed_responses_log_which_cache_served_them() {
    let logs = ThreadLogs::start();
    let proxy = canned_proxy(blob_properties("logged"), "HIT");
    let backend = cached_backend(&proxy);
    stat_object(&backend)
        .await
        .expect("the cached properties are served");

    let events = logs.lines();
    assert!(
        events.iter().any(|event| {
            event.contains("content-cache response") && event.contains("content_cache.status=HIT")
        }),
        "a cache-routed response must log which cache served it; saw {events:#?}"
    );
}

#[tokio::test]
async fn absolute_https_redirect_is_rewritten_and_reenters_the_cache() {
    let redirected = "https://azure-cache-target.example.invalid/assets/redirected";
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::new("302 Found", "").with_header("Location", redirected)),
        Some(CannedHttpResponse::xml("200 OK", EMPTY_LIST)),
    ]);
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: origin.endpoint().to_string(),
    });
    let backend = cached_backend(&proxy);

    let items = backend
        .list(
            target(ACCOUNT, CONTAINER, "models/"),
            ListOptions::default(),
            None,
        )
        .await
        .expect("the redirected Azure listing is accepted");
    assert!(items.is_empty());

    let proxied = proxy.requests();
    assert_eq!(proxied.len(), 2, "both redirect hops reach the cache");
    assert!(proxied.iter().all(|request| {
        request_target(request).is_some_and(|target| target.starts_with("http://"))
    }));
    assert_eq!(
        request_target(&proxied[1]),
        Some("http://azure-cache-target.example.invalid/assets/redirected")
    );
    assert!(header_value(&proxied[0], "Authorization").is_some());
    assert!(
        header_value(&proxied[1], "Authorization").is_none(),
        "cross-origin redirect drops the Shared Key credential"
    );
    assert!(request_has_header(
        &proxied[1],
        "Cache-Control",
        "no-cache, no-store"
    ));
    assert_eq!(origin.hits(), 2, "the proxy relays both requests");
}

#[tokio::test]
async fn write_stays_direct_and_read_redirect_keeps_the_configured_sas_form() {
    let origin = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("201 Created", "")
            .with_header("ETag", "\"write-etag\"")
            .with_header("Last-Modified", "Wed, 01 Jan 2026 00:00:00 GMT"),
    );
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
        "500 Internal Server Error",
        "write must not arrive here",
    )));
    let backend = configured_backend(
        origin.endpoint(),
        proxy.endpoint(),
        support::shared_key_bundle(),
    );

    backend
        .write(
            target(ACCOUNT, CONTAINER, OBJECT),
            b"usd bytes".to_vec(),
            WriteOptions::default(),
            None,
        )
        .await
        .expect("the direct Put Blob succeeds");
    assert_eq!(origin.hits(), 1, "the write reaches the origin directly");
    assert_eq!(proxy.hits(), 0, "the write bypasses the content cache");

    let read = backend
        .read(
            target(ACCOUNT, CONTAINER, OBJECT),
            ReadOptions::default(),
            None,
        )
        .await
        .expect("Shared Key read returns a delegated URL");
    let ReadResult::Redirect(redirect) = read else {
        panic!("expected a read redirect, got {read:?}");
    };
    assert!(
        redirect.request.url.starts_with(&format!(
            "{}/{}/models/scene.usd?",
            origin.endpoint(),
            CONTAINER
        )),
        "the redirect retains the configured origin scheme: {}",
        redirect.request.url
    );
    let url = reqwest::Url::parse(&redirect.request.url).expect("redirect is a URL");
    let sas: HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(sas.get("sv").map(String::as_str), Some("2021-12-02"));
    assert_eq!(sas.get("sr").map(String::as_str), Some("b"));
    assert_eq!(sas.get("sp").map(String::as_str), Some("r"));
    assert_eq!(sas.get("spr").map(String::as_str), Some("https,http"));
    assert!(sas.get("se").is_some_and(|value| !value.is_empty()));
    assert!(sas.get("sig").is_some_and(|value| !value.is_empty()));
    assert_eq!(
        origin.hits(),
        1,
        "minting the SAS performs no origin request"
    );
    assert_eq!(proxy.hits(), 0, "minting the SAS performs no proxy request");
}

/// With a content cache configured, every Shared Key read of one blob within a
/// 300 s epoch mints the identical SAS URL: `se` is the end of the aligned
/// two-epoch window rather than `now + 300 s`, so a cache keyed on the request
/// URI can serve repeat reads.
#[tokio::test]
async fn read_sas_expiry_is_epoch_aligned_when_a_cache_is_configured() {
    const EPOCH_SECS: i64 = 300;
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
        "500 Internal Server Error",
        "minting a SAS must not transmit",
    )));
    let backend = configured_backend(
        "https://acct.blob.core.windows.net",
        proxy.endpoint(),
        support::shared_key_bundle(),
    );

    let now_before = time::OffsetDateTime::now_utc().unix_timestamp();
    let epoch_before = now_before / EPOCH_SECS;
    let first = sas_read(&backend).await;
    let second = sas_read(&backend).await;
    let epoch_after = time::OffsetDateTime::now_utc().unix_timestamp() / EPOCH_SECS;

    let url = reqwest::Url::parse(&first.request.url).expect("redirect is a URL");
    let sas: HashMap<_, _> = url.query_pairs().into_owned().collect();
    let expiry = sas.get("se").expect("SAS carries se");
    let expiry_secs = sas_timestamp_to_unix_secs(expiry);
    assert_eq!(
        expiry_secs % EPOCH_SECS,
        0,
        "se is the end of an aligned two-epoch window: {expiry}"
    );
    // The mint happened at or after `now_before`, so its epoch is
    // `epoch_before` or the next one; either way the window ends two epochs
    // after its start, i.e. at least one full epoch after `now_before`.
    assert!(
        expiry_secs >= now_before + EPOCH_SECS && expiry_secs <= (epoch_before + 3) * EPOCH_SECS,
        "the SAS stays valid for at least one epoch and at most two: se={expiry} now_before={now_before}"
    );
    if epoch_before == epoch_after {
        assert_eq!(
            expiry_secs,
            (epoch_before + 2) * EPOCH_SECS,
            "inside one epoch the expiry is exactly the two-epoch boundary"
        );
    }
    assert_eq!(
        first
            .expires_at
            .duration_since(std::time::UNIX_EPOCH)
            .expect("expiry is after the Unix epoch")
            .as_secs(),
        expiry_secs as u64,
        "the redirect expiry matches the SAS expiry"
    );
    if epoch_before == epoch_after {
        assert_eq!(
            first.request.url, second.request.url,
            "two reads inside one epoch mint the identical SAS URL"
        );
    }
    assert_eq!(proxy.hits(), 0, "minting the SAS performs no proxy request");
}

/// The unpinned read redirect the backend mints for [`OBJECT`].
async fn sas_read(backend: &AzureBackend) -> ReadRedirect {
    read_redirect(backend, ReadOptions::default()).await
}

/// Decode the SAS `YYYY-MM-DDThh:mm:ssZ` timestamp the plugin emits.
fn sas_timestamp_to_unix_secs(value: &str) -> i64 {
    use time::PrimitiveDateTime;
    use time::macros::format_description;
    PrimitiveDateTime::parse(
        value,
        format_description!("[year]-[month]-[day]T[hour]:[minute]:[second]Z"),
    )
    .unwrap_or_else(|err| panic!("se {value:?} is not a whole-second SAS timestamp: {err}"))
    .assume_utc()
    .unix_timestamp()
}

#[tokio::test]
async fn oauth_token_request_bypasses_the_content_cache() {
    let entra = ScriptedHttpServer::spawn(CannedHttpResponse::json(
        "200 OK",
        r#"{"access_token":"direct-token","expires_in":3600}"#,
    ));
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
        "500 Internal Server Error",
        "token request must stay direct",
    )));
    let config = parsed_config(LOGICAL_ORIGIN, proxy.endpoint());
    let backend = ovstorage_plugin_azure::__test_only_with_entra_host(
        config,
        oauth_bundle(),
        entra.endpoint().to_string(),
    )
    .expect("OAuth Azure backend builds");

    let read = backend
        .read(
            target(ACCOUNT, CONTAINER, OBJECT),
            ReadOptions::default(),
            None,
        )
        .await
        .expect("the direct token grant permits a read redirect");
    let ReadResult::Redirect(redirect) = read else {
        panic!("expected an OAuth read redirect, got {read:?}");
    };
    assert_eq!(
        entra.hits(),
        1,
        "the mock Entra endpoint receives the grant"
    );
    assert_eq!(proxy.hits(), 0, "the token grant never reaches the cache");
    assert!(redirect.request.url.starts_with(LOGICAL_ORIGIN));
    assert!(redirect.request.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("Authorization") && value == "Bearer direct-token"
    }));
}

fn oauth_bundle() -> SecretBundle {
    let mut bundle = SecretBundle::default();
    for (key, value) in [
        ("tenant_id", "tenant-uuid"),
        ("client_id", "client-uuid"),
        ("client_secret", "secret-value"),
    ] {
        bundle.fields.insert(
            key.to_string(),
            SecretValue::Bytes(SecretBytes(value.as_bytes().to_vec())),
        );
    }
    bundle
}

#[tokio::test]
async fn unavailable_proxy_is_transient_without_origin_fallback() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::xml("200 OK", EMPTY_LIST));
    let down_proxy = ScriptedForwardProxy::spawn_down();
    let https_origin = origin.endpoint().replacen("http://", "https://", 1);
    let backend = configured_backend(&https_origin, &down_proxy, support::shared_key_bundle());

    let error = backend
        .list(
            target(ACCOUNT, CONTAINER, "models/"),
            ListOptions::default(),
            None,
        )
        .await
        .expect_err("an unavailable configured cache fails the request");
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(origin.hits(), 0, "the client never falls back to origin");
}

/// A cache fetches what it is sent with a scheme of its own choosing, and a
/// plain-`http` origin looks the same on the proxy hop as a rewritten `https`
/// one, so no cache can reach it reliably. An `http://` endpoint (an emulator,
/// say) therefore never meets the cache: here the cache is down and the
/// listing still succeeds, straight from the origin.
#[tokio::test]
async fn a_plain_http_endpoint_goes_direct_while_a_cache_is_configured() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::xml("200 OK", EMPTY_LIST));
    let down_proxy = ScriptedForwardProxy::spawn_down();
    let backend = configured_backend(origin.endpoint(), &down_proxy, support::shared_key_bundle());

    let items = backend
        .list(
            target(ACCOUNT, CONTAINER, "models/"),
            ListOptions::default(),
            None,
        )
        .await
        .expect("a plain-http endpoint is listed direct");
    assert!(items.is_empty());
    assert_eq!(origin.hits(), 1, "the listing went straight to the origin");
}

/// Probe a Shared Key connection whose blob endpoint is `origin` and whose
/// content cache is `proxy`: the path a host's `probe` takes to the driver's
/// credential verify.
async fn probe_shared_key(origin: &str, proxy: &str) -> ovstorage_plugin::Connection {
    use ovstorage_plugin::{
        BackendFactory as _, ConnectionRequest, LayerConfig, LayerConnectionRequest, Request,
    };
    let layer = ovstorage_plugin_azure::AzureLayerFactory::default()
        .create_backend("azure", &LayerConfig::new(), None)
        .await
        .expect("Azure layer builds");
    let config = support::config_map(
        ACCOUNT,
        CONTAINER,
        &[
            blob_endpoint_pair(origin),
            (
                ovstorage_plugin::content_cache::URL_KEY,
                ConfigValue::String(proxy.to_string()),
            ),
        ],
    );
    layer
        .probe(
            Request::new(LayerConnectionRequest {
                target: "azure".into(),
                connection: ConnectionRequest {
                    backend_kind: "azure".into(),
                    config,
                    credentials: support::shared_key_bundle(),
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .expect("a probe reports its verdict on the row")
}

/// Credential verification goes direct to the origin, never through the
/// cache. The verify passes any 2xx and any transport failure, so a cached
/// `200` or a dead proxy answering for the origin would pass a credential the
/// service refuses.
#[tokio::test]
async fn credential_verify_goes_direct_and_is_never_decided_by_the_cache() {
    let hit = canned_proxy(CannedHttpResponse::xml("200 OK", EMPTY_LIST), "HIT");
    let down = ScriptedForwardProxy::spawn_down();
    for (label, proxy) in [
        ("a cached 200", hit.endpoint()),
        ("a down proxy", down.as_str()),
    ] {
        let origin = ScriptedHttpServer::spawn(signature_refused("verify-req"));

        let connection = probe_shared_key(origin.endpoint(), proxy).await;

        assert!(
            matches!(
                &connection.auth_state,
                ovstorage_plugin::ConnectionAuthState::AwaitingAuth {
                    last_attempt: Some(ovstorage_plugin::AuthAttempt { error: Some(_), .. }),
                    ..
                }
            ),
            "{label}: the origin's refusal rejects the credential: {:?}",
            connection.auth_state
        );
        assert_eq!(origin.hits(), 1, "{label}: the verify reached the origin");
    }
    assert_eq!(hit.hits(), 0, "the verify never reached the cache");
}

// === Cache-routing contract through the nginx-like store ===
//
// Everything above asserts wire shape against a relay or a canned answer. The
// tests below drive `ProxyMode::CachingRelay`, the fixture that keys, stores
// and bypasses like the UCC `nginx.conf`, so what they pin is the contract an
// operator gets: which requests the cache may serve from its store, which it
// must not, and how a caller reads its own write back.
//
// The plugin never fetches a blob body itself — a read is a SAS redirect the
// host's redirect follower fetches — so the body half of the contract is
// driven through `fetch_through_cache`, a stand-in for the follower's
// cache-routed transport.

/// Blob bytes stamped with the etag `version` would carry.
fn scene_body(version: &str) -> CannedHttpResponse {
    CannedHttpResponse::new("200 OK", format!("scene {version}"))
        .with_header("ETag", format!("\"{version}\""))
        .with_header("Last-Modified", "Wed, 01 Jan 2026 00:00:00 GMT")
}

/// The `201 Created` a `Put Blob`, `Put Block` or `Put Block List` earns,
/// stamped with the etag the content now has.
fn write_accepted(etag: &str) -> CannedHttpResponse {
    CannedHttpResponse::new("201 Created", "")
        .with_header("ETag", format!("\"{etag}\""))
        .with_header("Last-Modified", "Wed, 01 Jan 2026 00:00:00 GMT")
}

/// A caching proxy in front of `origin`, keyed and gated like the UCC nginx.
fn caching_proxy(origin: &ScriptedHttpServer) -> ScriptedForwardProxy {
    ScriptedForwardProxy::spawn(ProxyMode::CachingRelay {
        upstream: origin.endpoint().to_string(),
    })
}

/// The read redirect the backend mints for [`OBJECT`] under `opts`.
async fn read_redirect(backend: &AzureBackend, opts: ReadOptions) -> ReadRedirect {
    match backend
        .read(target(ACCOUNT, CONTAINER, OBJECT), opts, None)
        .await
        .expect("Shared Key read returns a delegated URL")
    {
        ReadResult::Redirect(redirect) => redirect,
        other => panic!("expected a read redirect, got {other:?}"),
    }
}

/// Two read redirects minted back to back under `opts`. The mints are
/// microseconds apart, so they share a presign epoch in every run but one that
/// straddles a 300 s boundary; that run mints again rather than asserting on
/// luck.
async fn two_reads_in_one_window(
    backend: &AzureBackend,
    opts: ReadOptions,
) -> (ReadRedirect, ReadRedirect) {
    loop {
        let first = read_redirect(backend, opts.clone()).await;
        let second = read_redirect(backend, opts.clone()).await;
        if first.expires_at == second.expires_at {
            return (first, second);
        }
    }
}

/// What one fetch of a read redirect through the content cache came back with.
struct CachedFetch {
    status: u16,
    cache: CacheStatus,
    body: Vec<u8>,
}

/// Fetch a read redirect the way the redirect follower's cache-routed transport
/// does: the redirect's own headers attached, sent through the shared cache
/// client as a data body — the signed URL's scheme flipped to `http` at the
/// last moment with host, path and query untouched, and no `Cache-Control`,
/// because `RequestClass::Data` adds none.
async fn fetch_through_cache(proxy: &ScriptedForwardProxy, redirect: &ReadRedirect) -> CachedFetch {
    let cache = ContentCache::parse(proxy.endpoint(), true).expect("proxy URL");
    let client = CacheClient::with_connect_timeout(
        reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()),
        &cache,
        HANG_GUARD,
    )
    .expect("follower stand-in builds");
    assert_eq!(redirect.request.method, "GET", "a read redirect is a GET");
    let mut builder = reqwest::Client::new().get(&redirect.request.url);
    for (name, value) in &redirect.request.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    let request = builder.build().expect("follower stand-in request builds");
    let response = client
        .send(request, RequestClass::Data)
        .await
        .expect("the follower stand-in sends a data read")
        .expect("the cache answers the follower stand-in");
    let headers = response
        .headers()
        .iter()
        .filter_map(|(name, value)| value.to_str().ok().map(|value| (name.as_str(), value)));
    let cache = CacheStatus::from_headers(headers);
    let status = response.status().as_u16();
    let body = response.bytes().await.expect("readable body").to_vec();
    CachedFetch {
        status,
        cache,
        body,
    }
}

/// Two reads of one blob pinned to one etag inside a presign window mint the
/// identical SAS URL, and the pin travels as `If-Match`, the one read the
/// cache stores, so the follower's fetch of the second is a cache `HIT`: the
/// origin is asked once and both bodies are the same bytes. Every hop kept the
/// signed URL's host, path and query — the presign itself stays `https`, and
/// only the request line on the proxy wire carries `http`.
#[tokio::test]
async fn repeat_pinned_reads_in_one_presign_window_are_served_from_the_cache() {
    let origin = ScriptedHttpServer::spawn(scene_body("v1"));
    let proxy = caching_proxy(&origin).expect_authority(LOGICAL_AUTHORITY);
    let backend = cached_backend(&proxy);
    let pinned = ReadOptions {
        if_match: Some("v1".into()),
        ..ReadOptions::default()
    };

    let (first, second) = two_reads_in_one_window(&backend, pinned).await;
    assert_eq!(
        first.request.url, second.request.url,
        "one window, one SAS URL, whoever asks"
    );
    let signed = reqwest::Url::parse(&first.request.url).expect("redirect is a URL");
    assert_eq!(
        signed.scheme(),
        "https",
        "the presign itself is never flipped"
    );
    assert_eq!(signed.host_str(), Some(LOGICAL_AUTHORITY));

    let filled = fetch_through_cache(&proxy, &first).await;
    let served = fetch_through_cache(&proxy, &second).await;
    assert_eq!(filled.status, 200);
    assert_eq!(filled.cache.label(), "miss");
    assert_eq!(filled.body, b"scene v1");
    assert_eq!(served.status, 200);
    assert_eq!(
        served.cache.label(),
        "hit",
        "the second read is served from the store"
    );
    assert_eq!(served.body, filled.body, "a HIT replays the stored bytes");
    assert_eq!(proxy.cache_statuses(), [Miss, Hit]);
    assert_eq!(origin.hits(), 1, "the origin is asked once for two reads");
    assert_eq!(proxy.cached_entries(), 1);

    // Sign-then-flip on the wire: an absolute-form `http://` request line,
    // `Host` naming the origin, and the signed path and query byte for byte.
    let signed_target = format!(
        "{}?{}",
        signed.path(),
        signed.query().expect("a SAS URL carries a query")
    );
    let expected_line = format!("GET http://{LOGICAL_AUTHORITY}{signed_target} HTTP/1.1\r\n");
    let proxied = proxy.requests();
    assert_eq!(proxied.len(), 2);
    for request in &proxied {
        assert!(
            request.starts_with(&expected_line),
            "the follower transmits the signed URL flipped to http: {request}"
        );
        assert!(request_has_header(request, "Host", LOGICAL_AUTHORITY));
        assert!(
            header_value(request, "Cache-Control").is_none(),
            "a data body carries no Cache-Control, or the store could never keep it: {request}"
        );
        assert!(
            request_has_header(request, "If-Match", "\"v1\""),
            "the pin travels as If-Match, the read the store keeps: {request}"
        );
        assert!(
            request_header_names(request)
                .iter()
                .all(|name| header_name_survives_proxy(name)),
            "data read contains a proxy-unsafe header name: {request}"
        );
    }
    assert!(proxy.host_mismatches().is_empty());
    let relayed = origin.requests();
    assert_eq!(
        request_target(&relayed[0]),
        Some(signed_target.as_str()),
        "the origin receives the exact signed target, so the SAS verifies"
    );
    assert!(request_has_header(&relayed[0], "Host", LOGICAL_AUTHORITY));
}

/// Metadata never comes out of the store, however often it is asked for: each
/// `HEAD` and each listing carries `Cache-Control: no-cache, no-store`, so the
/// store reports `BYPASS` every time, keeps nothing, and the origin answers
/// every request.
#[tokio::test]
async fn repeated_metadata_requests_are_bypassed_and_never_stored() {
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(blob_properties("head-1")),
        Some(blob_properties("head-2")),
        Some(CannedHttpResponse::xml("200 OK", EMPTY_LIST)),
        Some(CannedHttpResponse::xml("200 OK", EMPTY_LIST)),
    ]);
    let proxy = caching_proxy(&origin).expect_authority(LOGICAL_AUTHORITY);
    let backend = cached_backend(&proxy);

    for _ in 0..2 {
        let info = stat_object(&backend)
            .await
            .expect("the relayed HEAD is accepted");
        assert_eq!(info.etag.as_deref(), Some("scene-etag"));
    }
    for _ in 0..2 {
        let items = backend
            .list(
                target(ACCOUNT, CONTAINER, "models/"),
                ListOptions::default(),
                None,
            )
            .await
            .expect("the relayed listing is accepted");
        assert!(items.is_empty());
    }

    assert_eq!(proxy.cache_statuses(), [Bypass; 4]);
    assert_eq!(
        proxy.cached_entries(),
        0,
        "no-store: the store keeps no metadata answer"
    );
    assert_eq!(origin.hits(), 4, "each metadata request reaches the origin");
    for request in proxy.requests() {
        assert!(
            request_has_header(&request, "Cache-Control", "no-cache, no-store"),
            "every metadata request forbids the store: {request}"
        );
    }
}

/// Every write shape stays direct: the single `Put Blob`, the staged
/// `Put Block` + `Put Block List` an unknown-size stream takes, and
/// `Delete Blob`. The cleartext endpoint lets each write complete and shows
/// its shape; the routing on an `https` origin is pinned by the next test. The proxy here is a caching store that would relay a write as
/// `BYPASS` — nginx allows them — so an empty request log is the plugin's
/// policy, not the fixture's refusal.
#[tokio::test]
async fn every_write_shape_stays_direct_while_a_cache_is_configured() {
    let origin = ScriptedHttpServer::spawn(write_accepted("write-etag"));
    let proxy = caching_proxy(&origin);
    let backend = configured_backend(
        origin.endpoint(),
        proxy.endpoint(),
        support::shared_key_bundle(),
    );

    backend
        .write(
            target(ACCOUNT, CONTAINER, OBJECT),
            b"usd bytes".to_vec(),
            WriteOptions::default(),
            None,
        )
        .await
        .expect("the direct Put Blob succeeds");
    // No size hint puts `write_stream` on the staged path whatever the size.
    backend
        .write_stream(
            target(ACCOUNT, CONTAINER, OBJECT),
            BodyStream::from_iter(std::iter::once(Ok(b"staged bytes".to_vec()))),
            WriteOptions::default(),
            None,
        )
        .await
        .expect("the direct staged upload succeeds");
    backend
        .delete(
            target(ACCOUNT, CONTAINER, OBJECT),
            DeleteOptions::default(),
            None,
        )
        .await
        .expect("the direct Delete Blob succeeds");

    let relayed = origin.requests();
    let request_lines: Vec<(&str, &str)> = relayed
        .iter()
        .map(|request| {
            let mut words = request.split_whitespace();
            (words.next().unwrap_or(""), words.next().unwrap_or(""))
        })
        .collect();
    let blob = format!("/{CONTAINER}/{OBJECT}");
    let block_prefix = format!("{blob}?comp=block&blockid=");
    let block_list = format!("{blob}?comp=blocklist");
    assert_eq!(request_lines.len(), 4, "{request_lines:?}");
    assert_eq!(request_lines[0], ("PUT", blob.as_str()));
    assert_eq!(request_lines[1].0, "PUT");
    assert!(
        request_lines[1].1.starts_with(&block_prefix),
        "the staged block is a Put Block: {:?}",
        request_lines[1]
    );
    assert_eq!(request_lines[2], ("PUT", block_list.as_str()));
    assert_eq!(request_lines[3], ("DELETE", blob.as_str()));
    assert_eq!(proxy.hits(), 0, "no write of any shape reaches the cache");
    assert!(proxy.cache_statuses().is_empty());
}

/// The write and credential-verify tests above run on a plain-`http`
/// endpoint, where every request goes direct whatever its class, so they pin
/// what is sent. This one pins the routing on an `https` origin, the only kind
/// a cache can serve: the origin counts each connection and closes it, so a
/// request sent direct fails there and is counted, while the proxy, which
/// would answer anything, must see none of them.
#[tokio::test]
async fn writes_and_the_credential_verify_on_an_https_origin_never_reach_the_cache() {
    let sink = ScriptedForwardProxy::spawn_refusing();
    let https_origin = sink.endpoint().replacen("http://", "https://", 1);
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(write_accepted("cached")));
    let backend = configured_backend(
        &https_origin,
        proxy.endpoint(),
        support::shared_key_bundle(),
    );

    backend
        .write(
            target(ACCOUNT, CONTAINER, OBJECT),
            b"usd bytes".to_vec(),
            WriteOptions::default(),
            None,
        )
        .await
        .expect_err("the direct Put Blob fails at the origin");
    assert_eq!(sink.accepts(), 1, "Put Blob went to the origin");
    backend
        .write_stream(
            target(ACCOUNT, CONTAINER, OBJECT),
            BodyStream::from_iter(std::iter::once(Ok(b"staged bytes".to_vec()))),
            WriteOptions::default(),
            None,
        )
        .await
        .expect_err("the direct Put Block fails at the origin");
    assert_eq!(sink.accepts(), 2, "Put Block went to the origin");
    backend
        .delete(
            target(ACCOUNT, CONTAINER, OBJECT),
            DeleteOptions::default(),
            None,
        )
        .await
        .expect_err("the direct Delete Blob fails at the origin");
    assert_eq!(sink.accepts(), 3, "Delete Blob went to the origin");
    // A transport failure does not refute the credential, so the verify
    // passes; what this pins is where it went.
    probe_shared_key(&https_origin, proxy.endpoint()).await;
    assert_eq!(
        sink.accepts(),
        4,
        "the credential verify went to the origin"
    );

    assert_eq!(proxy.hits(), 0, "{:?}", proxy.requests());
}

/// A caller who overwrote a blob reads it back through the cache. Pinned to the
/// etag the write returned, `If-Match` travels as a header on the same SAS URL
/// the unpinned read used, and the cache keys on it: the first pinned read is
/// fetched from the origin and stored, and the repeat is a `HIT` that can only
/// be the bytes that etag names.
#[tokio::test]
async fn a_read_pinned_to_the_written_etag_is_cached_under_that_etag() {
    let origin = ScriptedHttpServer::spawn_sequence(vec![
        Some(scene_body("v1")),
        Some(write_accepted("v2")),
        Some(scene_body("v2")),
    ]);
    let proxy = caching_proxy(&origin);
    // Reads are signed for the https logical origin, the only kind a cache can
    // fetch, and the relay serves them from `origin`. The overwrite is direct,
    // as every write is, so it needs a connection that reaches `origin` itself.
    let backend = cached_backend(&proxy);
    let writer = configured_backend(
        origin.endpoint(),
        proxy.endpoint(),
        support::shared_key_bundle(),
    );

    let unpinned = sas_read(&backend).await;
    let filled = fetch_through_cache(&proxy, &unpinned).await;
    assert_eq!(
        filled.cache.label(),
        "bypass",
        "an unpinned read is fetched fresh and never stored"
    );
    assert_eq!(filled.body, b"scene v1");

    let written = writer
        .write(
            target(ACCOUNT, CONTAINER, OBJECT),
            b"scene v2".to_vec(),
            WriteOptions::default(),
            None,
        )
        .await
        .expect("the direct overwrite succeeds");
    let etag = written.info.etag.expect("Put Blob returns the new etag");
    assert_eq!(etag, "v2");
    assert_eq!(
        proxy.hits(),
        1,
        "the overwrite never crosses the cache, so the cache cannot know"
    );

    let pinned = read_redirect(
        &backend,
        ReadOptions {
            if_match: Some(etag),
            ..ReadOptions::default()
        },
    )
    .await;
    if pinned.expires_at == unpinned.expires_at {
        assert_eq!(
            pinned.request.url, unpinned.request.url,
            "the pin is a header, not a different URL"
        );
    }
    assert!(
        pinned
            .request
            .headers
            .iter()
            .any(|(name, value)| { name.eq_ignore_ascii_case("If-Match") && value == "\"v2\"" }),
        "the redirect carries the quoted etag as If-Match: {:?}",
        pinned.request.headers
    );
    let fetched = fetch_through_cache(&proxy, &pinned).await;
    assert_eq!(fetched.status, 200);
    assert_eq!(fetched.cache.label(), "miss", "the pinned read is stored");
    assert_eq!(fetched.body, b"scene v2", "read-your-writes");
    let served = fetch_through_cache(&proxy, &pinned).await;
    assert_eq!(
        served.cache.label(),
        "hit",
        "the repeat pinned read is served"
    );
    assert_eq!(served.body, b"scene v2");

    assert_eq!(proxy.cache_statuses(), [Bypass, Miss, Hit]);
    assert_eq!(origin.hits(), 3, "fill, overwrite, pinned read");
    let proxied = proxy.requests();
    assert_eq!(proxied.len(), 3);
    assert!(header_value(&proxied[0], "If-Match").is_none());
    for pinned_request in &proxied[1..] {
        assert!(request_has_header(pinned_request, "If-Match", "\"v2\""));
        assert!(
            header_value(pinned_request, "Cache-Control").is_none(),
            "the pin is If-Match alone; the body stays a data class"
        );
    }
}

/// An unpinned read means the latest bytes. It carries no `If-Match`, which
/// the cache's default policy fetches from the origin and never stores, so a
/// second fetch of the very same signed URL returns what an overwrite left,
/// with no TTL to wait out.
#[tokio::test]
async fn an_unpinned_read_is_never_stored_and_sees_the_overwrite_at_once() {
    let versions = vec![Some(scene_body("v1")), Some(scene_body("v2"))];
    let origin = ScriptedHttpServer::spawn_sequence(versions);
    let proxy = caching_proxy(&origin);
    let backend = cached_backend(&proxy);

    // One redirect fetched twice: a follower may reuse a signed URL for as long
    // as it is valid.
    let redirect = sas_read(&backend).await;
    let first = fetch_through_cache(&proxy, &redirect).await;
    assert_eq!(first.cache.label(), "bypass");
    assert_eq!(first.body, b"scene v1");

    let second = fetch_through_cache(&proxy, &redirect).await;
    assert_eq!(second.cache.label(), "bypass");
    assert_eq!(
        second.body, b"scene v2",
        "an unpinned read carries the current bytes"
    );
    assert_eq!(proxy.cache_statuses(), [Bypass, Bypass]);
    assert_eq!(origin.hits(), 2);
    assert_eq!(proxy.cached_entries(), 0);
}

/// A cache-routed request costs exactly one connection: reqwest's default
/// retry fires only on an h2 `GOAWAY` / `REFUSED_STREAM`, hyper retries only a
/// request it never sent on a reused connection, and this client wraps neither
/// in a loop of its own. The 8-attempt / 5 s budget a content cache calls for
/// is therefore the host retry layer's to spend, and this count is what keeps
/// that budget honest: were the plugin to start retrying underneath the host,
/// the real attempt count would be a multiple of the configured one.
#[tokio::test]
async fn a_refusing_cache_costs_one_connection_per_request_and_fails_transient() {
    let origin = ScriptedHttpServer::spawn(blob_properties("unreached"));
    let refusing = ScriptedForwardProxy::spawn_refusing();
    let https_origin = origin.endpoint().replacen("http://", "https://", 1);
    let backend = configured_backend(
        &https_origin,
        refusing.endpoint(),
        support::shared_key_bundle(),
    );

    let error = stat_object(&backend)
        .await
        .expect_err("a cache that closes every connection fails the request");
    assert_eq!(error.code(), ErrorCode::Transient);
    assert!(
        error.message().contains("Azure request failed for "),
        "the failure names the request, not only the phase: {}",
        error.message()
    );
    assert_eq!(
        refusing.accepts(),
        1,
        "one attempt per request; the retry budget is the host's"
    );
    assert_eq!(origin.hits(), 0, "no origin fallback");

    // The plugin carries no dead-proxy latch of its own (the follower does),
    // so the next request pays one more attempt rather than failing fast.
    let error = stat_object(&backend)
        .await
        .expect_err("the cache is still refusing");
    assert_eq!(error.code(), ErrorCode::Transient);
    assert_eq!(refusing.accepts(), 2);
    assert_eq!(origin.hits(), 0);
}

/// `HIT` is one of several ways a cache serves from its store. `STALE` and
/// `UPDATING` are the same answer under a lapsed or refreshing entry, and a
/// marker this policy does not recognise is deliberately treated the same way,
/// because a wrong promotion cannot be undone on this driver while a withheld
/// one clears on the next origin answer. None of them is evidence in either
/// direction. `EXPIRED` and `REVALIDATED` — the origin's answers to this very
/// request — are the controls.
#[tokio::test]
async fn stale_updating_and_unrecognised_cache_statuses_record_no_evidence_either() {
    for served_by_cache in ["STALE", "UPDATING", "TCP_HIT from edge"] {
        let replayed = canned_proxy(blob_properties("neighbour"), served_by_cache);
        let backend = cached_backend(&replayed);
        let epoch_before = backend.__test_only_refusal_epoch();
        let evidence = Arc::new(OperationEvidence::default());
        AzureBackend::__test_only_with_operation_evidence(evidence.clone(), stat_object(&backend))
            .await
            .expect("the replayed properties are served");
        assert_eq!(
            replayed.hits(),
            1,
            "{served_by_cache}: the answer came through the cache"
        );
        assert!(
            !evidence.saw_acceptance(),
            "{served_by_cache}: not the origin's answer to this request; it proves nothing"
        );
        assert_eq!(backend.__test_only_refusal_epoch(), epoch_before);

        let replayed_403 = canned_proxy(signature_refused("cached"), served_by_cache);
        let backend = cached_backend(&replayed_403);
        let epoch_before = backend.__test_only_refusal_epoch();
        let error = stat_object(&backend)
            .await
            .expect_err("the replayed refusal still fails this stat");
        assert_eq!(error.code(), ErrorCode::PermissionDenied);
        assert_eq!(
            backend.__test_only_refusal_epoch(),
            epoch_before,
            "{served_by_cache}: a replayed 403 condemns nobody's credential"
        );
    }

    for answered_by_origin in ["EXPIRED", "REVALIDATED"] {
        let refetched = canned_proxy(blob_properties("origin"), answered_by_origin);
        let backend = cached_backend(&refetched);
        let evidence = Arc::new(OperationEvidence::default());
        AzureBackend::__test_only_with_operation_evidence(evidence.clone(), stat_object(&backend))
            .await
            .expect("the origin's properties are served");
        assert!(
            evidence.saw_acceptance(),
            "control: {answered_by_origin} is the origin's own answer"
        );

        let refetched_403 = canned_proxy(signature_refused("origin"), answered_by_origin);
        let backend = cached_backend(&refetched_403);
        let epoch_before = backend.__test_only_refusal_epoch();
        let error = stat_object(&backend)
            .await
            .expect_err("the origin's refusal fails this stat");
        assert_eq!(error.code(), ErrorCode::PermissionDenied);
        assert_eq!(
            backend.__test_only_refusal_epoch(),
            epoch_before + 1,
            "control: {answered_by_origin} carries the origin's own refusal"
        );
    }
}

/// Without a content cache there is nothing to align to: the SAS `se` is the
/// mint time plus the five-minute lifetime, so a URL minted a second later
/// expires a second later. With a cache the same read lands on the two-epoch
/// boundary instead — `read_sas_expiry_is_epoch_aligned_when_a_cache_is_configured`.
#[tokio::test]
async fn read_sas_expiry_is_per_request_without_a_cache() {
    const LIFETIME_SECS: i64 = 300;
    let backend = support::build_backend(ACCOUNT, CONTAINER);

    let before = time::OffsetDateTime::now_utc().unix_timestamp();
    let redirect = sas_read(&backend).await;
    let after = time::OffsetDateTime::now_utc().unix_timestamp();

    let url = reqwest::Url::parse(&redirect.request.url).expect("redirect is a URL");
    let sas: HashMap<_, _> = url.query_pairs().into_owned().collect();
    let expiry_secs = sas_timestamp_to_unix_secs(sas.get("se").expect("SAS carries se"));
    assert!(
        (before + LIFETIME_SECS..=after + LIFETIME_SECS).contains(&expiry_secs),
        "se is the mint time plus the lifetime, not an epoch boundary: \
         se={expiry_secs} before={before} after={after}"
    );
    assert_eq!(
        redirect
            .expires_at
            .duration_since(std::time::UNIX_EPOCH)
            .expect("expiry is after the Unix epoch")
            .as_secs(),
        expiry_secs as u64,
        "the redirect expiry matches the SAS expiry"
    );
}

#[tokio::test]
async fn anonymous_fallback_inherits_cache_without_seeding_a_connection() {
    use ovstorage_plugin::{BackendFactory as _, LayerConfig, StatRequest};
    use ovstorage_plugin_azure::AzureLayerFactory;

    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(blob_properties("anonymous-cache")));
    let mut config = LayerConfig::new();
    config.insert(
        "anonymous_fallback".into(),
        ConfigValue::Toml("anonymous_fallback = [\"azure\"]\n".into()),
    );
    config.insert(
        ovstorage_plugin::content_cache::URL_KEY.into(),
        ConfigValue::String(proxy.endpoint().into()),
    );
    let layer = AzureLayerFactory::default()
        .create_backend("azure", &config, None)
        .await
        .expect("fallback layer builds without a connection");
    layer
        .stat(
            ovstorage_plugin::Request::new(StatRequest {
                address: ovstorage_plugin::address::parse("azure://acct/assets/models/scene.usd")
                    .unwrap(),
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
