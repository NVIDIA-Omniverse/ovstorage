// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A route-scripted mock Hub for the layer-level integration tests.
//!
//! [`MockHub`] runs two loopback listeners on
//! [`ovstorage_plugin_test::Responder`]: the **Hub** origin a connection is
//! configured against, and an off-origin **store** standing in for the CDN
//! the Hub's `resolve` redirects onto. Two listeners, because the plugin's
//! origin rules are part of what the tests pin: a bearer travels to the Hub
//! and never to the store, and a pagination `Link` is followed on the Hub
//! origin and refused anywhere else.
//!
//! The Hub listener answers `GET /api/whoami-v2` from the start, so a tokened
//! connection add verifies without any scripting. Scripting a listener
//! replaces its route table and clears its captures, so a test that connects
//! with a token scripts the Hub AFTER the add: the add-time whoami hit then
//! never counts against the operation under test.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::SystemTime;

use ovstorage_plugin::{
    BackendFactory, ConfigValue, Connection, ConnectionAuthState, ConnectionRequest, LayerConfig,
    LayerConnectionRequest, LayerHandle, Request, SecretBundle, SecretBytes, SecretValue, Url,
    WrapperFactory, address,
};
use ovstorage_plugin_huggingface::HfLayerFactory;
use ovstorage_plugin_test::{CapturedRequest, Responder, Route, ScriptedResponse};

/// The repository or bucket id every connection these helpers build serves.
pub const REPO_ID: &str = "acme/demo";
/// The whoami answer the Hub gives a verified token.
pub const WHOAMI_OK: &str = r#"{"name":"tester"}"#;
/// The connection config of a Storage Bucket connection to [`REPO_ID`].
pub const BUCKET_CONFIG: &[(&str, &str)] = &[("repo_id", REPO_ID), ("repo_type", "bucket")];
/// The connection config of a model repository connection to [`REPO_ID`] on
/// the descriptor-default revision.
pub const REPO_CONFIG: &[(&str, &str)] = &[("repo_id", REPO_ID), ("repo_type", "model")];
/// The root a model repository connection to [`REPO_ID`] serves.
pub const REPO_ROOT: &str = "hf://models/acme/demo/";

/// The Hub origin plus an off-origin store, each a scripted responder.
pub struct MockHub {
    hub: Responder,
    store: Responder,
}

impl MockHub {
    /// Start both listeners. The Hub answers whoami; nothing else is scripted.
    pub fn start() -> Self {
        let hub = Responder::start(vec![whoami_route()]).expect("hub listener binds loopback");
        let store = Responder::start(Vec::new()).expect("store listener binds loopback");
        Self { hub, store }
    }

    /// The Hub origin, `http://127.0.0.1:<port>` with no trailing slash: the
    /// value a connection's `endpoint` is configured with.
    pub fn hub_origin(&self) -> String {
        origin_of(&self.hub)
    }

    /// The store origin, on a different port from the Hub.
    pub fn store_origin(&self) -> String {
        origin_of(&self.store)
    }

    /// An absolute URL on the Hub origin; `path` starts with `/`.
    pub fn hub_url(&self, path: &str) -> String {
        format!("{}{path}", self.hub_origin())
    }

    /// An absolute URL on the store origin; `path` starts with `/`.
    pub fn store_url(&self, path: &str) -> String {
        format!("{}{path}", self.store_origin())
    }

    /// Replace the Hub's routes (first match wins, in insertion order) and
    /// clear its captures. The whoami route stays installed behind the given
    /// ones, so a later tokened add still verifies.
    pub fn script_hub(&self, mut routes: Vec<Route>) {
        routes.push(whoami_route());
        self.hub.set_routes(routes);
    }

    /// Replace the store's routes and clear its captures.
    pub fn script_store(&self, routes: Vec<Route>) {
        self.store.set_routes(routes);
    }

    pub fn hub_captures(&self) -> Vec<CapturedRequest> {
        self.hub.captures()
    }

    pub fn store_captures(&self) -> Vec<CapturedRequest> {
        self.store.captures()
    }

    pub fn hub_hits(&self) -> usize {
        self.hub.captures().len()
    }

    pub fn store_hits(&self) -> usize {
        self.store.captures().len()
    }
}

fn origin_of(responder: &Responder) -> String {
    responder.base_url().trim_end_matches('/').to_string()
}

// === Responses and routes ===

/// A JSON body with its content type.
pub fn json_response(status: u16, json: &serde_json::Value) -> ScriptedResponse {
    ScriptedResponse {
        status,
        headers: vec![("content-type".into(), "application/json".into())],
        body: serde_json::to_vec(json).expect("JSON serializes"),
    }
}

/// Raw bytes as an octet stream.
pub fn bytes_response(status: u16, body: &[u8]) -> ScriptedResponse {
    ScriptedResponse {
        status,
        headers: vec![("content-type".into(), "application/octet-stream".into())],
        body: body.to_vec(),
    }
}

/// A bodiless status answer.
pub fn status_response(status: u16) -> ScriptedResponse {
    ScriptedResponse {
        status,
        headers: Vec::new(),
        body: Vec::new(),
    }
}

/// A `302 Found` onto `location`, carrying `extra_headers` beside it: the
/// shape the Hub's `resolve` answers with, where the object's identity rides
/// on the redirect rather than on the bytes.
pub fn redirect_response(location: &str, extra_headers: &[(&str, &str)]) -> ScriptedResponse {
    let mut headers = vec![("location".to_string(), location.to_string())];
    headers.extend(
        extra_headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string())),
    );
    ScriptedResponse {
        status: 302,
        headers,
        body: Vec::new(),
    }
}

/// `response` with one more header.
pub fn with_header(mut response: ScriptedResponse, name: &str, value: &str) -> ScriptedResponse {
    response.headers.push((name.to_string(), value.to_string()));
    response
}

/// `response` declaring `missing` more body bytes than it carries. The
/// responder writes the head and the body it has and closes, so the client
/// reads the status and headers and then a body that ends before its
/// declared length.
pub fn cut_short(response: ScriptedResponse, missing: usize) -> ScriptedResponse {
    let declared = response.body.len() + missing;
    with_header(response, "content-length", &declared.to_string())
}

pub fn route_json(method: &str, path: &str, status: u16, json: &serde_json::Value) -> Route {
    Route::new(method, path, json_response(status, json))
}

pub fn route_bytes(method: &str, path: &str, status: u16, body: &[u8]) -> Route {
    Route::new(method, path, bytes_response(status, body))
}

pub fn route_status(method: &str, path: &str, status: u16) -> Route {
    Route::new(method, path, status_response(status))
}

pub fn route_redirect(
    method: &str,
    path: &str,
    location: &str,
    extra_headers: &[(&str, &str)],
) -> Route {
    Route::new(method, path, redirect_response(location, extra_headers))
}

/// The credential verify every tokened add spends.
pub fn whoami_route() -> Route {
    Route::new(
        "GET",
        "/api/whoami-v2",
        json_response(200, &serde_json::from_str(WHOAMI_OK).expect("whoami JSON")),
    )
}

// === Captured requests ===

/// The request path with its query removed.
pub fn request_path(capture: &CapturedRequest) -> String {
    target_url(capture).path().to_string()
}

/// The decoded query pairs, in wire order; empty for a query-less target.
pub fn request_query(capture: &CapturedRequest) -> Vec<(String, String)> {
    target_url(capture)
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect()
}

/// The captured body decoded as JSON.
pub fn json_body(capture: &CapturedRequest) -> serde_json::Value {
    serde_json::from_slice(&capture.body).unwrap_or_else(|error| {
        panic!(
            "captured body is not JSON ({error}): {:?}",
            String::from_utf8_lossy(&capture.body)
        )
    })
}

/// The captured body decoded as NDJSON: one JSON document per line, in body
/// order. Panics with the body when a line is not a JSON document, so a
/// commit spelled wrongly fails at the line that is wrong.
pub fn ndjson_lines(capture: &CapturedRequest) -> Vec<serde_json::Value> {
    let text = std::str::from_utf8(&capture.body)
        .unwrap_or_else(|error| panic!("captured body is not UTF-8 ({error}): {:?}", capture.body));
    text.lines()
        .map(|line| {
            serde_json::from_str(line).unwrap_or_else(|error| {
                panic!("captured NDJSON line is not JSON ({error}): {line:?} in body {text:?}")
            })
        })
        .collect()
}

fn target_url(capture: &CapturedRequest) -> Url {
    // The responder records the request-target verbatim; parsing it under a
    // placeholder origin splits path from query by the URL rules the client
    // encoded under.
    Url::parse(&format!("http://hub{}", capture.path)).expect("request-target parses")
}

// === Layers and connections ===

pub async fn empty_layer() -> LayerHandle {
    HfLayerFactory::default()
        .create_backend("huggingface", &LayerConfig::new(), None)
        .await
        .expect("an empty huggingface layer")
}

pub fn token_bundle(token: &str) -> SecretBundle {
    let mut bundle = SecretBundle::default();
    bundle.fields.insert(
        "token".into(),
        SecretValue::Bytes(SecretBytes(token.as_bytes().to_vec())),
    );
    bundle
}

/// A connection request against the Hub listener: `config` plus the Hub
/// origin as `endpoint`.
pub fn connection_request(
    hub: &MockHub,
    config: &[(&str, &str)],
    credentials: SecretBundle,
) -> ConnectionRequest {
    let mut map: HashMap<String, ConfigValue> = config
        .iter()
        .map(|(key, value)| (key.to_string(), ConfigValue::String(value.to_string())))
        .collect();
    map.insert("endpoint".into(), ConfigValue::String(hub.hub_origin()));
    ConnectionRequest {
        backend_kind: "huggingface".into(),
        config: map,
        credentials,
        persist: false,
        display_name: None,
    }
}

pub async fn add_connection(
    layer: &LayerHandle,
    request: ConnectionRequest,
) -> ovstorage_plugin::Result<Connection> {
    layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "huggingface".into(),
                connection: request,
            }),
            None,
        )
        .await
}

/// A layer with one Storage Bucket connection to [`REPO_ID`] against the Hub
/// listener: anonymous without a token, verified through whoami with one.
pub async fn bucket_layer(hub: &MockHub, token: Option<&str>) -> LayerHandle {
    bucket_layer_with(hub, token, Vec::new()).await
}

/// `layer` under the host's `retry` wrapper with `max_attempts` attempts and
/// no delay between them.
pub async fn under_retry(layer: LayerHandle, max_attempts: i64) -> LayerHandle {
    let config = HashMap::from([
        ("initial_delay_ms".to_string(), ConfigValue::Int(0)),
        ("max_attempts".to_string(), ConfigValue::Int(max_attempts)),
    ]);
    ovstorage_plugin_core::RetryWrapperFactory
        .create_wrapper("retry", &config, layer, None)
        .await
        .unwrap()
}

/// [`bucket_layer`] with `extra_config` laid over [`BUCKET_CONFIG`], so a
/// test can add `read_only` or any other typed value.
pub async fn bucket_layer_with(
    hub: &MockHub,
    token: Option<&str>,
    extra_config: Vec<(&str, ConfigValue)>,
) -> LayerHandle {
    bucket_connection(hub, token, extra_config).await.0
}

/// [`bucket_layer_with`] handing back the connection row too, for a test
/// that rotates the connection's credentials or removes it.
pub async fn bucket_connection(
    hub: &MockHub,
    token: Option<&str>,
    extra_config: Vec<(&str, ConfigValue)>,
) -> (LayerHandle, Connection) {
    let layer = empty_layer().await;
    let credentials = token.map(token_bundle).unwrap_or_default();
    let mut request = connection_request(hub, BUCKET_CONFIG, credentials);
    for (key, value) in extra_config {
        request.config.insert(key.to_string(), value);
    }
    let connection = add_connection(&layer, request)
        .await
        .expect("a bucket connection adds");
    match (token, &connection.auth_state) {
        (None, ConnectionAuthState::Anonymous)
        | (Some(_), ConnectionAuthState::Authenticated { .. }) => {}
        (_, other) => panic!("unexpected auth state for token {token:?}: {other:?}"),
    }
    assert_eq!(
        connection.current_addresses[0].as_str(),
        "hf://buckets/acme/demo/",
        "a bucket connection roots at hf://buckets/<repo_id>/"
    );
    (layer, connection)
}

/// `hf://buckets/acme/demo/{path}`; the empty path is the bucket root.
pub fn bucket_address(path: &str) -> Url {
    bucket_address_in(REPO_ID, path)
}

/// `hf://buckets/{repo_id}/{path}`: an address in the bucket `repo_id`, for
/// a test that puts more than one bucket connection on a layer.
pub fn bucket_address_in(repo_id: &str, path: &str) -> Url {
    address::parse(&format!("hf://buckets/{repo_id}/{path}")).expect("bucket address parses")
}

/// One more Storage Bucket connection on `layer`, to the bucket `repo_id`
/// against the Hub listener: anonymous without a token, verified through
/// whoami with one. A test adds every connection before it scripts the Hub,
/// so the verify never counts against the operation under test.
pub async fn add_bucket_connection(
    layer: &LayerHandle,
    hub: &MockHub,
    repo_id: &str,
    token: Option<&str>,
) -> Connection {
    let credentials = token.map(token_bundle).unwrap_or_default();
    let config = [("repo_id", repo_id), ("repo_type", "bucket")];
    let connection = add_connection(layer, connection_request(hub, &config, credentials))
        .await
        .expect("a bucket connection adds");
    match (token, &connection.auth_state) {
        (None, ConnectionAuthState::Anonymous)
        | (Some(_), ConnectionAuthState::Authenticated { .. }) => {}
        (_, other) => panic!("unexpected auth state for token {token:?}: {other:?}"),
    }
    assert_eq!(
        connection.current_addresses[0].as_str(),
        format!("hf://buckets/{repo_id}/"),
        "a bucket connection roots at hf://buckets/<repo_id>/"
    );
    connection
}

/// A layer with one model repository connection to [`REPO_ID`] on the
/// default revision against the Hub listener: anonymous without a token,
/// verified through whoami with one.
pub async fn repo_layer(hub: &MockHub, token: Option<&str>) -> LayerHandle {
    repo_layer_with(hub, token, Vec::new()).await
}

/// [`repo_layer`] with `extra_config` laid over [`REPO_CONFIG`], so a test
/// can add `read_only`, a pinned `revision`, or any other typed value the
/// string-only [`connection_request`] cannot spell.
pub async fn repo_layer_with(
    hub: &MockHub,
    token: Option<&str>,
    extra_config: Vec<(&str, ConfigValue)>,
) -> LayerHandle {
    let layer = empty_layer().await;
    let credentials = token.map(token_bundle).unwrap_or_default();
    let mut request = connection_request(hub, REPO_CONFIG, credentials);
    for (key, value) in extra_config {
        request.config.insert(key.to_string(), value);
    }
    let connection = add_connection(&layer, request)
        .await
        .expect("a repository connection adds");
    match (token, &connection.auth_state) {
        (None, ConnectionAuthState::Anonymous)
        | (Some(_), ConnectionAuthState::Authenticated { .. }) => {}
        (_, other) => panic!("unexpected auth state for token {token:?}: {other:?}"),
    }
    assert_eq!(
        connection.current_addresses[0].as_str(),
        REPO_ROOT,
        "a model connection roots at hf://models/<repo_id>/"
    );
    layer
}

/// `hf://models/acme/demo/{path}`; the empty path is the repository root, and
/// `path` may carry a query such as `?revision=main`.
pub fn repo_address(path: &str) -> Url {
    address::parse(&format!("{REPO_ROOT}{path}")).expect("repository address parses")
}

/// An RFC 3339 timestamp as the `SystemTime` an `ObjectInfo` reports.
pub fn timestamp(raw: &str) -> SystemTime {
    time::OffsetDateTime::parse(raw, &time::format_description::well_known::Rfc3339)
        .expect("RFC 3339 timestamp")
        .into()
}

// === Scratch files ===

/// A per-test scratch directory under the system temp dir, removed on drop:
/// where a `Body::LocalFile` test keeps the file it writes.
pub struct Scratch(PathBuf);

impl Scratch {
    /// Create `ovstorage-hf-{test}-{pid}` empty, replacing a leftover.
    pub fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ovstorage-hf-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir creates");
        Self(dir)
    }

    /// Write `content` to `name` in the directory and return its path.
    pub fn file(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, content).expect("scratch file writes");
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// === Storage Bucket write routes ===

/// `GET` — the bucket's Xet write token.
pub const BUCKET_WRITE_TOKEN: &str = "/api/buckets/acme/demo/xet-write-token";
/// `POST` — the bucket's NDJSON batch.
pub const BUCKET_BATCH: &str = "/api/buckets/acme/demo/batch";
/// `POST` — the bucket's paths-info lookup.
pub const BUCKET_PATHS_INFO: &str = "/api/buckets/acme/demo/paths-info";
/// `GET` — the bucket's tree, the prefix of every tree page and probe.
pub const BUCKET_TREE: &str = "/api/buckets/acme/demo/tree";
/// The timestamps a bucket entry these helpers build carries.
pub const BUCKET_ENTRY_MTIME: &str = "2026-08-04T15:55:32.978Z";
pub const BUCKET_ENTRY_UPLOADED_AT: &str = "2026-08-04T15:55:34.421Z";

/// Now as unix seconds: the clock a write token's `exp` is read against.
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("the clock is past the epoch")
        .as_secs()
}

/// An `exp` ten years out: a token neither the plugin's cache (60 s margin)
/// nor hf-xet's own refresher (30 s margin) ever renews within a test.
pub fn far_future_exp() -> u64 {
    now_secs() + 10 * 365 * 24 * 3600
}

/// The write-token answer naming `cas_url` as the store, `access_token` as
/// the CAS bearer and `exp` as its expiry in unix seconds.
pub fn write_token_json(cas_url: &str, exp: u64, access_token: &str) -> serde_json::Value {
    serde_json::json!({ "casUrl": cas_url, "exp": exp, "accessToken": access_token })
}

/// `GET xet-write-token` answering [`write_token_json`] on every hit.
pub fn write_token_route(cas_url: &str, exp: u64, access_token: &str) -> Route {
    route_json(
        "GET",
        BUCKET_WRITE_TOKEN,
        200,
        &write_token_json(cas_url, exp, access_token),
    )
}

/// The batch answer the Hub gives on `200` and `422` alike; `failed` pairs
/// each refused path with the Hub's error text.
pub fn batch_result_json(
    success: bool,
    processed: u64,
    succeeded: u64,
    failed: &[(&str, &str)],
) -> serde_json::Value {
    let failed: Vec<serde_json::Value> = failed
        .iter()
        .map(|(path, error)| serde_json::json!({ "path": path, "error": error }))
        .collect();
    serde_json::json!({
        "success": success,
        "processed": processed,
        "succeeded": succeeded,
        "failed": failed,
    })
}

/// `POST batch` accepting one operation on every hit.
pub fn batch_accepted_route() -> Route {
    route_json(
        "POST",
        BUCKET_BATCH,
        200,
        &batch_result_json(true, 1, 1, &[]),
    )
}

/// One bucket paths-info / tree file entry as the Hub spells it, with the
/// fixed timestamps above.
pub fn bucket_file_entry(path: &str, size: u64, xet_hash: &str) -> serde_json::Value {
    serde_json::json!({
        "type": "file",
        "path": path,
        "size": size,
        "xetHash": xet_hash,
        "mtime": BUCKET_ENTRY_MTIME,
        "mtimeNanos": 978_000_000,
        "uploadedAt": BUCKET_ENTRY_UPLOADED_AT,
        "contentType": "application/octet-stream",
    })
}

// === Repository entries ===

/// One paths-info file entry as the Hub spells a file it tracks with LFS:
/// `oid` is the pointer blob's git id, the `lfs` block carries the content
/// sha256 and size, and `pointerSize` is the pointer file's.
pub fn lfs_file_entry(path: &str, pointer_oid: &str, sha256: &str, size: u64) -> serde_json::Value {
    serde_json::json!({
        "type": "file",
        "path": path,
        "oid": pointer_oid,
        "size": size,
        "lfs": { "oid": sha256, "size": size, "pointerSize": 134 },
    })
}

/// `entry` as a paths-info answer to `expand: true` spells it: the same
/// entry plus the `lastCommit` that last touched the path (its id, title and
/// date) and the `securityFileStatus` block the Hub adds beside it.
pub fn with_last_commit(
    mut entry: serde_json::Value,
    id: &str,
    title: &str,
    date: &str,
) -> serde_json::Value {
    entry["lastCommit"] = serde_json::json!({ "id": id, "title": title, "date": date });
    entry["securityFileStatus"] = serde_json::json!({
        "status": "unscanned",
        "protectAiScan": { "status": "unscanned" },
        "avScan": { "status": "unscanned" },
        "pickleImportScan": { "status": "unscanned" },
        "virusTotalScan": { "status": "unscanned" },
    });
    entry
}
