// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Storage Bucket `write`, `write_stream` and `delete` through the Hugging
//! Face layer, driven against a mock Hub and a mock Xet store (CAS): the
//! write set a tokened bucket connection advertises, the wire shape of a
//! write (the write-token `GET`, the hf-xet upload and commit to the CAS,
//! one `addFile` batch line, the ask that checks the store holds what the
//! line bound, the paths-info read-back), that the batch is
//! posted only once the CAS has answered the commit, which bearer travels
//! where (the Hub bearer to the Hub alone, the CAS token to the CAS alone),
//! the write-token cache (fetched once, refreshed at the margin, invalidated
//! by a bearer rotation, dropped after an upload the store refuses,
//! single-flight under concurrency), the `casUrl` admission, the refusals
//! answered before any request, how a local I/O failure is classed, the
//! delete flow, how the Hub's batch answers map without echoing their
//! text, and what a write does when the store does not hold the content
//! its accepted line bound.
//!
//! A streamed body takes the same path as bytes: the stream is fed to
//! hf-xet chunk by chunk, lands under the hash the same bytes give and the
//! size hf-xet counted, and is never pulled by a write that cannot start.
//! Its own error is returned as the stream gave it, a stream that dies
//! without ending and a cancel each post nothing, and none of the three
//! drops the cached token. A stream is pulled off the runtime's worker, so
//! a source that needs the runtime is still served. What bounds the bytes a
//! large stream holds is pinned in `streaming_invariant.rs`.
//!
//! The tests that upload run on a multi-thread runtime, the shape of the
//! plugin runtime, so hf-xet wraps it as it does in a host; the refusals,
//! which never reach hf-xet, run on the default one. Every write uses its
//! own bytes: identical bytes dedup inside one session, which is pinned
//! once and deliberately. A pull is observed with a counter, never with a
//! panic alone: a stream is pulled on the blocking pool, where a panic fails
//! no test. After a stream that failed or was cancelled, only the Hub's
//! requests and the store's shard registrations are asserted, since hf-xet
//! can still send a dedup probe for it after the write has returned.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ovstorage_plugin::{
    Body, BodyStream, CancellationToken, Capabilities, ConfigValue, ConnectionKey, CopyOptions,
    CopyRequest, DeleteOptions, DeleteRequest, Error, ErrorCode, ErrorContext, EtagStrength,
    Extensions, IfDestExists, LayerHandle, ObjectInfo, ObjectKind, RenameOptions, RenameRequest,
    Request, Result, UpdateConnectionCredentialsRequest, Url, UserMetadata, WriteOptions,
    WriteRequest, WriteResult,
};
use ovstorage_plugin_test::{CapturedRequest, ResponseGate, Route, ScriptedResponse};
use ovstorage_test_log::{ProcessLogs, ThreadLogs};
use serde_json::json;

mod support;
use support::mock_cas::{
    CasCapture, GRANT_HEADER, GRANT_UPLOAD_PREFIX, MockCas, RECONSTRUCTION_PREFIX,
    RECONSTRUCTION_REQUEST_ID, shard_files,
};
use support::mock_hub::{
    BUCKET_BATCH, BUCKET_ENTRY_MTIME, BUCKET_PATHS_INFO, BUCKET_TREE, BUCKET_WRITE_TOKEN, MockHub,
    Scratch, batch_accepted_route, batch_result_json, bucket_address, bucket_connection,
    bucket_file_entry, bucket_layer, bucket_layer_with, bytes_response, cut_short, far_future_exp,
    json_body, json_response, ndjson_lines, now_secs, request_path, request_query, route_json,
    route_redirect, route_status, status_response, timestamp, token_bundle, under_retry,
    with_header, write_token_json, write_token_route,
};

const TOKEN: &str = "hf_tok";
const BEARER: &str = "Bearer hf_tok";
/// The CAS token the scripted write-token answers hand out, and the bearer
/// every CAS request must carry.
const CAS_TOKEN: &str = "cas-secret-token";
const CAS_BEARER: &str = "Bearer cas-secret-token";
const FILE_PATH: &str = "data/a.bin";
/// The error text a scripted `failed` entry carries, which no message may
/// echo.
const SECRET_TEXT: &str = "SECRET TEXT";

// === Payloads ===

/// Two kibibytes of pseudo-random bytes drawn from `seed`: each write gets
/// its own, since identical bytes dedup inside one hf-xet session and would
/// change the CAS wire the assertions count.
fn payload(seed: u8) -> Vec<u8> {
    let mut state: u64 = (0x9E37_79B9_7F4A_7C15 ^ (u64::from(seed) << 32)) | 1;
    let mut bytes = Vec::with_capacity(2048);
    while bytes.len() < 2048 {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        bytes.extend_from_slice(&state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
    }
    bytes
}

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("the clock is past the epoch")
            .as_millis(),
    )
    .expect("milliseconds fit")
}

/// Whether `text` is a Xet hash: sixty-four lowercase hex digits.
fn is_xet_hash(text: &str) -> bool {
    text.len() == 64
        && text
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
}

/// The file hashes the shard body the CAS received registers, decoded as
/// hf-xet wrote it. An oracle for the hash the plugin posts that is
/// independent of the plugin.
fn shard_file_hashes(body: &[u8]) -> Vec<String> {
    shard_files(body)
        .into_iter()
        .map(|file| file.xet_hash)
        .collect()
}

// === Layer calls ===

async fn write(
    layer: &LayerHandle,
    path: &str,
    body: Body,
    options: WriteOptions,
    cancel: Option<CancellationToken>,
) -> Result<WriteResult> {
    layer
        .write(
            Request::new(WriteRequest {
                address: bucket_address(path),
                body,
                options,
            }),
            cancel,
        )
        .await
}

async fn write_bytes(layer: &LayerHandle, path: &str, bytes: &[u8]) -> Result<WriteResult> {
    write(
        layer,
        path,
        Body::Bytes(bytes.to_vec()),
        WriteOptions::default(),
        None,
    )
    .await
}

async fn write_stream(
    layer: &LayerHandle,
    path: &str,
    body: Body,
    options: WriteOptions,
    cancel: Option<CancellationToken>,
) -> Result<WriteResult> {
    layer
        .write_stream(
            Request::new(WriteRequest {
                address: bucket_address(path),
                body,
                options,
            }),
            cancel,
        )
        .await
}

/// `chunks` as a streamed body, yielded in order.
fn stream_of(chunks: Vec<Vec<u8>>) -> Body {
    Body::Stream(BodyStream::from_iter(chunks.into_iter().map(Ok)))
}

/// [`stream_of`] counting every pull into `pulls`, the one that answers the
/// stream's end included.
fn counting_stream(chunks: Vec<Vec<u8>>, pulls: Arc<AtomicUsize>) -> Body {
    let mut chunks = chunks.into_iter();
    Body::Stream(BodyStream::from_iter(std::iter::from_fn(move || {
        pulls.fetch_add(1, Ordering::SeqCst);
        chunks.next().map(Ok)
    })))
}

async fn delete(layer: &LayerHandle, path: &str, options: DeleteOptions) -> Result<()> {
    layer
        .delete(
            Request::new(DeleteRequest {
                address: bucket_address(path),
                options,
            }),
            None,
        )
        .await
}

/// What a test learns about a stream it handed to a write: how often it
/// was pulled, and when it was dropped.
struct StreamWatch {
    pulls: Arc<AtomicUsize>,
    /// Resolves when the stream is dropped: its closure owns the sender.
    dropped: tokio::sync::oneshot::Receiver<()>,
}

impl StreamWatch {
    /// How long the stream's drop is waited for before the test fails.
    const DROP_BACKSTOP: Duration = Duration::from_secs(10);

    /// Wait for the stream to be dropped, then assert it was never pulled.
    /// The drop is the last moment a pull could have happened: a refusal
    /// drops the body inside the call, and a puller started on the blocking
    /// pool pulls, unwinds and drops it, where its panic alone would fail
    /// no test.
    async fn assert_dropped_unpulled(self) {
        // The sender goes with the stream, so the receiver resolves with an error.
        let _ = tokio::time::timeout(Self::DROP_BACKSTOP, self.dropped)
            .await
            .expect("the write dropped the body stream");
        assert_eq!(
            self.pulls.load(Ordering::SeqCst),
            0,
            "the body stream was never pulled"
        );
    }
}

/// A stream that counts every pull before panicking on it, with the watch
/// that reports the count once the stream has been dropped.
fn watched_stream() -> (Body, StreamWatch) {
    let pulls = Arc::new(AtomicUsize::new(0));
    let (held, dropped) = tokio::sync::oneshot::channel::<()>();
    let counted = pulls.clone();
    let body = Body::Stream(BodyStream::from_iter(std::iter::from_fn(
        move || -> Option<Result<Vec<u8>>> {
            let _held = &held;
            counted.fetch_add(1, Ordering::SeqCst);
            panic!("the body stream was pulled")
        },
    )));
    (body, StreamWatch { pulls, dropped })
}

fn with_if_dest(if_dest: IfDestExists) -> WriteOptions {
    WriteOptions {
        if_dest,
        ..WriteOptions::default()
    }
}

async fn root_capabilities(layer: &LayerHandle) -> Capabilities {
    layer
        .root_info_for(&bucket_address(""), &Extensions::default(), None)
        .await
        .unwrap()
        .capabilities
}

// === Hub scripts ===

/// The three routes a landing write needs: a far-future token naming `cas`,
/// a batch that accepts, and `paths_info` for the read-back.
fn hub_write_routes(cas: &MockCas, paths_info: Route) -> Vec<Route> {
    vec![
        write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
        batch_accepted_route(),
        paths_info,
    ]
}

/// `POST paths-info` answering an empty array: nothing at the path.
fn absent() -> Route {
    route_json("POST", BUCKET_PATHS_INFO, 200, &json!([]))
}

/// `POST paths-info` answering one file entry at `path` with `xet_hash`.
fn present(path: &str, size: u64, xet_hash: &str) -> Route {
    route_json(
        "POST",
        BUCKET_PATHS_INFO,
        200,
        &json!([bucket_file_entry(path, size, xet_hash)]),
    )
}

/// `GET tree/...` answering `entries`: the one-entry page a delete's prefix
/// probe reads.
fn probe(entries: serde_json::Value) -> Route {
    route_json("GET", BUCKET_TREE, 200, &entries)
}

// === Capture queries ===

/// Every captured Hub request as `METHOD path`, in wire order.
fn wire(captures: &[CapturedRequest]) -> Vec<String> {
    captures
        .iter()
        .map(|capture| format!("{} {}", capture.method, capture.path))
        .collect()
}

/// The CAS route kind of a capture: its method and the path up to the
/// per-object segment (`POST /v1/xorbs/default`), so a wire assertion is
/// independent of the hashes a run produces.
fn cas_route(capture: &CasCapture) -> String {
    let segments: Vec<&str> = capture.path.split('/').filter(|s| !s.is_empty()).collect();
    let kind = match segments.as_slice() {
        ["v1", "chunks", prefix, ..] => format!("/v1/chunks/{prefix}"),
        ["v1", "xorb-grants", prefix, ..] => format!("/v1/xorb-grants/{prefix}"),
        ["v1", "xorb-commits", prefix, ..] => format!("/v1/xorb-commits/{prefix}"),
        ["v1", "xorbs", prefix, ..] => format!("/v1/xorbs/{prefix}"),
        ["grant-uploads", ..] => "/grant-uploads".to_string(),
        ["v1", "reconstructions", segment] if is_xet_hash(segment) => {
            "/v1/reconstructions".to_string()
        }
        _ => capture.path.clone(),
    };
    format!("{} {kind}", capture.method)
}

fn cas_wire(captures: &[CasCapture]) -> Vec<String> {
    captures.iter().map(cas_route).collect()
}

/// The captured batch POSTs, in wire order.
fn batches(captures: &[CapturedRequest]) -> Vec<&CapturedRequest> {
    captures
        .iter()
        .filter(|capture| capture.method == "POST" && capture.path == BUCKET_BATCH)
        .collect()
}

fn token_gets(captures: &[CapturedRequest]) -> Vec<&CapturedRequest> {
    captures
        .iter()
        .filter(|capture| capture.method == "GET" && capture.path == BUCKET_WRITE_TOKEN)
        .collect()
}

fn paths_info_posts(captures: &[CapturedRequest]) -> usize {
    captures
        .iter()
        .filter(|capture| capture.method == "POST" && capture.path == BUCKET_PATHS_INFO)
        .count()
}

/// The capture is the bounded prefix probe for `path`.
fn assert_prefix_probe(capture: &CapturedRequest, path: &str) {
    assert_eq!(capture.method, "GET");
    assert_eq!(
        request_path(capture),
        format!("{BUCKET_TREE}/{path}%2F"),
        "the probe anchors the page under the prefix with an encoded slash"
    );
    assert_eq!(
        request_query(capture),
        vec![
            ("recursive".to_string(), "true".to_string()),
            ("limit".to_string(), "1".to_string()),
        ],
        "the probe is recursive and bounded to one entry"
    );
}

/// The one line of a captured batch, as JSON.
fn batch_line(batch: &CapturedRequest) -> serde_json::Value {
    assert_eq!(
        batch.header("content-type"),
        Some("application/x-ndjson"),
        "a batch is NDJSON"
    );
    assert!(
        batch.body.ends_with(b"\n"),
        "the line is newline-terminated: {:?}",
        String::from_utf8_lossy(&batch.body)
    );
    let lines = ndjson_lines(batch);
    assert_eq!(lines.len(), 1, "one operation per batch: {lines:?}");
    lines.into_iter().next().unwrap()
}

/// The `xetHash` the one captured batch posted.
fn posted_hash(captures: &[CapturedRequest]) -> String {
    let posted = batches(captures);
    assert_eq!(posted.len(), 1, "exactly one batch: {:?}", wire(captures));
    let line = batch_line(posted[0]);
    let hash = line["xetHash"]
        .as_str()
        .expect("xetHash is text")
        .to_string();
    assert!(is_xet_hash(&hash), "a 64-hex xet hash: {hash}");
    hash
}

/// Every Hub request carries the connection's bearer; the off-origin store
/// sees nothing.
fn assert_hub_bearer_everywhere(hub: &MockHub, bearer: &str) {
    for capture in hub.hub_captures() {
        assert_eq!(
            capture.header("authorization"),
            Some(bearer),
            "{} {}",
            capture.method,
            capture.path
        );
    }
    assert_eq!(hub.store_hits(), 0, "no request leaves the Hub origin");
}

/// Every CAS request carries the CAS token as its bearer and never the Hub
/// bearer, and each of hf-xet's names its session; the served check is the
/// plugin's own request and names none.
fn assert_cas_credentials(captures: &[CasCapture], cas_bearer: &str) {
    assert!(!captures.is_empty(), "the CAS was reached");
    for capture in captures {
        assert_eq!(
            capture.header("authorization"),
            Some(cas_bearer),
            "{} {}: the CAS sees the CAS token",
            capture.method,
            capture.path
        );
        assert_ne!(
            capture.header("authorization"),
            Some(BEARER),
            "{} {}: the Hub bearer never reaches the CAS",
            capture.method,
            capture.path
        );
        assert!(
            capture.is("GET", RECONSTRUCTION_PREFIX)
                || capture
                    .header("x-xet-session-id")
                    .is_some_and(|id| !id.is_empty()),
            "{} {}: every request of hf-xet names its session",
            capture.method,
            capture.path
        );
    }
}

/// The one file the CAS has registered carries no SHA-256: a Storage
/// Bucket write names its object by xet hash alone and asks hf-xet for no
/// digest.
fn assert_registered_without_a_sha256(cas: &MockCas) {
    let registered = cas.registered_files();
    assert_eq!(registered.len(), 1, "one file registered: {registered:?}");
    assert_eq!(
        registered[0].sha256, None,
        "a bucket write registers no SHA-256"
    );
}

fn metadata<'a>(info: &'a ObjectInfo, key: &str) -> Option<&'a str> {
    info.system_metadata
        .as_ref()
        .and_then(|metadata| metadata.get(key))
        .map(String::as_str)
}

/// The set a tokened bucket root advertises: the two list bits plus
/// `supports_write`, `supports_write_stream`, `supports_delete`,
/// `writes_are_atomic`, `supports_copy`, `supports_server_side_copy` and
/// `supports_rename`, no precondition bit, and the watch set of
/// [`with_watch`]. Spelled out here, independently of the plugin.
fn bucket_write_capabilities() -> Capabilities {
    let mut caps = bucket_capabilities();
    caps.supports_write = true;
    caps.supports_write_stream = true;
    caps.supports_delete = true;
    caps.writes_are_atomic = true;
    caps.supports_copy = true;
    caps.supports_server_side_copy = true;
    caps.supports_rename = true;
    with_watch(caps)
}

/// `caps` with the watch set every bucket root added with a token
/// advertises, a `read_only` one included: `supports_watch_directory`, the
/// created, modified and deleted kinds, and a lag of thirty seconds.
fn with_watch(mut caps: Capabilities) -> Capabilities {
    caps.supports_watch_directory = true;
    caps.watch_directory_kinds = ovstorage_plugin::ChangeKindSet {
        created: true,
        modified: true,
        deleted: true,
        metadata_changed: false,
    };
    caps.watch_directory_max_lag = Some(std::time::Duration::from_secs(30));
    caps
}

/// The list-only set an anonymous bucket root keeps, and the operation bits
/// of a `read_only` one.
fn bucket_capabilities() -> Capabilities {
    let mut caps = Capabilities::empty();
    caps.supports_list = true;
    caps.supports_recursive_list = true;
    caps
}

// === The write set, as advertised ===

/// A tokened Storage Bucket connection advertises the list bits plus
/// `supports_write`, `supports_write_stream`, `supports_delete`,
/// `writes_are_atomic`, `supports_copy`, `supports_server_side_copy` and
/// `supports_rename`, on its row and on its root alike; no precondition,
/// rename-mechanism, rename-atomicity, redirect or directory bit joins
/// them. Root lookups are local.
#[tokio::test]
async fn a_tokened_bucket_connection_advertises_the_bucket_write_set() {
    let hub = MockHub::start();
    let (layer, connection) = bucket_connection(&hub, Some(TOKEN), Vec::new()).await;
    assert_eq!(hub.hub_hits(), 1, "a tokened add spends one whoami verify");
    assert_eq!(connection.capabilities, bucket_write_capabilities());
    let caps = root_capabilities(&layer).await;
    assert_eq!(caps, bucket_write_capabilities());
    assert!(!caps.supports_no_overwrite_write);
    assert!(!caps.supports_if_match_write);
    assert!(!caps.supports_if_match_delete);
    assert!(caps.supports_write_stream);
    assert!(caps.supports_copy);
    assert!(caps.supports_server_side_copy);
    assert!(caps.supports_rename);
    assert!(!caps.supports_server_side_rename);
    assert!(!caps.supports_atomic_rename);
    assert!(!caps.supports_write_redirect);
    assert!(!caps.supports_create_directory);
    assert!(!caps.supports_delete_directory);
    assert!(!caps.has_real_directories);
    assert!(!caps.supports_version_listing);
    assert_eq!(hub.hub_hits(), 1, "root lookups are local");
}

// === The write ===

/// A `Body::Bytes` write is the write-token `GET`, the hf-xet upload and
/// commit to the CAS the token named, one `addFile` batch line naming the
/// committed hash (the file hash the shard the CAS received registers) with
/// an integer millisecond `mtime`, and a paths-info read-back. The Hub
/// requests carry the Hub bearer and the plugin's `User-Agent`; the CAS
/// requests carry the CAS token and a session id and never the Hub bearer;
/// no telemetry is posted. When paths-info does not
/// show the object yet, the result is built from the committed facts: the
/// hash as a strong etag and `hf.xet-hash`, the size and time the write
/// sent, no version.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bucket_write_uploads_to_the_cas_then_posts_one_add_file_line() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(hub_write_routes(&cas, absent()));
    let bytes = payload(1);

    let before = now_ms();
    let result = write_bytes(&layer, FILE_PATH, &bytes).await.unwrap();
    let after = now_ms();

    let captures = hub.hub_captures();
    assert_eq!(
        wire(&captures),
        [
            "GET /api/buckets/acme/demo/xet-write-token",
            "POST /api/buckets/acme/demo/batch",
            "POST /api/buckets/acme/demo/paths-info",
        ]
    );
    assert_hub_bearer_everywhere(&hub, BEARER);
    assert!(
        captures[0]
            .header("user-agent")
            .is_some_and(|agent| agent.contains("ovstorage-plugin-huggingface/")),
        "the token GET is the plugin's own request: {:?}",
        captures[0].header("user-agent")
    );
    assert!(captures[0].body.is_empty(), "the token GET carries no body");
    let line = batch_line(&captures[1]);
    assert_eq!(line["type"], "addFile");
    assert_eq!(line["path"], FILE_PATH);
    let hash = line["xetHash"].as_str().expect("xetHash is text");
    assert!(is_xet_hash(hash), "{hash}");
    let mtime = line["mtime"].as_u64().expect("mtime is an integer");
    assert!(
        (before..=after).contains(&mtime),
        "a bytes write stamps now in milliseconds: {mtime} not in {before}..={after}"
    );
    assert_eq!(
        line.as_object().unwrap().len(),
        4,
        "type, path, xetHash, mtime and nothing else: {line}"
    );
    assert_eq!(json_body(&captures[2]), json!({ "paths": [FILE_PATH] }));

    let info = &result.info;
    assert_eq!(info.address, bucket_address(FILE_PATH));
    assert_eq!(info.kind, ObjectKind::File);
    assert_eq!(info.etag.as_deref(), Some(hash));
    assert_eq!(info.etag_strength, EtagStrength::Strong);
    assert_eq!(info.size, Some(bytes.len() as u64));
    assert_eq!(info.mtime, Some(UNIX_EPOCH + Duration::from_millis(mtime)));
    assert_eq!(info.version, None);
    assert_eq!(info.versioned_address, None);
    assert!(info.checksums.is_empty(), "a xet hash is not a checksum");
    assert_eq!(metadata(info, "hf.xet-hash"), Some(hash));

    let cas_captures = cas.captures();
    assert_eq!(
        cas_wire(&cas_captures),
        [
            "GET /v1/chunks/default",
            "POST /v1/xorb-grants/default",
            "POST /v1/xorbs/default",
            "POST /v2/shards",
            "GET /v1/reconstructions",
        ],
        "one dedup probe, one grant that is refused, one xorb, one shard"
    );
    let xorb = &cas_captures[2];
    assert_eq!(xorb.status, 200);
    assert!(
        xorb.body_len > bytes.len(),
        "the xorb carries the bytes and their framing: {}",
        xorb.body_len
    );
    assert_eq!(
        xorb.header("content-type"),
        None,
        "a xorb body has no content type"
    );
    assert!(
        xorb.header("content-length").is_some(),
        "a xorb body is sent with its length"
    );
    assert!(
        cas_captures[3].body_len > 0,
        "the shard carries the file entry"
    );
    let registered = shard_file_hashes(
        cas_captures[3]
            .body
            .as_deref()
            .expect("the shard body is kept"),
    );
    assert_eq!(
        registered,
        [hash.to_string()],
        "the shard registers one file, whose hash the batch posted and the result reports"
    );
    assert_registered_without_a_sha256(&cas);
    assert_cas_credentials(&cas_captures, CAS_BEARER);
}

/// A Storage Bucket write through a store that grants xorb uploads, the
/// route the Hub's store was observed to serve, lands as one through the
/// direct route does: one `addFile` line naming the xet hash the shard
/// registered. The store's wire is a grant, the upload to the grant's URL
/// and the grant's commit, then the shard; the upload to the grant's URL
/// carries the grant's header and no `Authorization`, and every request on
/// the store's own routes carries the CAS token. The shard's file entry
/// carries no SHA-256.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bucket_write_lands_through_the_grant_route_the_store_serves() {
    let hub = MockHub::start();
    let cas = MockCas::start_with_xorb_grants();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(hub_write_routes(&cas, absent()));
    let bytes = payload(53);

    let result = write_bytes(&layer, FILE_PATH, &bytes).await.unwrap();

    let captures = hub.hub_captures();
    assert_eq!(
        wire(&captures),
        [
            "GET /api/buckets/acme/demo/xet-write-token",
            "POST /api/buckets/acme/demo/batch",
            "POST /api/buckets/acme/demo/paths-info",
        ]
    );
    let hash = posted_hash(&captures);
    assert_eq!(result.info.etag.as_deref(), Some(&*hash));
    assert_eq!(result.info.size, Some(bytes.len() as u64));

    let cas_captures = cas.captures();
    assert_eq!(
        cas_wire(&cas_captures),
        [
            "GET /v1/chunks/default",
            "POST /v1/xorb-grants/default",
            "PUT /grant-uploads",
            "POST /v1/xorb-commits/default",
            "POST /v2/shards",
            "GET /v1/reconstructions",
        ],
        "one dedup probe, a grant, the upload to its URL, its commit, one shard"
    );
    assert_eq!(
        cas_captures
            .iter()
            .map(|capture| capture.status)
            .collect::<Vec<_>>(),
        [404, 201, 200, 200, 200, 200]
    );
    let upload = &cas_captures[2];
    assert!(upload.is_grant_upload());
    assert!(
        upload.body_len > bytes.len(),
        "the upload carries the bytes and their framing: {}",
        upload.body_len
    );
    assert_eq!(
        upload.header("authorization"),
        None,
        "the upload to a grant's URL carries no store token"
    );
    assert_eq!(
        upload.header(GRANT_HEADER),
        upload.path.strip_prefix(GRANT_UPLOAD_PREFIX),
        "the upload carries the header its grant asked for"
    );
    let own_routes: Vec<CasCapture> = cas_captures
        .iter()
        .filter(|capture| !capture.is_grant_upload())
        .cloned()
        .collect();
    assert_cas_credentials(&own_routes, CAS_BEARER);
    assert_eq!(
        shard_file_hashes(
            cas_captures[4]
                .body
                .as_deref()
                .expect("the shard body is kept")
        ),
        [hash],
        "the shard registers one file, whose hash the batch posted"
    );
    assert_registered_without_a_sha256(&cas);
}

/// Nothing reaches the bucket before the CAS commit has landed. With the
/// shard registration read by the CAS and its answer held, the Hub has seen
/// the write-token `GET` and nothing else, and the write is still pending;
/// once the answer is released the batch and the read-back follow and the
/// write reports the hash the batch posted. The shard is registered once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_batch_reaches_the_hub_until_the_shard_registration_is_answered() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let hold = cas.hold_shard_registration();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(hub_write_routes(&cas, absent()));

    let mut pending = tokio::spawn({
        let layer = layer.clone();
        async move { write_bytes(&layer, FILE_PATH, &payload(19)).await }
    });

    hold.wait_requested().await;
    assert_eq!(
        cas_wire(&cas.captures()).last().map(String::as_str),
        Some("POST /v2/shards"),
        "the commit's shard registration is at the CAS, unanswered"
    );
    assert_eq!(
        wire(&hub.hub_captures()),
        ["GET /api/buckets/acme/demo/xet-write-token"],
        "the Hub has seen the token fetch and nothing else"
    );
    // A batch racing the commit would land inside this window.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut pending)
            .await
            .is_err(),
        "the write waits on the commit"
    );
    let held = hub.hub_captures();
    assert!(
        batches(&held).is_empty() && paths_info_posts(&held) == 0,
        "no batch and no read-back while the commit is unanswered: {:?}",
        wire(&held)
    );

    hold.release();
    let result = tokio::time::timeout(Duration::from_secs(60), pending)
        .await
        .expect("the write lands once the commit is answered")
        .unwrap()
        .unwrap();

    let captures = hub.hub_captures();
    assert_eq!(
        wire(&captures),
        [
            "GET /api/buckets/acme/demo/xet-write-token",
            "POST /api/buckets/acme/demo/batch",
            "POST /api/buckets/acme/demo/paths-info",
        ]
    );
    assert_eq!(result.info.etag.as_deref(), Some(&*posted_hash(&captures)));
    assert_eq!(
        cas_wire(&cas.captures()),
        [
            "GET /v1/chunks/default",
            "POST /v1/xorb-grants/default",
            "POST /v1/xorbs/default",
            "POST /v2/shards",
            "GET /v1/reconstructions",
        ],
        "the held shard is registered once, not sent again"
    );
}

/// A `Body::LocalFile` write uploads the file from disk: the batch line's
/// `mtime` is the file's modification time in milliseconds, not the clock,
/// and the size is the file's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_file_write_uploads_from_disk_with_its_modified_time() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(hub_write_routes(&cas, absent()));
    let scratch = Scratch::new("bucket-writes-local-file");
    let bytes = payload(2);
    let file = scratch.file("a.bin", &bytes);
    let modified = std::fs::metadata(&file).unwrap().modified().unwrap();
    let modified_ms = u64::try_from(modified.duration_since(UNIX_EPOCH).unwrap().as_millis())
        .expect("milliseconds fit");

    let result = write(
        &layer,
        FILE_PATH,
        Body::LocalFile(file),
        WriteOptions::default(),
        None,
    )
    .await
    .unwrap();

    let captures = hub.hub_captures();
    let line = batch_line(batches(&captures)[0]);
    assert_eq!(line["path"], FILE_PATH);
    assert_eq!(
        line["mtime"].as_u64(),
        Some(modified_ms),
        "a local file's mtime is its own: {line}"
    );
    assert_eq!(result.info.size, Some(bytes.len() as u64));
    assert_eq!(result.info.etag.as_deref(), Some(&*posted_hash(&captures)));
    let cas_captures = cas.captures();
    assert!(
        cas_captures
            .iter()
            .any(|capture| capture.is("POST", "/v1/xorbs/default/") && capture.body_len > 2048),
        "the file's bytes reached the CAS as a xorb: {:?}",
        cas_wire(&cas_captures)
    );
    assert_cas_credentials(&cas_captures, CAS_BEARER);
}

/// A `Body::LocalFile` naming a directory passes the size-and-time lookup
/// and fails where hf-xet reads it: the write is `InvalidArgument` with the
/// local-file sentence, and no batch is posted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_file_that_is_a_directory_is_invalid_argument_before_any_batch() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(hub_write_routes(&cas, absent()));
    let scratch = Scratch::new("bucket-writes-local-dir");
    let file = scratch.file("a.bin", b"x");
    let dir = file.parent().unwrap().to_path_buf();

    let err = write(
        &layer,
        FILE_PATH,
        Body::LocalFile(dir),
        WriteOptions::default(),
        None,
    )
    .await
    .unwrap_err();

    assert_eq!(err.code(), ErrorCode::InvalidArgument, "{err:?}");
    assert!(
        err.message()
            .contains("the local file for the write cannot be read"),
        "{}",
        err.message()
    );
    assert!(
        batches(&hub.hub_captures()).is_empty(),
        "nothing is posted for a file that could not be read: {:?}",
        wire(&hub.hub_captures())
    );
    let cas_captures = cas.captures();
    assert!(
        cas_captures
            .iter()
            .all(|capture| !capture.is("POST", "/v2/shards") && !capture.is("POST", "/v1/shards")),
        "no shard is registered: {:?}",
        cas_wire(&cas_captures)
    );
}

/// When paths-info shows the committed hash at the path, the result is the
/// Hub's own entry: its timestamps and content type join the hash, size and
/// `hf.xet-hash`. Identical bytes written again in the same session are
/// deduplicated by hf-xet: no dedup probe, no xorb, one shard registering
/// the file against the xorb the first write uploaded, and the same hash.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_result_is_read_back_from_paths_info_when_it_shows_the_committed_hash() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let bytes = payload(3);

    // The first write teaches the test the hash hf-xet gives these bytes.
    hub.script_hub(hub_write_routes(&cas, absent()));
    write_bytes(&layer, "data/first.bin", &bytes).await.unwrap();
    let hash = posted_hash(&hub.hub_captures());
    assert_eq!(
        cas.captures()
            .iter()
            .filter(|capture| capture.is("POST", "/v1/xorbs/default/"))
            .count(),
        1,
        "the first write uploads one xorb"
    );

    // The second write of the same bytes, with paths-info showing the hash.
    hub.script_hub(hub_write_routes(
        &cas,
        present("data/second.bin", bytes.len() as u64, &hash),
    ));
    cas.clear();
    let result = write_bytes(&layer, "data/second.bin", &bytes)
        .await
        .unwrap();

    let captures = hub.hub_captures();
    assert_eq!(
        wire(&captures),
        [
            "POST /api/buckets/acme/demo/batch",
            "POST /api/buckets/acme/demo/paths-info",
        ],
        "the cached token serves the second write"
    );
    assert_eq!(
        posted_hash(&captures),
        hash,
        "the same bytes, the same hash"
    );
    let info = &result.info;
    assert_eq!(info.address, bucket_address("data/second.bin"));
    assert_eq!(info.etag.as_deref(), Some(hash.as_str()));
    assert_eq!(info.etag_strength, EtagStrength::Strong);
    assert_eq!(info.size, Some(bytes.len() as u64));
    assert_eq!(info.mtime, Some(timestamp(BUCKET_ENTRY_MTIME)));
    assert_eq!(info.version, None);
    assert_eq!(metadata(info, "hf.xet-hash"), Some(hash.as_str()));
    assert_eq!(
        metadata(info, "hf.content-type"),
        Some("application/octet-stream"),
        "the Hub's entry facts ride the result"
    );
    assert!(metadata(info, "hf.uploaded-at").is_some());

    let cas_captures = cas.captures();
    assert_eq!(
        cas_wire(&cas_captures),
        ["POST /v2/shards", "GET /v1/reconstructions"],
        "identical bytes dedup inside the session: no probe, no xorb, one shard, then the \
         served check"
    );
    assert_cas_credentials(&cas_captures, CAS_BEARER);
}

/// A CAS that answers `404` on `POST /v2/shards` is served through `POST
/// /v1/shards` by hf-xet itself, with the shard body sent again; the write
/// lands all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cas_without_v2_shards_registers_the_shard_through_v1() {
    let hub = MockHub::start();
    let cas = MockCas::start_without_v2_shards();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(hub_write_routes(&cas, absent()));

    let result = write_bytes(&layer, FILE_PATH, &payload(4)).await.unwrap();
    assert_eq!(
        result.info.etag.as_deref(),
        Some(&*posted_hash(&hub.hub_captures()))
    );

    let cas_captures = cas.captures();
    let shards: Vec<(&str, u16)> = cas_captures
        .iter()
        .filter(|capture| capture.path.ends_with("/shards"))
        .map(|capture| (capture.path.as_str(), capture.status))
        .collect();
    assert_eq!(
        shards,
        [("/v2/shards", 404), ("/v1/shards", 200)],
        "v2 is tried first, v1 registers the shard"
    );
    assert_cas_credentials(&cas_captures, CAS_BEARER);
}

// === Streamed writes ===

/// The xet hash of a file with no bytes: sixty-four zeros.
const EMPTY_XET_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Whether a shard registration is among the CAS captures.
fn shard_registered(captures: &[CasCapture]) -> bool {
    captures
        .iter()
        .any(|capture| capture.path.ends_with("/shards"))
}

/// A `Body::Stream` write is the same wire as a bytes write: the
/// write-token `GET`, the upload and commit to the CAS, one `addFile` line
/// and the read-back. The line names the file hash the shard the CAS
/// received registers, the result carries that hash, the byte count hf-xet
/// reported when the stream ended, and the time the write began. The
/// caller's `size_hint` names another size here and is not what the result
/// reports. The same bytes written as one buffer report the same hash: the
/// stream reached hf-xet whole and in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_streamed_write_posts_one_add_file_line_with_the_hash_the_store_registered() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    // The read-back is empty, so the result's size is the plugin's own.
    hub.script_hub(hub_write_routes(&cas, absent()));
    let chunks = vec![payload(30), payload(31), payload(32)];
    let whole = chunks.concat();
    let wrong_hint = whole.len() as u64 + 4096;

    let before = now_ms();
    let result = write(
        &layer,
        FILE_PATH,
        stream_of(chunks),
        WriteOptions {
            size_hint: Some(wrong_hint),
            ..WriteOptions::default()
        },
        None,
    )
    .await
    .unwrap();
    let after = now_ms();

    let captures = hub.hub_captures();
    assert_eq!(
        wire(&captures),
        [
            "GET /api/buckets/acme/demo/xet-write-token",
            "POST /api/buckets/acme/demo/batch",
            "POST /api/buckets/acme/demo/paths-info",
        ]
    );
    assert_hub_bearer_everywhere(&hub, BEARER);
    let line = batch_line(&captures[1]);
    assert_eq!(line["type"], "addFile");
    assert_eq!(line["path"], FILE_PATH);
    let hash = line["xetHash"].as_str().expect("xetHash is text");
    assert!(is_xet_hash(hash), "{hash}");
    let mtime = line["mtime"].as_u64().expect("mtime is an integer");
    assert!(
        (before..=after).contains(&mtime),
        "a streamed write stamps the time it began: {mtime} not in {before}..={after}"
    );
    assert_eq!(
        line.as_object().unwrap().len(),
        4,
        "type, path, xetHash, mtime and nothing else: {line}"
    );

    let info = &result.info;
    assert_eq!(info.address, bucket_address(FILE_PATH));
    assert_eq!(info.etag.as_deref(), Some(hash));
    assert_eq!(info.etag_strength, EtagStrength::Strong);
    assert_eq!(
        info.size,
        Some(whole.len() as u64),
        "the size is the byte count hf-xet reported at the stream's end, not the size_hint \
         of {wrong_hint}"
    );
    assert_eq!(info.mtime, Some(UNIX_EPOCH + Duration::from_millis(mtime)));
    assert_eq!(metadata(info, "hf.xet-hash"), Some(hash));

    let cas_captures = cas.captures();
    assert_eq!(
        cas_wire(&cas_captures),
        [
            "GET /v1/chunks/default",
            "POST /v1/xorb-grants/default",
            "POST /v1/xorbs/default",
            "POST /v2/shards",
            "GET /v1/reconstructions",
        ],
        "a stream reaches the CAS as bytes do"
    );
    let registered = shard_file_hashes(
        cas_captures[3]
            .body
            .as_deref()
            .expect("the shard body is kept"),
    );
    assert_eq!(
        registered,
        [hash.to_string()],
        "the shard registers one file, whose hash the batch posted and the result reports"
    );
    assert_registered_without_a_sha256(&cas);
    assert_cas_credentials(&cas_captures, CAS_BEARER);

    let buffered = write_bytes(&layer, "data/whole.bin", &whole).await.unwrap();
    assert_eq!(
        buffered.info.etag.as_deref(),
        Some(hash),
        "the stream's chunks, concatenated, are the same file"
    );
}

/// On a tokened bucket `write_stream` is the write, whatever the body: a
/// stream lands through it, and so do bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn write_stream_takes_the_write_path_on_a_tokened_bucket() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(hub_write_routes(&cas, absent()));

    let chunks = vec![payload(33), payload(34)];
    let total: usize = chunks.iter().map(Vec::len).sum();
    let streamed = write_stream(
        &layer,
        "data/stream.bin",
        stream_of(chunks),
        WriteOptions::default(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(streamed.info.size, Some(total as u64));
    let captures = hub.hub_captures();
    assert_eq!(
        streamed.info.etag.as_deref(),
        Some(&*posted_hash(&captures))
    );
    assert_eq!(batch_line(batches(&captures)[0])["path"], "data/stream.bin");

    let bytes = payload(35);
    let buffered = write_stream(
        &layer,
        "data/bytes.bin",
        Body::Bytes(bytes.clone()),
        WriteOptions::default(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(buffered.info.size, Some(bytes.len() as u64));
    let captures = hub.hub_captures();
    let posted = batches(&captures);
    assert_eq!(posted.len(), 2, "each write posts its own batch");
    let line = batch_line(posted[1]);
    assert_eq!(line["type"], "addFile");
    assert_eq!(line["path"], "data/bytes.bin");
    assert_eq!(line["xetHash"].as_str(), buffered.info.etag.as_deref());
    assert_ne!(streamed.info.etag, buffered.info.etag);
}

/// A stream with no bytes lands as an empty bytes write does. A stream that
/// ends at once, a stream of one empty chunk and an empty buffer each report
/// size zero and the all-zero hash, each post one `addFile` line naming it,
/// and each cost the CAS one shard registration and nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_zero_length_stream_lands_as_an_empty_bytes_write_does() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;

    let bodies = [
        ("a stream that ends at once", stream_of(Vec::new())),
        ("a stream of one empty chunk", stream_of(vec![Vec::new()])),
        ("an empty buffer", Body::Bytes(Vec::new())),
    ];
    for (index, (what, body)) in bodies.into_iter().enumerate() {
        hub.script_hub(hub_write_routes(&cas, absent()));
        cas.clear();
        let path = format!("data/empty-{index}.bin");
        let result = write(&layer, &path, body, WriteOptions::default(), None)
            .await
            .unwrap_or_else(|err| panic!("{what}: {err:?}"));

        assert_eq!(result.info.size, Some(0), "{what}");
        assert_eq!(result.info.etag.as_deref(), Some(EMPTY_XET_HASH), "{what}");
        let captures = hub.hub_captures();
        assert_eq!(posted_hash(&captures), EMPTY_XET_HASH, "{what}");
        let line = batch_line(batches(&captures)[0]);
        assert_eq!(line["type"], "addFile", "{what}");
        assert_eq!(line["path"], path.as_str(), "{what}");
        assert_eq!(
            cas_wire(&cas.captures()),
            ["POST /v2/shards", "GET /v1/reconstructions"],
            "{what}: no probe and no xorb, one shard, then the served check"
        );
    }
}

/// Nothing of a streamed write reaches the bucket before the CAS commit has
/// begun. When the held shard registration arrives at the CAS, the stream
/// has been pulled to its end, so hf-xet has already reported the file's
/// hash, yet the Hub has seen the write-token `GET` and nothing else: the
/// batch is not posted on the stream's end. The write is still pending
/// then, and once the registration is answered the batch and the read-back
/// follow.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_streamed_write_posts_no_batch_until_the_shard_registration_is_answered() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let hold = cas.hold_shard_registration();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(hub_write_routes(&cas, absent()));
    let pulls = Arc::new(AtomicUsize::new(0));

    let pending = tokio::spawn({
        let layer = layer.clone();
        let body = counting_stream(vec![payload(36), payload(37), payload(38)], pulls.clone());
        async move { write(&layer, FILE_PATH, body, WriteOptions::default(), None).await }
    });

    hold.wait_requested().await;
    assert_eq!(
        pulls.load(Ordering::SeqCst),
        4,
        "three chunks and the stream's end: the stream is finished and its hash is known"
    );
    assert_eq!(
        wire(&hub.hub_captures()),
        ["GET /api/buckets/acme/demo/xet-write-token"],
        "the Hub has seen the token fetch and nothing else"
    );
    assert!(
        !pending.is_finished(),
        "the write has not returned while the commit is unanswered"
    );

    hold.release();
    let result = tokio::time::timeout(Duration::from_secs(60), pending)
        .await
        .expect("the write lands once the commit is answered")
        .unwrap()
        .unwrap();

    let captures = hub.hub_captures();
    assert_eq!(
        wire(&captures),
        [
            "GET /api/buckets/acme/demo/xet-write-token",
            "POST /api/buckets/acme/demo/batch",
            "POST /api/buckets/acme/demo/paths-info",
        ]
    );
    assert_eq!(result.info.etag.as_deref(), Some(&*posted_hash(&captures)));
    assert_eq!(
        pulls.load(Ordering::SeqCst),
        4,
        "the stream is not pulled again"
    );
}

/// A stream is pulled off the runtime's worker. On a runtime with one
/// worker, the shape of the plugin's own, the source here produces each
/// chunk by asking a task on that same runtime and blocking until it
/// answers, as a stream read back through this plugin does. Pulled on the
/// worker, the pull would block the only thread that can run the answering
/// task and the write would never return; the test thread waits on its own
/// clock, since a blocked worker stops the runtime's timer too.
#[test]
fn a_stream_whose_source_needs_the_runtime_is_still_pulled() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a one-worker runtime builds");
    let chunks = vec![payload(39), payload(40), payload(41)];
    let total: usize = chunks.iter().map(Vec::len).sum();
    let (done, outcome) = std::sync::mpsc::channel();
    runtime.spawn(async move {
        let hub = MockHub::start();
        let cas = MockCas::start();
        let layer = bucket_layer(&hub, Some(TOKEN)).await;
        hub.script_hub(hub_write_routes(&cas, absent()));

        let (ask, mut asked) = tokio::sync::mpsc::unbounded_channel::<()>();
        let (answer, answers) = std::sync::mpsc::channel::<Option<Vec<u8>>>();
        tokio::spawn(async move {
            let mut chunks = chunks.into_iter();
            while asked.recv().await.is_some() {
                if answer.send(chunks.next()).is_err() {
                    break;
                }
            }
        });
        let body = Body::Stream(BodyStream::from_iter(std::iter::from_fn(move || {
            ask.send(()).ok()?;
            answers.recv().ok().flatten().map(Ok)
        })));

        let result = write(&layer, FILE_PATH, body, WriteOptions::default(), None).await;
        let posted = batches(&hub.hub_captures()).len();
        let _ = done.send((result, posted));
    });

    let Ok((result, posted)) = outcome.recv_timeout(Duration::from_secs(60)) else {
        // Dropping a runtime whose worker is blocked waits for that worker.
        std::mem::forget(runtime);
        panic!("the stream was pulled on the runtime's worker");
    };
    let result = result.expect("the write lands");
    assert_eq!(result.info.size, Some(total as u64));
    assert_eq!(posted, 1, "one batch for the write");
}

/// An error the stream yields is the write's error, as the stream gave it:
/// the same code, message, next action and context, in a class hf-xet's own
/// failures map to and in one they never do. Nothing is registered at the
/// CAS and nothing is posted, and the cached write token stays: a source
/// failing says nothing about the store, so the next write fetches none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_error_is_returned_unchanged_and_posts_nothing() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(hub_write_routes(&cas, absent()));

    let codes = [
        ErrorCode::Transient,
        ErrorCode::Internal,
        ErrorCode::PreconditionFailed,
    ];
    for (seed, code) in (42u8..).zip(codes) {
        let source_error = Error::new(code, "REST request body read error: boom")
            .with_next_action("retry the upload")
            .with_context(ErrorContext::Identity {
                new_etag: Some("source-etag".into()),
            });
        let body = Body::Stream(BodyStream::from_iter(
            vec![Ok(payload(seed)), Err(source_error.clone())].into_iter(),
        ));

        let err = write(&layer, FILE_PATH, body, WriteOptions::default(), None)
            .await
            .unwrap_err();

        assert_eq!(err.code(), code, "{err:?}");
        assert_eq!(err.message(), "REST request body read error: boom");
        assert_eq!(err.next_action(), Some("retry the upload"), "{code:?}");
        assert_eq!(
            err.context(),
            Some(&ErrorContext::Identity {
                new_etag: Some("source-etag".into()),
            }),
            "{code:?}"
        );
        assert_eq!(err, source_error, "{code:?}: the source's own value");
    }
    let captures = hub.hub_captures();
    assert!(batches(&captures).is_empty(), "{:?}", wire(&captures));
    assert!(
        !shard_registered(&cas.captures()),
        "nothing of a failed stream is registered: {:?}",
        cas_wire(&cas.captures())
    );

    write_bytes(&layer, FILE_PATH, &payload(45)).await.unwrap();
    let captures = hub.hub_captures();
    assert_eq!(
        token_gets(&captures).len(),
        1,
        "a source error never drops the cached token: {:?}",
        wire(&captures)
    );
    assert_eq!(batches(&captures).len(), 1);
}

/// A stream that dies without reporting its end is not taken for a stream
/// that ended. The source here panics on its second pull, so the puller
/// goes without an end marker: the write is `Internal` with the fixed
/// sentence, the chunk already fed is neither registered nor posted, and
/// the cached token stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_that_dies_without_an_end_is_internal_and_posts_nothing() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(hub_write_routes(&cas, absent()));
    let mut pull = 0;
    let body = Body::Stream(BodyStream::from_iter(std::iter::from_fn(
        move || -> Option<Result<Vec<u8>>> {
            pull += 1;
            if pull == 1 {
                Some(Ok(payload(46)))
            } else {
                panic!("the source died on pull {pull}")
            }
        },
    )));

    let err = write(&layer, FILE_PATH, body, WriteOptions::default(), None)
        .await
        .unwrap_err();

    assert_eq!(err.code(), ErrorCode::Internal, "{err:?}");
    assert_eq!(
        err.message(),
        "the write's stream ended without its end marker"
    );
    let captures = hub.hub_captures();
    assert!(batches(&captures).is_empty(), "{:?}", wire(&captures));
    assert!(
        !shard_registered(&cas.captures()),
        "a truncated stream is not committed: {:?}",
        cas_wire(&cas.captures())
    );

    write_bytes(&layer, FILE_PATH, &payload(47)).await.unwrap();
    assert_eq!(
        token_gets(&hub.hub_captures()).len(),
        1,
        "a source that died never drops the cached token"
    );
}

/// A cancel that fires while the stream is being fed ends the write
/// `Cancelled`, naming the streamed upload: the stream is not drained,
/// nothing is registered at the CAS, nothing is posted, and the cached token
/// stays. The source cancels the write itself while producing its second
/// chunk, so the cancel lands mid-stream on every run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_streamed_write_cancelled_mid_stream_posts_nothing() {
    const CHUNKS: u8 = 64;
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(hub_write_routes(&cas, absent()));
    let cancel = CancellationToken::new();
    let pulls = Arc::new(AtomicUsize::new(0));
    let body = {
        let cancel = cancel.clone();
        let pulls = pulls.clone();
        Body::Stream(BodyStream::from_iter((0..CHUNKS).map(move |index| {
            pulls.fetch_add(1, Ordering::SeqCst);
            if index == 1 {
                cancel.cancel();
            }
            Ok(payload(64 + index))
        })))
    };

    let err = write(
        &layer,
        FILE_PATH,
        body,
        WriteOptions::default(),
        Some(cancel),
    )
    .await
    .unwrap_err();

    assert_eq!(err.code(), ErrorCode::Cancelled, "{err:?}");
    assert_eq!(err.message(), "cancelled during the streamed upload");
    let pulled = pulls.load(Ordering::SeqCst);
    assert!(
        pulled < usize::from(CHUNKS),
        "the stream was not drained after the cancel: {pulled} pulls"
    );
    let captures = hub.hub_captures();
    assert!(batches(&captures).is_empty(), "{:?}", wire(&captures));
    assert!(
        !shard_registered(&cas.captures()),
        "a cancelled stream is not committed: {:?}",
        cas_wire(&cas.captures())
    );

    write_bytes(&layer, FILE_PATH, &payload(48)).await.unwrap();
    assert_eq!(
        token_gets(&hub.hub_captures()).len(),
        1,
        "a cancel never drops the cached token"
    );
}

/// A store that refuses a streamed upload costs the connection its cached
/// token, as it does for bytes. A stream this small meets the refusal at
/// the commit: the write is `Transient` with the fixed sentence and posts
/// no batch, and the next write fetches a fresh token and lands under it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_that_refuses_a_streamed_upload_drops_the_cached_token() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    cas.refuse_bearer("cas-first");
    hub.script_hub(vec![
        Route::sequence(
            "GET",
            BUCKET_WRITE_TOKEN,
            vec![
                json_response(
                    200,
                    &write_token_json(cas.url(), far_future_exp(), "cas-first"),
                ),
                json_response(
                    200,
                    &write_token_json(cas.url(), far_future_exp(), "cas-second"),
                ),
            ],
        ),
        batch_accepted_route(),
        absent(),
    ]);

    let err = write(
        &layer,
        "data/one.bin",
        stream_of(vec![payload(49), payload(50), payload(51)]),
        WriteOptions::default(),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Transient, "{err:?}");
    assert_eq!(
        err.message(),
        "the Xet storage upload failed on the network or at the storage service"
    );
    assert!(
        !err.message().contains("cas-first") && !err.message().contains(cas.url()),
        "{}",
        err.message()
    );
    let captures = hub.hub_captures();
    assert!(batches(&captures).is_empty(), "{:?}", wire(&captures));
    assert_eq!(token_gets(&captures).len(), 1);
    assert!(
        !shard_registered(&cas.captures()),
        "nothing is registered under a refused token: {:?}",
        cas_wire(&cas.captures())
    );

    write_bytes(&layer, "data/two.bin", &payload(52))
        .await
        .unwrap();
    let captures = hub.hub_captures();
    assert_eq!(
        token_gets(&captures).len(),
        2,
        "the refused token is not handed out again: {:?}",
        wire(&captures)
    );
    assert_eq!(batches(&captures).len(), 1);
    assert_hub_bearer_everywhere(&hub, BEARER);
}

// === The write token ===

/// One connection fetches its write token once: two writes of different
/// bytes share the token (far from its expiry) and each uploads its own
/// xorb and posts its own batch line.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_write_token_is_fetched_once_across_writes_on_one_connection() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(hub_write_routes(&cas, absent()));

    let first = write_bytes(&layer, "data/one.bin", &payload(5))
        .await
        .unwrap();
    let second = write_bytes(&layer, "data/two.bin", &payload(6))
        .await
        .unwrap();

    let captures = hub.hub_captures();
    assert_eq!(
        wire(&captures),
        [
            "GET /api/buckets/acme/demo/xet-write-token",
            "POST /api/buckets/acme/demo/batch",
            "POST /api/buckets/acme/demo/paths-info",
            "POST /api/buckets/acme/demo/batch",
            "POST /api/buckets/acme/demo/paths-info",
        ],
        "one token GET serves both writes"
    );
    let posted = batches(&captures);
    let hashes: Vec<serde_json::Value> = posted
        .iter()
        .map(|batch| batch_line(batch)["xetHash"].clone())
        .collect();
    assert_ne!(hashes[0], hashes[1], "different bytes, different hashes");
    assert_eq!(first.info.etag.as_deref(), hashes[0].as_str());
    assert_eq!(second.info.etag.as_deref(), hashes[1].as_str());
    let xorbs: Vec<String> = cas
        .captures()
        .iter()
        .filter(|capture| capture.is("POST", "/v1/xorbs/default/"))
        .map(|capture| capture.path.clone())
        .collect();
    assert_eq!(xorbs.len(), 2, "two payloads, two xorbs");
    assert_ne!(xorbs[0], xorbs[1]);
    assert_hub_bearer_everywhere(&hub, BEARER);
}

/// A cached token within sixty seconds of its expiry is not handed to the
/// next write: the Hub is asked again, and the second write's CAS requests
/// carry the fresh token. The first token is still far enough from expiry
/// for hf-xet's own refresher (thirty seconds) to stay quiet, so the two
/// GETs are the plugin's alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_within_the_refresh_margin_is_fetched_again_before_the_next_write() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        Route::sequence(
            "GET",
            BUCKET_WRITE_TOKEN,
            vec![
                json_response(
                    200,
                    &write_token_json(cas.url(), now_secs() + 50, "cas-first"),
                ),
                json_response(
                    200,
                    &write_token_json(cas.url(), far_future_exp(), "cas-second"),
                ),
            ],
        ),
        batch_accepted_route(),
        absent(),
    ]);

    write_bytes(&layer, "data/one.bin", &payload(7))
        .await
        .unwrap();
    let first_cas = cas.captures();
    assert_cas_credentials(&first_cas, "Bearer cas-first");
    cas.clear();

    write_bytes(&layer, "data/two.bin", &payload(8))
        .await
        .unwrap();
    assert_cas_credentials(&cas.captures(), "Bearer cas-second");

    let captures = hub.hub_captures();
    assert_eq!(
        token_gets(&captures).len(),
        2,
        "a token at the margin is fetched again, and only by the plugin: {:?}",
        wire(&captures)
    );
    assert_eq!(batches(&captures).len(), 2);
}

/// A token the Hub mints within hf-xet's own refresh margin (thirty
/// seconds) is refreshed by hf-xet itself before its first CAS request: the
/// refresh `GET` lands on the Hub's token route carrying the Hub bearer,
/// like the plugin's own, and every CAS request of hf-xet then carries the
/// refreshed CAS token, never the first one and never the Hub bearer. The
/// served check is the plugin's request: it carries the token the write
/// holds, which has not expired, and costs no third token `GET`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hf_xet_refreshes_a_near_expiry_token_on_the_hub_with_the_hub_bearer() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        Route::sequence(
            "GET",
            BUCKET_WRITE_TOKEN,
            vec![
                json_response(
                    200,
                    &write_token_json(cas.url(), now_secs() + 20, "cas-first"),
                ),
                json_response(
                    200,
                    &write_token_json(cas.url(), far_future_exp(), "cas-second"),
                ),
            ],
        ),
        batch_accepted_route(),
        absent(),
    ]);

    write_bytes(&layer, FILE_PATH, &payload(29)).await.unwrap();

    let captures = hub.hub_captures();
    let gets = token_gets(&captures);
    assert_eq!(
        gets.len(),
        2,
        "the plugin's token GET and hf-xet's refresh: {:?}",
        wire(&captures)
    );
    for get in &gets {
        assert_eq!(
            get.header("authorization"),
            Some(BEARER),
            "every token GET carries the Hub bearer"
        );
    }
    assert_eq!(batches(&captures).len(), 1);
    assert_hub_bearer_everywhere(&hub, BEARER);
    let (checks, uploads): (Vec<CasCapture>, Vec<CasCapture>) = cas
        .captures()
        .into_iter()
        .partition(|capture| capture.is("GET", RECONSTRUCTION_PREFIX));
    assert_cas_credentials(&uploads, "Bearer cas-second");
    assert!(
        uploads
            .iter()
            .all(|capture| capture.header("authorization") != Some("Bearer cas-first")),
        "the near-expiry token never reaches the CAS from hf-xet"
    );
    assert_eq!(checks.len(), 1, "one served check");
    assert_eq!(
        checks[0].header("authorization"),
        Some("Bearer cas-first"),
        "the check asks with the unexpired token the write holds"
    );
}

/// Rotating the connection's bearer invalidates the cached token: the next
/// write fetches a new one with the new bearer, and its CAS requests carry
/// the token the new bearer minted. Every Hub request after the rotation
/// carries the new bearer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rotated_bearer_invalidates_the_cached_token() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let (layer, connection) = bucket_connection(&hub, Some("hf_A"), Vec::new()).await;
    hub.script_hub(vec![
        Route::sequence(
            "GET",
            BUCKET_WRITE_TOKEN,
            vec![
                json_response(
                    200,
                    &write_token_json(cas.url(), far_future_exp(), "cas-under-a"),
                ),
                json_response(
                    200,
                    &write_token_json(cas.url(), far_future_exp(), "cas-under-b"),
                ),
            ],
        ),
        batch_accepted_route(),
        absent(),
    ]);

    write_bytes(&layer, "data/one.bin", &payload(9))
        .await
        .unwrap();
    assert_cas_credentials(&cas.captures(), "Bearer cas-under-a");
    cas.clear();

    layer
        .update_connection_credentials(
            Request::new(UpdateConnectionCredentialsRequest {
                key: ConnectionKey {
                    target: "huggingface".into(),
                    id: connection.id.clone(),
                },
                credentials: token_bundle("hf_B"),
            }),
            None,
        )
        .await
        .unwrap();

    write_bytes(&layer, "data/two.bin", &payload(10))
        .await
        .unwrap();
    assert_cas_credentials(&cas.captures(), "Bearer cas-under-b");

    let captures = hub.hub_captures();
    assert_eq!(
        wire(&captures),
        [
            "GET /api/buckets/acme/demo/xet-write-token",
            "POST /api/buckets/acme/demo/batch",
            "POST /api/buckets/acme/demo/paths-info",
            "GET /api/whoami-v2",
            "GET /api/buckets/acme/demo/xet-write-token",
            "POST /api/buckets/acme/demo/batch",
            "POST /api/buckets/acme/demo/paths-info",
        ],
        "the rotation verifies, then the next write fetches a token again"
    );
    for capture in &captures[..3] {
        assert_eq!(
            capture.header("authorization"),
            Some("Bearer hf_A"),
            "{}",
            capture.path
        );
    }
    for capture in &captures[3..] {
        assert_eq!(
            capture.header("authorization"),
            Some("Bearer hf_B"),
            "{}",
            capture.path
        );
    }
}

/// A write token the store refuses is not handed to the next write: the
/// refused upload answers `Transient` with the fixed sentence and posts no
/// batch, the token is dropped from the connection's cache, and the next
/// write fetches a fresh one and lands under it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_the_store_refuses_is_dropped_so_the_next_write_fetches_a_fresh_one() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    cas.refuse_bearer("cas-first");
    hub.script_hub(vec![
        Route::sequence(
            "GET",
            BUCKET_WRITE_TOKEN,
            vec![
                json_response(
                    200,
                    &write_token_json(cas.url(), far_future_exp(), "cas-first"),
                ),
                json_response(
                    200,
                    &write_token_json(cas.url(), far_future_exp(), "cas-second"),
                ),
            ],
        ),
        batch_accepted_route(),
        absent(),
    ]);

    let err = write_bytes(&layer, "data/one.bin", &payload(17))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Transient, "{err:?}");
    assert_eq!(
        err.message(),
        "the Xet storage upload failed on the network or at the storage service"
    );
    assert!(
        !err.message().contains("cas-first") && !err.message().contains(cas.url()),
        "{}",
        err.message()
    );
    let refused = cas.captures();
    assert!(!refused.is_empty(), "the store was asked and refused");
    for capture in &refused {
        assert_eq!(
            capture.header("authorization"),
            Some("Bearer cas-first"),
            "{} {}",
            capture.method,
            capture.path
        );
        assert_eq!(capture.status, 401, "{} {}", capture.method, capture.path);
        assert!(
            !capture.is("POST", "/v1/xorbs/") && !capture.path.ends_with("/shards"),
            "nothing is uploaded or registered under a refused token: {:?}",
            cas_wire(&refused)
        );
    }
    let captures = hub.hub_captures();
    assert!(batches(&captures).is_empty(), "{:?}", wire(&captures));
    assert_eq!(token_gets(&captures).len(), 1);
    cas.clear();

    write_bytes(&layer, "data/two.bin", &payload(18))
        .await
        .unwrap();
    assert_cas_credentials(&cas.captures(), "Bearer cas-second");
    let captures = hub.hub_captures();
    assert_eq!(
        token_gets(&captures).len(),
        2,
        "the refused token is not handed out again: {:?}",
        wire(&captures)
    );
    assert_eq!(batches(&captures).len(), 1);
    assert_hub_bearer_everywhere(&hub, BEARER);
}

/// Two writes that need a token at once share one fetch: with the token
/// answer held, the second write waits on the first's fetch instead of
/// sending its own, and one release lets both land. Exactly one token GET
/// reaches the Hub.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_writes_share_one_token_fetch() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let gate = ResponseGate::new();
    hub.script_hub(vec![
        Route::held(
            "GET",
            BUCKET_WRITE_TOKEN,
            json_response(
                200,
                &write_token_json(cas.url(), far_future_exp(), CAS_TOKEN),
            ),
            &gate,
        ),
        batch_accepted_route(),
        absent(),
    ]);

    let first = tokio::spawn({
        let layer = layer.clone();
        async move { write_bytes(&layer, "data/one.bin", &payload(11)).await }
    });
    let second = tokio::spawn({
        let layer = layer.clone();
        async move { write_bytes(&layer, "data/two.bin", &payload(12)).await }
    });
    // One write is in its held fetch; let the other reach the cache and wait there.
    let arrived = gate.clone();
    tokio::task::spawn_blocking(move || arrived.wait_requested())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        token_gets(&hub.hub_captures()).len(),
        1,
        "the second write waits on the first's fetch rather than fetching: {:?}",
        wire(&hub.hub_captures())
    );
    assert!(
        !first.is_finished() && !second.is_finished(),
        "both writes wait on the held token"
    );

    gate.release();
    let (first, second) = tokio::time::timeout(Duration::from_secs(60), async {
        (first.await.unwrap(), second.await.unwrap())
    })
    .await
    .expect("both writes land after the one release");
    let first = first.unwrap();
    let second = second.unwrap();
    assert_ne!(first.info.etag, second.info.etag);

    let captures = hub.hub_captures();
    assert_eq!(token_gets(&captures).len(), 1, "{:?}", wire(&captures));
    assert_eq!(batches(&captures).len(), 2);
    assert_eq!(paths_info_posts(&captures), 2);
    assert_hub_bearer_everywhere(&hub, BEARER);
    assert_cas_credentials(&cas.captures(), CAS_BEARER);
}

/// A `casUrl` the plugin does not send to (`http` off loopback, a scheme
/// that is not HTTP, a host that is not loopback over `http`) is refused
/// `PermissionDenied` after the token GET and before any CAS request or
/// batch; the refusal names the rule, never the URL, and nothing is cached,
/// so the next write asks the Hub again.
#[tokio::test]
async fn a_cas_endpoint_off_https_or_loopback_is_refused_before_any_cas_request() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let refused = [
        "http://169.254.169.254",
        "file:///tmp/cas",
        "http://cas.example",
    ];
    hub.script_hub(vec![
        Route::sequence(
            "GET",
            BUCKET_WRITE_TOKEN,
            refused
                .iter()
                .map(|url| json_response(200, &write_token_json(url, far_future_exp(), CAS_TOKEN)))
                .collect(),
        ),
        batch_accepted_route(),
        absent(),
    ]);

    for (index, url) in refused.iter().enumerate() {
        let err = write_bytes(&layer, FILE_PATH, &payload(13))
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::PermissionDenied, "{url}: {err}");
        assert!(
            !err.message().contains("169.254")
                && !err.message().contains("file:")
                && !err.message().contains("cas.example"),
            "{url}: the refusal names no URL: {}",
            err.message()
        );
        assert_eq!(
            token_gets(&hub.hub_captures()).len(),
            index + 1,
            "{url}: nothing is cached by a refusal"
        );
    }
    assert_eq!(cas.hits(), 0, "a refused endpoint is never sent a byte");
    assert_eq!(
        batches(&hub.hub_captures()).len(),
        0,
        "no batch without an upload"
    );
    assert_eq!(hub.hub_hits(), refused.len());
}

// === Refusals before any request ===

/// The Hub's batch endpoint judges no precondition, so `IfDestExists::Fail`,
/// `MatchEtag` and a delete's `if_match` are `Unsupported` before any
/// request, on the Hub or the CAS. Each message says what the bucket does
/// not take and nothing about any other route to it.
#[tokio::test]
async fn write_and_delete_preconditions_are_refused_before_any_request() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(hub_write_routes(&cas, absent()));

    for options in [
        with_if_dest(IfDestExists::Fail),
        with_if_dest(IfDestExists::MatchEtag("abc".into())),
    ] {
        let err = write(&layer, FILE_PATH, Body::Bytes(payload(14)), options, None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unsupported, "{err}");
        assert_eq!(
            err.message(),
            "Hugging Face Storage Buckets take no write precondition"
        );
    }
    let err = delete(
        &layer,
        FILE_PATH,
        DeleteOptions {
            if_match: Some("abc".into()),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Unsupported, "{err}");
    assert_eq!(
        err.message(),
        "Hugging Face Storage Buckets take no delete precondition"
    );
    assert_eq!(hub.hub_hits(), 0, "the refusals precede any request");
    assert_eq!(cas.hits(), 0);
}

/// Non-empty `user_metadata` is `Unsupported` before any request: the Hub
/// stores none per object. An empty map asks for nothing and the write
/// lands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_metadata_is_refused_before_any_request() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(hub_write_routes(&cas, absent()));

    let mut metadata = UserMetadata::new();
    metadata.insert("owner".into(), "tester".into());
    let err = write(
        &layer,
        FILE_PATH,
        Body::Bytes(payload(15)),
        WriteOptions {
            user_metadata: Some(metadata),
            ..WriteOptions::default()
        },
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Unsupported);
    assert!(err.message().contains("metadata"), "{}", err.message());
    assert_eq!(hub.hub_hits(), 0);
    assert_eq!(cas.hits(), 0);

    write(
        &layer,
        FILE_PATH,
        Body::Bytes(payload(15)),
        WriteOptions {
            user_metadata: Some(UserMetadata::new()),
            ..WriteOptions::default()
        },
        None,
    )
    .await
    .expect("an empty map asks for nothing");
    assert_eq!(batches(&hub.hub_captures()).len(), 1);
}

/// A write that cannot start never pulls its stream. Through `write` and
/// through `write_stream`, a precondition, user metadata, a directory
/// address and a token cancelled beforehand are each refused before any
/// request, and a write token the Hub refuses fails the write after that
/// one request; in every case the stream is dropped without a single pull
/// and nothing reaches the CAS.
#[tokio::test]
async fn a_stream_is_not_pulled_when_the_write_cannot_start() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(hub_write_routes(&cas, absent()));

    let mut metadata = UserMetadata::new();
    metadata.insert("owner".into(), "tester".into());
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let refusals = [
        (
            "if_dest = Fail",
            FILE_PATH,
            with_if_dest(IfDestExists::Fail),
            None,
            ErrorCode::Unsupported,
        ),
        (
            "if_dest = MatchEtag",
            FILE_PATH,
            with_if_dest(IfDestExists::MatchEtag("abc".into())),
            None,
            ErrorCode::Unsupported,
        ),
        (
            "user metadata",
            FILE_PATH,
            WriteOptions {
                user_metadata: Some(metadata),
                ..WriteOptions::default()
            },
            None,
            ErrorCode::Unsupported,
        ),
        (
            "a directory address",
            "data/dir/",
            WriteOptions::default(),
            None,
            ErrorCode::InvalidArgument,
        ),
        (
            "a token cancelled beforehand",
            FILE_PATH,
            WriteOptions::default(),
            Some(cancelled),
            ErrorCode::Cancelled,
        ),
    ];
    for through_write_stream in [false, true] {
        for (what, path, options, cancel, code) in refusals.clone() {
            let (body, watch) = watched_stream();
            let outcome = if through_write_stream {
                write_stream(&layer, path, body, options, cancel).await
            } else {
                write(&layer, path, body, options, cancel).await
            };
            let err = outcome.unwrap_err();
            watch.assert_dropped_unpulled().await;
            assert_eq!(
                err.code(),
                code,
                "{what}, write_stream = {through_write_stream}: {err:?}"
            );
        }
    }
    assert_eq!(hub.hub_hits(), 0, "the refusals precede any request");
    assert_eq!(cas.hits(), 0);

    // The write that gets furthest without starting: the token fetch is refused.
    hub.script_hub(vec![
        route_status("GET", BUCKET_WRITE_TOKEN, 403),
        batch_accepted_route(),
        absent(),
    ]);
    for (hits, through_write_stream) in [(1, false), (2, true)] {
        let (body, watch) = watched_stream();
        let outcome = if through_write_stream {
            write_stream(&layer, FILE_PATH, body, WriteOptions::default(), None).await
        } else {
            write(&layer, FILE_PATH, body, WriteOptions::default(), None).await
        };
        let err = outcome.unwrap_err();
        watch.assert_dropped_unpulled().await;
        assert_eq!(
            err.code(),
            ErrorCode::PermissionDenied,
            "write_stream = {through_write_stream}: {err:?}"
        );
        let captures = hub.hub_captures();
        assert_eq!(
            wire(&captures),
            vec!["GET /api/buckets/acme/demo/xet-write-token"; hits],
            "the refused token fetch is the write's one request"
        );
    }
    assert_eq!(
        cas.hits(),
        0,
        "a write without a token never reaches the CAS"
    );
}

/// `write_stream`, `copy` and `rename` on `layer`, each with a well-formed
/// request and then with requests a connection that serves the slot refuses
/// for their shape: a destination that names a directory, a destination
/// pinned to a revision, and one object at both ends. Answers the verb, the
/// request's shape and the refusal of each; a call that succeeds panics. A
/// stream handed to `write_stream` is asserted dropped without a pull.
async fn bucket_only_slot_refusals(
    layer: &LayerHandle,
) -> Vec<(&'static str, &'static str, Error)> {
    let source = || bucket_address(FILE_PATH);
    let shapes: [(&'static str, Url); 3] = [
        ("a well-formed request", bucket_address("data/b.bin")),
        ("a directory destination", bucket_address("data/dir/")),
        (
            "a pinned destination",
            bucket_address("data/b.bin?revision=main"),
        ),
    ];
    let mut refusals = Vec::new();
    for (shape, destination) in &shapes {
        let (body, watch) = watched_stream();
        let err = layer
            .write_stream(
                Request::new(WriteRequest {
                    address: destination.clone(),
                    body,
                    options: WriteOptions::default(),
                }),
                None,
            )
            .await
            .expect_err("write_stream is refused");
        watch.assert_dropped_unpulled().await;
        refusals.push(("write", *shape, err));
    }
    let pairs = shapes
        .iter()
        .map(|(shape, destination)| (*shape, destination.clone()))
        .chain([("one object at both ends", source())]);
    for (shape, destination) in pairs {
        let err = layer
            .copy(
                Request::new(CopyRequest {
                    source: source(),
                    destination: destination.clone(),
                    options: CopyOptions::default(),
                }),
                None,
            )
            .await
            .expect_err("copy is refused");
        refusals.push(("copy", shape, err));
        let err = layer
            .rename(
                Request::new(RenameRequest {
                    source: source(),
                    destination,
                    options: RenameOptions::default(),
                }),
                None,
            )
            .await
            .expect_err("rename is refused");
        refusals.push(("rename", shape, err));
    }
    refusals
}

/// A bucket connection added without a token refuses `write` and `delete`
/// in the layer with the missing-token guidance, whose next action asks for
/// a write-scoped token on the bucket, and one configured `read_only`
/// refuses them in the backend with the next action that lifts the flag;
/// both keep the list-only set, neither sends a request, and a streamed
/// body handed to either is dropped without a pull. `write_stream`, `copy`
/// and `rename`, which neither connection advertises, answer `Unsupported`
/// the same way whatever the request: a request the slot would otherwise
/// refuse for its shape is still told the connection does not serve it.
#[tokio::test]
async fn anonymous_and_read_only_bucket_connections_refuse_mutations_before_any_request() {
    let hub = MockHub::start();

    let anonymous = bucket_layer(&hub, None).await;
    hub.script_hub(Vec::new());
    assert_eq!(root_capabilities(&anonymous).await, bucket_capabilities());
    let (body, watch) = watched_stream();
    let err = write(&anonymous, FILE_PATH, body, WriteOptions::default(), None)
        .await
        .unwrap_err();
    watch.assert_dropped_unpulled().await;
    assert_eq!(err.code(), ErrorCode::Unsupported);
    assert_eq!(
        err.message(),
        "this huggingface connection was added without a token, so it cannot write"
    );
    assert_eq!(
        err.next_action(),
        Some("add the connection with a write-scoped token to modify the Storage Bucket")
    );
    let err = delete(&anonymous, FILE_PATH, DeleteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Unsupported);
    assert_eq!(
        err.message(),
        "this huggingface connection was added without a token, so it cannot delete"
    );
    assert_eq!(
        err.next_action(),
        Some("add the connection with a write-scoped token to modify the Storage Bucket")
    );
    for (verb, shape, err) in bucket_only_slot_refusals(&anonymous).await {
        assert_eq!(
            err.code(),
            ErrorCode::Unsupported,
            "{verb}, {shape}: {err:?}"
        );
        assert_eq!(
            err.message(),
            format!("this huggingface connection was added without a token, so it cannot {verb}"),
            "{verb}, {shape}"
        );
        assert_eq!(
            err.next_action(),
            Some("add the connection with a write-scoped token to modify the Storage Bucket"),
            "{verb}, {shape}"
        );
    }
    assert_eq!(
        hub.hub_hits(),
        0,
        "an anonymous refusal precedes any request"
    );

    for value in [ConfigValue::Bool(true), ConfigValue::String("true".into())] {
        let read_only =
            bucket_layer_with(&hub, Some(TOKEN), vec![("read_only", value.clone())]).await;
        hub.script_hub(Vec::new());
        assert_eq!(
            root_capabilities(&read_only).await,
            with_watch(bucket_capabilities()),
            "{value:?}: read_only keeps the list and watch set"
        );
        let (body, watch) = watched_stream();
        let err = write(&read_only, FILE_PATH, body, WriteOptions::default(), None)
            .await
            .unwrap_err();
        watch.assert_dropped_unpulled().await;
        assert_eq!(err.code(), ErrorCode::Unsupported, "{value:?}");
        assert!(err.message().contains("read_only"), "{}", err.message());
        assert!(
            err.next_action()
                .is_some_and(|action| action.contains("read_only")),
            "{value:?}: the next action lifts the flag: {:?}",
            err.next_action()
        );
        let err = delete(&read_only, FILE_PATH, DeleteOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unsupported, "{value:?}");
        for (verb, shape, err) in bucket_only_slot_refusals(&read_only).await {
            assert_eq!(
                err.code(),
                ErrorCode::Unsupported,
                "{value:?}: {verb}, {shape}: {err:?}"
            );
            assert!(
                err.message().contains("read_only"),
                "{value:?}: {verb}, {shape}: {}",
                err.message()
            );
            assert!(
                err.next_action()
                    .is_some_and(|action| action.contains("read_only")),
                "{value:?}: {verb}, {shape}: the next action lifts the flag: {:?}",
                err.next_action()
            );
        }
        assert_eq!(
            hub.hub_hits(),
            0,
            "{value:?}: a read_only refusal precedes any request"
        );
    }
}

/// A write cancelled before it starts sends nothing: no token GET, no CAS
/// request, no batch.
#[tokio::test]
async fn a_cancelled_write_sends_nothing() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(hub_write_routes(&cas, absent()));
    let cancel = CancellationToken::new();
    cancel.cancel();

    let err = write(
        &layer,
        FILE_PATH,
        Body::Bytes(payload(16)),
        WriteOptions::default(),
        Some(cancel),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Cancelled, "{err}");
    assert_eq!(hub.hub_hits(), 0);
    assert_eq!(cas.hits(), 0);
}

// === The delete ===

/// A delete of a path paths-info does not show and the prefix probe finds
/// nothing under is an idempotent success: one paths-info POST and one
/// bounded tree GET with the bearer, no batch, nothing to the CAS.
#[tokio::test]
async fn a_delete_of_a_missing_path_succeeds_after_the_prefix_probe_without_a_batch() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![batch_accepted_route(), absent(), probe(json!([]))]);

    delete(&layer, FILE_PATH, DeleteOptions::default())
        .await
        .unwrap();

    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        2,
        "paths-info, then one probe: {:?}",
        wire(&captures)
    );
    assert_eq!(captures[0].method, "POST");
    assert_eq!(captures[0].path, BUCKET_PATHS_INFO);
    assert_eq!(json_body(&captures[0]), json!({ "paths": [FILE_PATH] }));
    assert_prefix_probe(&captures[1], FILE_PATH);
    assert!(batches(&captures).is_empty());
    assert_hub_bearer_everywhere(&hub, BEARER);
    assert_eq!(cas.hits(), 0, "a delete never touches the CAS");
}

/// A delete of a file paths-info shows posts one `deleteFile` batch line
/// for the path, as NDJSON with the bearer.
#[tokio::test]
async fn a_delete_of_a_present_file_posts_one_delete_file_line() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        batch_accepted_route(),
        present(FILE_PATH, 11, &"f".repeat(64)),
    ]);

    delete(&layer, FILE_PATH, DeleteOptions::default())
        .await
        .unwrap();

    let captures = hub.hub_captures();
    assert_eq!(
        wire(&captures),
        [
            "POST /api/buckets/acme/demo/paths-info",
            "POST /api/buckets/acme/demo/batch",
        ]
    );
    assert_eq!(json_body(&captures[0]), json!({ "paths": [FILE_PATH] }));
    assert_eq!(
        batch_line(&captures[1]),
        json!({ "type": "deleteFile", "path": FILE_PATH })
    );
    assert_hub_bearer_everywhere(&hub, BEARER);
    assert_eq!(cas.hits(), 0);
}

/// paths-info names files only, so a delete of a directory prefix reads an
/// empty answer; the prefix probe then finds a file under it and the delete
/// is refused `InvalidArgument`, with the repository delete's sentence and
/// no batch.
#[tokio::test]
async fn a_delete_of_a_directory_prefix_is_refused_without_a_batch() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        batch_accepted_route(),
        absent(),
        probe(json!([bucket_file_entry(FILE_PATH, 11, &"f".repeat(64))])),
    ]);

    let err = delete(&layer, "data", DeleteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument, "{err}");
    assert_eq!(err.message(), "delete target is a directory");

    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        2,
        "paths-info, then one probe: {:?}",
        wire(&captures)
    );
    assert_eq!(captures[0].method, "POST");
    assert_eq!(captures[0].path, BUCKET_PATHS_INFO);
    assert_eq!(json_body(&captures[0]), json!({ "paths": ["data"] }));
    assert_prefix_probe(&captures[1], "data");
    assert!(batches(&captures).is_empty());
    assert_hub_bearer_everywhere(&hub, BEARER);
}

/// The Hub's tree path is a raw key prefix, so a probe page is evidence of
/// a directory only when its entry lies under `{path}/`: a sibling key that
/// merely starts with the path leaves the delete an idempotent success,
/// with no batch.
#[tokio::test]
async fn a_probe_entry_outside_the_prefix_is_not_a_directory() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        absent(),
        probe(json!([bucket_file_entry(
            "database.bin",
            11,
            &"f".repeat(64)
        )])),
        batch_accepted_route(),
    ]);

    delete(&layer, "data", DeleteOptions::default())
        .await
        .unwrap();

    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        2,
        "paths-info, then one probe: {:?}",
        wire(&captures)
    );
    assert_prefix_probe(&captures[1], "data");
    assert!(batches(&captures).is_empty());
}

/// A paths-info answer the Hub is not documented to send for a file lookup
/// fails closed: a `directory` entry is refused as a directory, an entry of
/// an unrecognised type and an entry for another path are `Internal`, and
/// none is probed or deleted.
#[tokio::test]
async fn a_paths_info_entry_that_is_not_a_file_is_never_deleted() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let cases = [
        (
            json!({ "type": "directory", "path": "data", "uploadedAt": BUCKET_ENTRY_MTIME }),
            ErrorCode::InvalidArgument,
        ),
        (
            json!({ "type": "symlink", "path": "data" }),
            ErrorCode::Internal,
        ),
        (
            bucket_file_entry("other.bin", 11, &"f".repeat(64)),
            ErrorCode::Internal,
        ),
    ];
    for (entry, code) in cases {
        hub.script_hub(vec![
            batch_accepted_route(),
            route_json("POST", BUCKET_PATHS_INFO, 200, &json!([entry])),
            probe(json!([bucket_file_entry(FILE_PATH, 11, &"f".repeat(64))])),
        ]);

        let err = delete(&layer, "data", DeleteOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.code(), code, "{entry}: {err}");
        assert_eq!(
            wire(&hub.hub_captures()),
            ["POST /api/buckets/acme/demo/paths-info"],
            "{entry}: no probe, no batch"
        );
    }
}

// === The Hub's batch answers ===

/// The one write of [`FILE_PATH`] the Hub answers `answer` to, with the
/// token route and an absent destination scripted beside it: the error, and
/// what the Hub saw.
async fn write_answered(answer: ScriptedResponse) -> (Error, Vec<CapturedRequest>) {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
        Route::new("POST", BUCKET_BATCH, answer),
        absent(),
    ]);
    let err = write_bytes(&layer, FILE_PATH, &payload(20))
        .await
        .unwrap_err();
    (err, hub.hub_captures())
}

/// A failed `addFile` line is `{path, error}`, free text with no code,
/// under `422` when it is the batch's only line. An `error` that begins
/// `Invalid file path:` is the Hub refusing the path under its path rules:
/// the caller's argument, `InvalidArgument`, in a fixed sentence that
/// carries none of the Hub's text. The batch is not replayed or read back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_the_hub_refuses_for_its_path_is_invalid_argument_without_the_hubs_text() {
    let (err, captures) = write_answered(json_response(
        422,
        &batch_result_json(
            false,
            1,
            0,
            &[(FILE_PATH, "Invalid file path: Path must not contain '../'")],
        ),
    ))
    .await;
    assert_eq!(err.code(), ErrorCode::InvalidArgument, "{err}");
    assert_eq!(
        err.message(),
        "Hugging Face refused the Storage Bucket write of this path as an invalid file path"
    );
    let rendered = format!("{err:?}");
    for hub_text in ["Path must not contain", "../"] {
        assert!(!rendered.contains(hub_text), "{rendered}");
    }
    assert_eq!(batches(&captures).len(), 1);
    assert_eq!(
        paths_info_posts(&captures),
        0,
        "a refused batch is not read back: {:?}",
        wire(&captures)
    );
}

/// A failed `addFile` line whose `error` is a text the plugin does not
/// recognise is not the caller's argument and is not known to be worth
/// repeating: it fails closed as `Internal`, in a fixed sentence that
/// carries none of the Hub's text, and is not replayed or read back. A text
/// that only begins like the one the Hub sends for content its store does
/// not hold is such a text.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_the_hub_fails_for_an_unrecognised_reason_is_internal() {
    for text in [SECRET_TEXT, "File not found in Xet storage quota"] {
        let (err, captures) = write_answered(json_response(
            422,
            &batch_result_json(false, 1, 0, &[(FILE_PATH, text)]),
        ))
        .await;
        assert_eq!(err.code(), ErrorCode::Internal, "{text}: {err}");
        assert!(!err.code().retryable(), "{text}");
        assert_eq!(
            err.message(),
            "Hugging Face reported the Storage Bucket write of this path as failed"
        );
        assert!(!format!("{err:?}").contains(text), "{err:?}");
        assert_eq!(batches(&captures).len(), 1, "{text}");
        assert_eq!(
            paths_info_posts(&captures),
            0,
            "a failed batch is not read back: {:?}",
            wire(&captures)
        );
    }
}

/// The `error` the Hub sends for an `addFile` line naming content it does
/// not find in its Xet store. It was seen for a write whose upload
/// succeeded when another writer deleted the bucket's last object holding
/// the same content after the upload and before the batch.
const NOT_IN_STORE: &str = "File not found in Xet storage";

/// The `422` the Hub answers a one-line batch whose line it refuses with
/// `error`.
fn refused_line(path: &str, error: &str) -> ScriptedResponse {
    json_response(422, &batch_result_json(false, 1, 0, &[(path, error)]))
}

/// The message of a write whose content the Hub did not find in its Xet
/// store. It says what the Hub reported, that the path was not bound, and
/// names no cause.
const CONTENT_WITHDRAWN: &str = "Hugging Face did not find the uploaded content in its Xet \
                                 store and did not bind this path; repeating the write uploads \
                                 it again";

/// A failed `addFile` line whose `error` is the Hub not finding the content
/// in its Xet store is `Transient`, in a fixed sentence that carries none
/// of the Hub's text. The plugin itself posts the line once and uploads
/// once: the same line posted again is refused until the content is
/// uploaded again, so the repeat is the whole write and is left to the
/// caller or a retry layer. Nothing is read back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_whose_content_the_hub_no_longer_holds_is_transient_and_not_re_posted() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
        Route::new("POST", BUCKET_BATCH, refused_line(FILE_PATH, NOT_IN_STORE)),
        absent(),
    ]);

    let err = write_bytes(&layer, FILE_PATH, &payload(40))
        .await
        .unwrap_err();

    assert_eq!(err.code(), ErrorCode::Transient, "{err}");
    assert!(err.code().retryable());
    assert_eq!(err.message(), CONTENT_WITHDRAWN);
    assert!(
        !err.message().contains("no longer") && !err.message().contains("deleted"),
        "the Hub sends this text for content that was never uploaded as well, so the message \
         names no cause: {err}"
    );
    assert!(!format!("{err:?}").contains(NOT_IN_STORE), "{err:?}");
    let captures = hub.hub_captures();
    assert_eq!(batches(&captures).len(), 1, "{:?}", wire(&captures));
    assert_eq!(paths_info_posts(&captures), 0, "{:?}", wire(&captures));
    assert_eq!(shard_registrations(&cas.captures()), 1);
}

/// The shard registrations among the CAS captures: one per upload.
fn shard_registrations(captures: &[CasCapture]) -> usize {
    captures
        .iter()
        .filter(|capture| capture.method == "POST" && capture.path.ends_with("/shards"))
        .count()
}

/// Under the host's retry layer, a `Body::Bytes` write whose line the Hub
/// refuses for content it no longer holds is repeated whole and lands on
/// the second answer: the content is uploaded and registered a second time,
/// and the second batch carries the same line as the first, the same hash
/// bound to the same path, so the repeat binds nothing the first attempt
/// would not have.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retry_layer_repeats_the_upload_and_the_batch_of_a_write_the_hub_no_longer_holds() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = under_retry(bucket_layer(&hub, Some(TOKEN)).await, 3).await;
    hub.script_hub(vec![
        write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
        Route::sequence(
            "POST",
            BUCKET_BATCH,
            vec![
                refused_line(FILE_PATH, NOT_IN_STORE),
                json_response(200, &batch_result_json(true, 1, 1, &[])),
            ],
        ),
        absent(),
    ]);
    let bytes = payload(41);

    let written = write_bytes(&layer, FILE_PATH, &bytes).await.unwrap();

    let captures = hub.hub_captures();
    let posted = batches(&captures);
    assert_eq!(posted.len(), 2, "{:?}", wire(&captures));
    let (first, second) = (batch_line(posted[0]), batch_line(posted[1]));
    for key in ["type", "path", "xetHash"] {
        assert_eq!(first[key], second[key], "{key}");
    }
    assert_eq!(first["type"], "addFile");
    assert_eq!(first["path"], FILE_PATH);
    assert_eq!(
        written.info.etag.as_deref(),
        first["xetHash"].as_str(),
        "the result names the hash both lines bound"
    );
    assert_eq!(written.info.size, Some(bytes.len() as u64));
    assert_eq!(
        shard_registrations(&cas.captures()),
        2,
        "each attempt registers the content: {:?}",
        cas_wire(&cas.captures())
    );
    assert_eq!(token_gets(&captures).len(), 1, "the write token is reused");
}

/// The retry layer's attempt budget bounds the repeats: a Hub that refuses
/// every line for content it does not hold is asked once per attempt, and
/// the write then fails `Transient` with the same fixed sentence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_the_hub_never_holds_fails_transient_once_the_retry_budget_is_spent() {
    const ATTEMPTS: usize = 3;
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = under_retry(bucket_layer(&hub, Some(TOKEN)).await, ATTEMPTS as i64).await;
    hub.script_hub(vec![
        write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
        Route::new("POST", BUCKET_BATCH, refused_line(FILE_PATH, NOT_IN_STORE)),
        absent(),
    ]);

    let err = write_bytes(&layer, FILE_PATH, &payload(42))
        .await
        .unwrap_err();

    assert_eq!(err.code(), ErrorCode::Transient, "{err}");
    assert_eq!(err.message(), CONTENT_WITHDRAWN);
    let captures = hub.hub_captures();
    assert_eq!(batches(&captures).len(), ATTEMPTS, "{:?}", wire(&captures));
    assert_eq!(shard_registrations(&cas.captures()), ATTEMPTS);
    assert_eq!(paths_info_posts(&captures), 0, "{:?}", wire(&captures));
}

/// A line the Hub refuses for a reason a repeat cannot change is posted
/// once even under a retry layer: a path its rules refuse, and a text the
/// plugin does not recognise.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retry_layer_never_repeats_a_write_the_hub_refused_for_another_reason() {
    for (text, code) in [
        (
            "Invalid file path: Path must not contain '../'",
            ErrorCode::InvalidArgument,
        ),
        (SECRET_TEXT, ErrorCode::Internal),
    ] {
        let hub = MockHub::start();
        let cas = MockCas::start();
        let layer = under_retry(bucket_layer(&hub, Some(TOKEN)).await, 3).await;
        hub.script_hub(vec![
            write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
            Route::new("POST", BUCKET_BATCH, refused_line(FILE_PATH, text)),
            absent(),
        ]);

        let err = write_bytes(&layer, FILE_PATH, &payload(43))
            .await
            .unwrap_err();

        assert_eq!(err.code(), code, "{text}: {err}");
        let captures = hub.hub_captures();
        assert_eq!(batches(&captures).len(), 1, "{text}: {:?}", wire(&captures));
        assert_eq!(shard_registrations(&cas.captures()), 1, "{text}");
    }
}

/// A streamed body cannot be replayed, so a retry layer passes it through
/// on one attempt: the stream is pulled through once, to its end and no
/// further, one line is posted, and the caller is told `Transient`, the
/// code that says the write is the caller's to repeat.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_streamed_write_the_hub_no_longer_holds_is_transient_and_never_replayed() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = under_retry(bucket_layer(&hub, Some(TOKEN)).await, 3).await;
    hub.script_hub(vec![
        write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
        Route::new("POST", BUCKET_BATCH, refused_line(FILE_PATH, NOT_IN_STORE)),
        absent(),
    ]);
    let pulls = Arc::new(AtomicUsize::new(0));
    let chunks = vec![payload(44), payload(45)];

    let err = write(
        &layer,
        FILE_PATH,
        counting_stream(chunks.clone(), pulls.clone()),
        WriteOptions::default(),
        None,
    )
    .await
    .unwrap_err();

    assert_eq!(err.code(), ErrorCode::Transient, "{err}");
    assert_eq!(err.message(), CONTENT_WITHDRAWN);
    assert_eq!(
        pulls.load(Ordering::SeqCst),
        chunks.len() + 1,
        "one pass: each chunk and the stream's end, and no pull after the refusal"
    );
    let captures = hub.hub_captures();
    assert_eq!(batches(&captures).len(), 1, "{:?}", wire(&captures));
    assert_eq!(shard_registrations(&cas.captures()), 1);
}

/// A caller that cancels while the refused batch is in flight gets
/// `Cancelled` and no repeat: the batch in flight is settled, and the
/// attempt the retry layer starts next is refused before it sends
/// anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_write_is_not_repeated_after_the_hub_refused_its_line() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = under_retry(bucket_layer(&hub, Some(TOKEN)).await, 3).await;
    let gate = ResponseGate::new();
    hub.script_hub(vec![
        write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
        Route::held(
            "POST",
            BUCKET_BATCH,
            refused_line(FILE_PATH, NOT_IN_STORE),
            &gate,
        ),
        absent(),
    ]);
    let cancel = CancellationToken::new();
    let writing = tokio::spawn({
        let layer = layer.clone();
        let cancel = cancel.clone();
        async move {
            write(
                &layer,
                FILE_PATH,
                Body::Bytes(payload(46)),
                WriteOptions::default(),
                Some(cancel),
            )
            .await
        }
    });
    tokio::task::spawn_blocking({
        let gate = gate.clone();
        move || gate.wait_requested()
    })
    .await
    .unwrap();
    cancel.cancel();
    gate.release();

    let err = writing.await.unwrap().unwrap_err();

    assert_eq!(err.code(), ErrorCode::Cancelled, "{err}");
    let captures = hub.hub_captures();
    assert_eq!(batches(&captures).len(), 1, "{:?}", wire(&captures));
    assert_eq!(shard_registrations(&cas.captures()), 1);
}

/// The one event recorded for a `failed` entry naming `path`.
fn failed_line_event(capture: &ProcessLogs, path: &str) -> ovstorage_test_log::CapturedEvent {
    let events: Vec<_> = capture
        .recording()
        .events_with("batch.failure.path")
        .into_iter()
        .filter(|event| event.field_text("batch.failure.path") == Some(path))
        .collect();
    assert_eq!(events.len(), 1, "{path}: {events:?}");
    events.into_iter().next().unwrap()
}

/// Every `failed` entry a batch answer lists is logged on the backend's
/// log target with what the Hub said of it: the operation, the answer's
/// status, the Hub's id for the request, the entry's path, the class its
/// `error` falls in and the `error` itself. The level follows what the
/// entry makes of the operation: `debug` for a write that is `Transient`
/// or `InvalidArgument`, which the caller acts on, and `warn` for an
/// operation that is `Internal` and for an entry naming a path the
/// operation did not. A URL in the `error` is logged as `<url>`, a query
/// string or a token with no scheme before it as `<redacted>`, and no field
/// of any event carries the Hub bearer, the CAS token or a signature.
#[tokio::test]
async fn a_failed_batch_line_is_logged_by_its_outcome_with_what_the_hub_said_and_no_credential() {
    const WITHDRAWN_PATH: &str = "logged/withdrawn.bin";
    const RULED_OUT_PATH: &str = "logged/ruled-out.bin";
    const RELATIVE_PATH: &str = "logged/relative.bin";
    const SIGNED_PATH: &str = "logged/signed.bin";
    const OTHER_PATH: &str = "logged/other.bin";
    const DELETED_PATH: &str = "logged/deleted.bin";
    const REQUEST_ID: &str = "Root=1-6aff32fe-6a56941d174f8e4e68ebd2dd";
    const SIGNATURE: &str = "sig-secret";
    let capture = ProcessLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;

    hub.script_hub(vec![
        write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
        Route::new(
            "POST",
            BUCKET_BATCH,
            with_header(
                refused_line(WITHDRAWN_PATH, NOT_IN_STORE),
                "x-request-id",
                REQUEST_ID,
            ),
        ),
        absent(),
    ]);
    let err = write_bytes(&layer, WITHDRAWN_PATH, &payload(47))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Transient, "{err}");
    let event = failed_line_event(&capture, WITHDRAWN_PATH);
    assert_eq!(
        event.level(),
        tracing::Level::DEBUG,
        "a retryable refusal is per-call detail"
    );
    assert_eq!(event.target(), "ovstorage.huggingface.backend");
    assert_eq!(event.field_text("plugin"), Some("huggingface"));
    assert_eq!(event.field_text("batch.op"), Some("write"));
    assert_eq!(event.field_text("batch.status"), Some("422"));
    assert_eq!(event.field_text("batch.request_id"), Some(REQUEST_ID));
    assert_eq!(event.field_text("batch.failed"), Some("1"));
    assert_eq!(
        event.field_text("batch.failure.class"),
        Some("ContentNotInStore")
    );
    assert_eq!(event.field_text("batch.failure.reason"), Some(NOT_IN_STORE));

    const PATH_RULE: &str = "Invalid file path: Path must not contain '../'";
    hub.script_hub(vec![
        write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
        Route::new(
            "POST",
            BUCKET_BATCH,
            refused_line(RULED_OUT_PATH, PATH_RULE),
        ),
        absent(),
    ]);
    let err = write_bytes(&layer, RULED_OUT_PATH, &payload(46))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument, "{err}");
    let event = failed_line_event(&capture, RULED_OUT_PATH);
    assert_eq!(
        event.level(),
        tracing::Level::DEBUG,
        "the caller's argument is never logged above debug"
    );
    assert_eq!(event.field_text("batch.failure.class"), Some("InvalidPath"));
    assert_eq!(event.field_text("batch.failure.reason"), Some(PATH_RULE));

    hub.script_hub(vec![
        write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
        Route::new(
            "POST",
            BUCKET_BATCH,
            refused_line(
                RELATIVE_PATH,
                &format!(
                    "upload to cas.example/x?X-Amz-Signature={SIGNATURE} failed for token \
                     {TOKEN}"
                ),
            ),
        ),
        absent(),
    ]);
    let err = write_bytes(&layer, RELATIVE_PATH, &payload(45))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Internal, "{err}");
    let event = failed_line_event(&capture, RELATIVE_PATH);
    assert_eq!(event.level(), tracing::Level::WARN);
    assert_eq!(
        event.field_text("batch.failure.reason"),
        Some("upload to <redacted> failed for token <redacted>")
    );

    hub.script_hub(vec![
        write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
        Route::new(
            "POST",
            BUCKET_BATCH,
            refused_line(
                SIGNED_PATH,
                &format!(
                    "upload to https://cas.example/x?X-Amz-Signature={SIGNATURE}&t={TOKEN} failed"
                ),
            ),
        ),
        absent(),
    ]);
    let err = write_bytes(&layer, SIGNED_PATH, &payload(48))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Internal, "{err}");
    let event = failed_line_event(&capture, SIGNED_PATH);
    assert_eq!(event.level(), tracing::Level::WARN);
    assert_eq!(
        event.field_text("batch.failure.class"),
        Some("Unclassified")
    );
    assert_eq!(
        event.field_text("batch.failure.reason"),
        Some("upload to <url> failed")
    );
    assert_eq!(
        event.field_text("batch.request_id"),
        Some(""),
        "an answer without the header logs no id"
    );

    // The entry that was `debug` for the write of its own path above, the
    // same `error` and class, is `warn` when it answers a write of another
    // path: the level is chosen by the path as well as by the class.
    hub.script_hub(vec![
        write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
        Route::new("POST", BUCKET_BATCH, refused_line(OTHER_PATH, NOT_IN_STORE)),
        absent(),
    ]);
    let err = write_bytes(&layer, "logged/written.bin", &payload(49))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Internal, "{err}");
    assert_eq!(
        err.message(),
        "Hugging Face reported the Storage Bucket batch as failed without naming this path"
    );
    let event = failed_line_event(&capture, OTHER_PATH);
    assert_eq!(
        event.field_text("batch.failure.class"),
        Some("ContentNotInStore")
    );
    assert_eq!(event.field_text("batch.failure.reason"), Some(NOT_IN_STORE));
    assert_eq!(
        event.level(),
        tracing::Level::WARN,
        "an entry for a path the operation did not name"
    );

    hub.script_hub(vec![
        route_json(
            "POST",
            BUCKET_BATCH,
            200,
            &batch_result_json(false, 1, 0, &[(DELETED_PATH, SECRET_TEXT)]),
        ),
        present(DELETED_PATH, 11, &"f".repeat(64)),
    ]);
    let err = delete(&layer, DELETED_PATH, DeleteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Internal, "{err}");
    let event = failed_line_event(&capture, DELETED_PATH);
    assert_eq!(event.level(), tracing::Level::WARN);
    assert_eq!(event.field_text("batch.op"), Some("delete"));
    assert_eq!(event.field_text("batch.status"), Some("200"));
    assert_eq!(event.field_text("batch.failure.reason"), Some(SECRET_TEXT));

    for event in capture.events() {
        for (name, value) in event.fields().iter().chain(event.span_fields()) {
            assert!(
                !value.contains(TOKEN) && !value.contains(CAS_TOKEN) && !value.contains(SIGNATURE),
                "{name}={value}: a credential reached the log"
            );
        }
    }
}

/// The Hub's id for the request reaches the event when it holds a
/// character beyond ASCII: a format character in it is logged as its
/// escape, and the id is not dropped.
#[tokio::test]
async fn a_request_id_beyond_ascii_is_logged_with_its_format_character_escaped() {
    const PATH: &str = "logged/request-id-beyond-ascii.bin";
    let capture = ProcessLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
        Route::new(
            "POST",
            BUCKET_BATCH,
            with_header(
                refused_line(PATH, NOT_IN_STORE),
                "x-request-id",
                "Root=1\u{200f}-6aff-\u{e9}",
            ),
        ),
        absent(),
    ]);

    let err = write_bytes(&layer, PATH, &payload(45)).await.unwrap_err();

    assert_eq!(err.code(), ErrorCode::Transient, "{err}");
    let event = failed_line_event(&capture, PATH);
    // The escape has one backslash, as the same character has in
    // `batch.failure.path`: neither field is rendered as `Debug` renders
    // a string, which would double it.
    assert_eq!(
        event.field("batch.request_id"),
        Some("Root=1\\u{200f}-6aff-\u{e9}")
    );
}

/// A format character in the Hub's `error` is logged in
/// `batch.failure.reason` as its escape with one backslash, the form the
/// same character has in `batch.failure.path`.
#[tokio::test]
async fn an_escape_in_a_logged_reason_has_one_backslash() {
    const PATH: &str = "logged/reason-escape.bin";
    let capture = ProcessLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
        Route::new(
            "POST",
            BUCKET_BATCH,
            refused_line(PATH, "refused\u{202e}line"),
        ),
        absent(),
    ]);

    let err = write_bytes(&layer, PATH, &payload(46)).await.unwrap_err();

    assert_eq!(err.code(), ErrorCode::Internal, "{err}");
    let event = failed_line_event(&capture, PATH);
    assert_eq!(
        event.field("batch.failure.reason"),
        Some("refused\\u{202e}line")
    );
}

/// An answer listing more `failed` entries than are logged: the first four
/// are logged, in the answer's order, each naming how many the answer
/// lists, and the entries after them are not.
#[tokio::test]
async fn a_batch_answer_listing_many_failed_lines_logs_the_first_four_with_the_count() {
    const REQUEST_ID: &str = "Root=1-7b0043af-many-failed-lines";
    const LISTED: [&str; 5] = [
        "many/first.bin",
        "many/second.bin",
        "many/third.bin",
        "many/fourth.bin",
        "many/fifth.bin",
    ];
    let capture = ProcessLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let failed: Vec<(&str, &str)> = LISTED.iter().map(|path| (*path, NOT_IN_STORE)).collect();
    hub.script_hub(vec![
        write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
        Route::new(
            "POST",
            BUCKET_BATCH,
            with_header(
                json_response(422, &batch_result_json(false, 5, 0, &failed)),
                "x-request-id",
                REQUEST_ID,
            ),
        ),
        absent(),
    ]);

    let err = write_bytes(&layer, LISTED[0], &payload(50))
        .await
        .unwrap_err();

    assert_eq!(err.code(), ErrorCode::Transient, "{err}");
    let events: Vec<_> = capture
        .recording()
        .events_with("batch.failure.path")
        .into_iter()
        .filter(|event| event.field_text("batch.request_id") == Some(REQUEST_ID))
        .collect();
    let logged: Vec<_> = events
        .iter()
        .map(|event| event.field_text("batch.failure.path").unwrap_or_default())
        .collect();
    assert_eq!(logged, LISTED[..4], "the first four entries, in order");
    for event in &events {
        assert_eq!(event.field_text("batch.failed"), Some("5"), "{event:?}");
    }
}

/// A path the Hub lists as failed is logged with the white space it was
/// sent with and without a format character: a right-to-left override in
/// a key is logged as its escape. Keys that differ only in their spaces,
/// or in having such a character where another has a space, stay apart
/// in the log.
#[tokio::test]
async fn a_failed_line_s_path_is_logged_with_its_white_space_and_no_format_character() {
    let capture = ProcessLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    for (seed, key, logged) in [
        (51, "spaced/one a b.bin", "spaced/one a b.bin"),
        (52, "spaced/one a  b.bin", "spaced/one a  b.bin"),
        (
            53,
            "spaced/one\u{202e}a b.bin",
            "spaced/one\\u{202e}a b.bin",
        ),
    ] {
        hub.script_hub(vec![
            write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
            Route::new("POST", BUCKET_BATCH, refused_line(key, NOT_IN_STORE)),
            absent(),
        ]);
        let err = write_bytes(&layer, key, &payload(seed)).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::Transient, "{key:?}: {err}");
        let event = failed_line_event(&capture, logged);
        assert_eq!(event.level(), tracing::Level::DEBUG, "{key:?}");
    }
}

/// A batch answer that reports failure without naming the written path
/// fails closed as `Internal`, and is not read back. This is a guard for an
/// answer the Hub was not observed to send: a one-line batch that failed
/// was answered `422` with the path named in `failed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_batch_that_reports_failure_without_the_path_is_internal() {
    let (err, captures) =
        write_answered(json_response(200, &batch_result_json(false, 1, 0, &[]))).await;
    assert_eq!(err.code(), ErrorCode::Internal, "{err}");
    assert_eq!(
        err.message(),
        "Hugging Face reported the Storage Bucket batch as failed without naming this path"
    );
    assert_eq!(batches(&captures).len(), 1);
    assert_eq!(
        paths_info_posts(&captures),
        0,
        "a failed batch is not read back: {:?}",
        wire(&captures)
    );
}

/// A delete whose batch answer names the path in `failed` fails closed as
/// `Internal`, without the Hub's text: the Hub names a failed line in free
/// text with no code, so a failed delete is never blamed on the caller.
#[tokio::test]
async fn a_delete_the_hub_reports_as_failed_fails_closed() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        route_json(
            "POST",
            BUCKET_BATCH,
            200,
            &batch_result_json(false, 1, 0, &[(FILE_PATH, SECRET_TEXT)]),
        ),
        present(FILE_PATH, 11, &"f".repeat(64)),
    ]);

    let err = delete(&layer, FILE_PATH, DeleteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Internal, "{err}");
    assert!(!err.message().contains(SECRET_TEXT), "{}", err.message());
    assert_eq!(batches(&hub.hub_captures()).len(), 1);
}

/// A redirect on the batch POST maps through the shared table to `NotFound`
/// with the repo-id hint, and the line is never posted again: the direct
/// client follows nothing, so the Hub sees exactly one batch and nothing at
/// the redirect's target.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_redirected_batch_is_not_found_and_the_line_is_never_re_posted() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let moved = "/api/buckets/acme/demo-moved/batch";
    hub.script_hub(vec![
        write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
        route_redirect("POST", BUCKET_BATCH, &hub.hub_url(moved), &[]),
        batch_accepted_route(),
        absent(),
    ]);

    let err = write_bytes(&layer, FILE_PATH, &payload(23))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::NotFound, "{err}");
    assert!(err.message().contains("repo_id"), "{}", err.message());
    let captures = hub.hub_captures();
    assert_eq!(
        wire(&captures),
        [
            "GET /api/buckets/acme/demo/xet-write-token",
            "POST /api/buckets/acme/demo/batch",
        ],
        "one batch, no re-post, no read-back"
    );
    assert!(
        captures.iter().all(|capture| capture.path != moved),
        "the redirect's target is never reached: {:?}",
        wire(&captures)
    );
}

/// A batch answer that is no HTTP answer, or a connection the Hub closes
/// after reading the batch and before answering, is the plain transport
/// error it looks like, `Transient`, never `CommitAmbiguous`: a one-line
/// batch is idempotent, so a lost `addFile` or `deleteFile` answer needs no
/// read-back to reconcile it, and paths-info is not consulted after either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_batch_answer_is_transient_without_a_read_back() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    // A status line no HTTP client reads as an answer.
    let lost_batch = || Route::new("POST", BUCKET_BATCH, status_response(1000));
    hub.script_hub(vec![
        write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
        lost_batch(),
        absent(),
    ]);

    let err = write_bytes(&layer, FILE_PATH, &payload(28))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Transient, "{err:?}");
    assert_eq!(
        wire(&hub.hub_captures()),
        [
            "GET /api/buckets/acme/demo/xet-write-token",
            "POST /api/buckets/acme/demo/batch",
        ],
        "the batch reached the Hub in full; no read-back"
    );

    hub.script_hub(vec![lost_batch(), present(FILE_PATH, 11, &"f".repeat(64))]);
    let err = delete(&layer, FILE_PATH, DeleteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Transient, "{err:?}");
    assert_eq!(
        wire(&hub.hub_captures()),
        [
            "POST /api/buckets/acme/demo/paths-info",
            "POST /api/buckets/acme/demo/batch",
        ],
        "the pre-check and the batch; nothing after the lost answer"
    );

    // The batch is read in full, then the connection closes with no answer.
    let dropped = ResponseGate::new().with_backstop(Duration::from_millis(100));
    hub.script_hub(vec![
        Route::held(
            "POST",
            BUCKET_BATCH,
            json_response(200, &batch_result_json(true, 1, 1, &[])),
            &dropped,
        ),
        present(FILE_PATH, 11, &"f".repeat(64)),
    ]);
    let err = delete(&layer, FILE_PATH, DeleteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Transient, "{err:?}");
    assert_eq!(
        wire(&hub.hub_captures()),
        [
            "POST /api/buckets/acme/demo/paths-info",
            "POST /api/buckets/acme/demo/batch",
        ],
        "the batch reached the Hub in full before the connection closed; no read-back"
    );
}

/// A `200` batch answer whose body ends before its declared length is a
/// lost answer like one that never arrives: `Transient`, with no read-back,
/// for a write and for a delete. A `422` cut the same way keeps the
/// table's `InvalidArgument`, and a complete `200` body that is not the
/// batch shape is `Internal`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_answer_cut_short_mid_body_is_transient_without_a_read_back() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let cut = |status| {
        Route::new(
            "POST",
            BUCKET_BATCH,
            cut_short(
                json_response(status, &batch_result_json(true, 1, 1, &[])),
                64,
            ),
        )
    };
    let delete_wire = [
        "POST /api/buckets/acme/demo/paths-info",
        "POST /api/buckets/acme/demo/batch",
    ];

    hub.script_hub(vec![
        write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
        cut(200),
        absent(),
    ]);
    let err = write_bytes(&layer, FILE_PATH, &payload(30))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Transient, "{err:?}");
    assert_eq!(
        wire(&hub.hub_captures()),
        [
            "GET /api/buckets/acme/demo/xet-write-token",
            "POST /api/buckets/acme/demo/batch",
        ],
        "the batch reached the Hub in full; no read-back"
    );

    hub.script_hub(vec![cut(200), present(FILE_PATH, 11, &"f".repeat(64))]);
    let err = delete(&layer, FILE_PATH, DeleteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Transient, "{err:?}");
    assert_eq!(wire(&hub.hub_captures()), delete_wire);

    hub.script_hub(vec![cut(422), present(FILE_PATH, 11, &"f".repeat(64))]);
    let err = delete(&layer, FILE_PATH, DeleteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(
        err.code(),
        ErrorCode::InvalidArgument,
        "a 422 is the Hub's refusal, whatever became of its body: {err:?}"
    );
    assert_eq!(wire(&hub.hub_captures()), delete_wire);

    hub.script_hub(vec![
        Route::new("POST", BUCKET_BATCH, bytes_response(200, b"not json")),
        present(FILE_PATH, 11, &"f".repeat(64)),
    ]);
    let err = delete(&layer, FILE_PATH, DeleteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Internal, "{err:?}");
    assert!(
        !err.message().contains("not json"),
        "the body is never echoed: {}",
        err.message()
    );
    assert_eq!(wire(&hub.hub_captures()), delete_wire);
}

/// A read-back the Hub refuses, or one that shows other content at the
/// path, after a landed batch does not fail the write: the result carries
/// the committed facts, the hash the batch posted first among them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_read_back_after_a_landed_batch_still_reports_the_write() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
        batch_accepted_route(),
        Route::sequence(
            "POST",
            BUCKET_PATHS_INFO,
            vec![
                json_response(500, &json!({ "error": SECRET_TEXT })),
                json_response(
                    200,
                    &json!([bucket_file_entry(FILE_PATH, 3, &"0".repeat(64))]),
                ),
            ],
        ),
    ]);

    let lost = write_bytes(&layer, FILE_PATH, &payload(24)).await.unwrap();
    let hashes: Vec<String> = batches(&hub.hub_captures())
        .iter()
        .map(|batch| batch_line(batch)["xetHash"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(lost.info.etag.as_deref(), Some(hashes[0].as_str()));
    assert_eq!(lost.info.kind, ObjectKind::File);
    assert_eq!(lost.info.size, Some(2048));
    assert_eq!(
        metadata(&lost.info, "hf.xet-hash"),
        Some(hashes[0].as_str())
    );

    let bytes = payload(25);
    let overtaken = write_bytes(&layer, FILE_PATH, &bytes).await.unwrap();
    let hashes: Vec<String> = batches(&hub.hub_captures())
        .iter()
        .map(|batch| batch_line(batch)["xetHash"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        overtaken.info.etag.as_deref(),
        Some(hashes[1].as_str()),
        "another writer's hash at the path is not reported as this write's"
    );
    assert_eq!(overtaken.info.size, Some(bytes.len() as u64));
    assert_eq!(paths_info_posts(&hub.hub_captures()), 2);
}

// === What the connection owns and logs ===

/// A bucket write stages hf-xet's shards under a directory the plugin
/// creates for the connection on its first write (no session exists before
/// it) in the process temp directory, named `ovstorage-hf-xet-*`, and
/// removing the connection removes it.
#[tokio::test]
async fn a_bucket_write_stages_under_a_plugin_owned_directory_removed_with_the_connection() {
    let capture = ThreadLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start();
    let (layer, connection) = bucket_connection(&hub, Some(TOKEN), Vec::new()).await;
    hub.script_hub(hub_write_routes(&cas, absent()));
    assert!(
        capture.events().iter().all(|event| {
            event
                .field_text("message")
                .is_none_or(|message| !message.contains("Xet session built"))
        }),
        "no session is built before the first write"
    );

    write_bytes(&layer, FILE_PATH, &payload(26)).await.unwrap();

    let built = capture
        .events()
        .into_iter()
        .find(|event| {
            event
                .field_text("message")
                .is_some_and(|message| message.contains("Xet session built"))
        })
        .expect("the session build is logged");
    let staging = std::path::PathBuf::from(built.field_text("staging").expect("the staging path"));
    assert!(staging.is_dir(), "{}: staged on disk", staging.display());
    assert!(
        staging.starts_with(std::env::temp_dir()),
        "{}: under the process temp directory",
        staging.display()
    );
    assert!(
        staging
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("ovstorage-hf-xet-")),
        "{}: named for the plugin",
        staging.display()
    );
    assert!(
        std::fs::read_dir(&staging).unwrap().next().is_some(),
        "hf-xet wrote under it"
    );

    layer
        .remove_connection(
            Request::new(ConnectionKey {
                target: "huggingface".into(),
                id: connection.id.clone(),
            }),
            None,
        )
        .await
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while staging.exists() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        !staging.exists(),
        "{}: removed with the connection",
        staging.display()
    );
}

/// When hf-xet cannot create its directories under the connection's staging
/// directory, the write is `Internal` with the staging sentence, never a
/// fault in the caller's file, and no batch is posted for it.
#[cfg(unix)]
#[tokio::test]
async fn a_staging_directory_the_client_cannot_use_is_internal() {
    let capture = ThreadLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start();
    let (layer, _connection) = bucket_connection(&hub, Some(TOKEN), Vec::new()).await;
    hub.script_hub(hub_write_routes(&cas, absent()));
    write_bytes(&layer, FILE_PATH, &payload(31)).await.unwrap();
    let built = capture
        .events()
        .into_iter()
        .find(|event| {
            event
                .field_text("message")
                .is_some_and(|message| message.contains("Xet session built"))
        })
        .expect("the session build is logged");
    let staging = std::path::PathBuf::from(built.field_text("staging").expect("the staging path"));

    // A regular file where the staging directory was: nothing can be created under it.
    std::fs::remove_dir_all(&staging).unwrap();
    std::fs::write(&staging, b"").unwrap();
    let scratch = Scratch::new("bucket-writes-staging");
    let file = scratch.file("b.bin", &payload(32));

    let err = write(
        &layer,
        "data/b.bin",
        Body::LocalFile(file),
        WriteOptions::default(),
        None,
    )
    .await
    .unwrap_err();
    let _ = std::fs::remove_file(&staging);

    assert_eq!(err.code(), ErrorCode::Internal, "{err:?}");
    assert_eq!(
        err.message(),
        "the Xet client failed on local I/O while staging the upload"
    );
    assert_eq!(
        batches(&hub.hub_captures()).len(),
        1,
        "the first write's batch and no other"
    );
}

/// Nothing a bucket write logs carries a credential: neither the Hub bearer
/// nor the CAS token appears in any field of any event recorded on any
/// thread while the write runs, hf-xet's own events included, while the
/// write's own milestones are logged.
#[tokio::test]
async fn a_bucket_write_logs_neither_the_hub_bearer_nor_the_cas_token() {
    let capture = ProcessLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(hub_write_routes(&cas, absent()));

    write_bytes(&layer, FILE_PATH, &payload(27)).await.unwrap();

    let events = capture.events();
    assert!(
        events.iter().any(|event| {
            event
                .field_text("message")
                .is_some_and(|message| message.contains("bucket batch accepted"))
        }),
        "the batch acceptance is logged: {events:?}"
    );
    for event in &events {
        for (name, value) in event.fields().iter().chain(event.span_fields()) {
            assert!(
                !value.contains(TOKEN) && !value.contains(CAS_TOKEN),
                "{name}={value}: a credential reached the log"
            );
        }
    }
}

// === The served check ===

/// The message of a write whose bound content the Hub does not serve, once
/// the write has left no object at the path.
const UNSERVED_NOTHING_LEFT: &str = "Hugging Face accepted the Storage Bucket write but does \
                                     not serve the content it bound; the write left no object at \
                                     the path, and repeating it uploads the content again";
/// The same, when the path no longer showed the content the write bound.
const UNSERVED_LEFT_ALONE: &str = "Hugging Face accepted the Storage Bucket write but does not \
                                   serve the content it bound; the path no longer shows that \
                                   content and was left as it is, and repeating the write \
                                   uploads the content again";
/// The same, when the object could not be shown gone.
const UNSERVED_MAYBE_LISTED: &str = "Hugging Face accepted the Storage Bucket write but does \
                                     not serve the content it bound; the path may still list \
                                     that content, and repeating the write uploads it again";

/// Write `bytes` once to a path of its own and return the hash hf-xet gives
/// them. The connection's write token is cached from here on, and the
/// Hub's and the store's captures are cleared by the script that follows.
async fn learn_hash(layer: &LayerHandle, hub: &MockHub, cas: &MockCas, bytes: &[u8]) -> String {
    hub.script_hub(hub_write_routes(cas, absent()));
    write_bytes(layer, "learn/hash.bin", bytes).await.unwrap();
    let hash = posted_hash(&hub.hub_captures());
    cas.clear();
    hash
}

/// The routes of a write whose token is cached: a batch that accepts every
/// line, and `paths_info`.
fn checked_write_routes(paths_info: Route) -> Vec<Route> {
    vec![batch_accepted_route(), paths_info]
}

/// The served checks the CAS has captured: the asks on the reconstruction
/// route that name a hash, in wire order.
fn served_checks(cas: &MockCas) -> Vec<CasCapture> {
    cas.captures()
        .into_iter()
        .filter(|capture| capture.is("GET", RECONSTRUCTION_PREFIX) && is_hash_ask(capture))
        .collect()
}

/// The asks of the reconstruction route itself the CAS has captured: those
/// for a segment that is no hash, in wire order.
fn route_asks(cas: &MockCas) -> Vec<CasCapture> {
    cas.captures()
        .into_iter()
        .filter(|capture| capture.is("GET", RECONSTRUCTION_PREFIX) && !is_hash_ask(capture))
        .collect()
}

fn is_hash_ask(capture: &CasCapture) -> bool {
    capture
        .path
        .strip_prefix(RECONSTRUCTION_PREFIX)
        .is_some_and(is_xet_hash)
}

/// The route ask as a CAS wire list shows it.
const ROUTE_ASK: &str = "GET /v1/reconstructions/zz";

/// The events of the served check recorded for the write of `path`: those
/// carrying a `served.` field under a span naming the path.
fn served_events(capture: &ProcessLogs, path: &str) -> Vec<ovstorage_test_log::CapturedEvent> {
    capture
        .recording()
        .events()
        .into_iter()
        .filter(|event| {
            event
                .fields()
                .iter()
                .any(|(name, _)| name.starts_with("served."))
                && event
                    .span_fields()
                    .iter()
                    .any(|(name, value)| *name == "object.address" && value.contains(path))
        })
        .collect()
}

/// A write whose content the store holds spends exactly one request on the
/// check, after its batch and before the read-back: one `GET` of the
/// reconstruction route naming the hash the `addFile` line named, sent to
/// the store with the store's token and `Range: bytes=0-0`. The Hub sees
/// nothing of it, the write is `Ok`, the content is uploaded and bound
/// once, and the check logs nothing. The mock store answers `200` only for
/// a hash a shard registered, so an ask for any other hash would not pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_whose_content_the_store_holds_spends_one_check_and_lands() {
    const PATH: &str = "served/healthy.bin";
    let capture = ProcessLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let bytes = payload(60);
    hub.script_hub(hub_write_routes(&cas, absent()));

    let written = write_bytes(&layer, PATH, &bytes).await.unwrap();

    let captures = hub.hub_captures();
    let hash = posted_hash(&captures);
    assert_eq!(written.info.etag.as_deref(), Some(hash.as_str()));
    assert_eq!(
        wire(&captures),
        [
            "GET /api/buckets/acme/demo/xet-write-token",
            "POST /api/buckets/acme/demo/batch",
            "POST /api/buckets/acme/demo/paths-info",
        ],
        "the check sends the Hub nothing"
    );
    assert_eq!(hub.store_hits(), 0, "and reads no content");
    let cas_captures = cas.captures();
    let checks = served_checks(&cas);
    assert_eq!(checks.len(), 1, "{:?}", cas_wire(&cas_captures));
    let check = &checks[0];
    assert_eq!(
        cas_route(cas_captures.last().unwrap()),
        "GET /v1/reconstructions",
        "the check follows the upload"
    );
    assert_eq!(
        check.path,
        format!("{RECONSTRUCTION_PREFIX}{hash}"),
        "the ask names the hash the line bound"
    );
    assert_eq!(check.status, 200);
    assert_eq!(check.header("authorization"), Some(CAS_BEARER));
    assert_eq!(check.header("range"), Some("bytes=0-0"));
    assert_eq!(check.header("cache-control"), None);
    assert_eq!(shard_registrations(&cas_captures), 1, "one upload");
    assert_eq!(
        served_events(&capture, PATH).len(),
        0,
        "a served object logs nothing of the check"
    );
}

/// A write of bytes or of a local file whose content the store answers
/// `404` for is uploaded and bound again, and is `Ok` once the store holds
/// the content: the Hub sees the batch twice and the read-back, the second
/// line binds the same hash to the same path with the same `mtime`, the
/// store is asked once after each batch, the content is registered with it
/// a second time, and nothing is deleted. The `404` is followed by one ask
/// of the route for a segment that is no hash, under the same token and
/// `Range`, which the store refuses. The unserved object is one `debug`
/// event carrying the store's status and request id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_the_store_does_not_hold_is_uploaded_and_bound_again() {
    let capture = ProcessLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let bytes = payload(61);
    let hash = learn_hash(&layer, &hub, &cas, &bytes).await;
    let scratch = Scratch::new("bucket-writes-unserved-repaired");
    let file = scratch.file("a.bin", &bytes);

    for (path, body) in [
        ("repaired/bytes.bin", Body::Bytes(bytes.clone())),
        ("repaired/file.bin", Body::LocalFile(file)),
    ] {
        hub.script_hub(checked_write_routes(present(
            path,
            bytes.len() as u64,
            &hash,
        )));
        cas.clear();
        cas.script_reconstructions(&[404]);

        let written = write(&layer, path, body, WriteOptions::default(), None)
            .await
            .unwrap_or_else(|error| panic!("{path}: {error}"));

        assert_eq!(written.info.etag.as_deref(), Some(hash.as_str()), "{path}");
        assert_eq!(written.info.size, Some(bytes.len() as u64), "{path}");
        let captures = hub.hub_captures();
        assert_eq!(
            wire(&captures),
            [
                "POST /api/buckets/acme/demo/batch",
                "POST /api/buckets/acme/demo/batch",
                "POST /api/buckets/acme/demo/paths-info",
            ],
            "{path}: the batch, the repeat's batch, the read-back"
        );
        let posted = batches(&captures);
        let (first, second) = (batch_line(posted[0]), batch_line(posted[1]));
        assert_eq!(first["type"], "addFile", "{path}");
        assert_eq!(first["xetHash"], hash.as_str(), "{path}");
        assert_eq!(
            first, second,
            "{path}: the repeat binds what the first line bound"
        );
        assert_eq!(
            cas_wire(&cas.captures()),
            [
                "POST /v2/shards",
                "GET /v1/reconstructions",
                ROUTE_ASK,
                "POST /v2/shards",
                "GET /v1/reconstructions",
            ],
            "{path}: each upload is followed by one ask, and the `404` by the route's"
        );
        let route = route_asks(&cas);
        assert_eq!(route.len(), 1, "{path}");
        assert_eq!(route[0].status, 400, "{path}");
        assert_eq!(route[0].header("authorization"), Some(CAS_BEARER));
        assert_eq!(route[0].header("range"), Some("bytes=0-0"));
        assert_eq!(
            served_checks(&cas)
                .iter()
                .map(|check| (check.path.clone(), check.status))
                .collect::<Vec<_>>(),
            [
                (format!("{RECONSTRUCTION_PREFIX}{hash}"), 404),
                (format!("{RECONSTRUCTION_PREFIX}{hash}"), 200),
            ],
            "{path}"
        );

        let events = served_events(&capture, path);
        assert_eq!(events.len(), 1, "{path}: {events:?}");
        let event = &events[0];
        assert_eq!(event.level(), tracing::Level::DEBUG, "{path}");
        assert_eq!(event.target(), "ovstorage.huggingface.backend");
        assert_eq!(
            event.message(),
            Some("huggingface bucket write: the Hub does not serve the content the batch bound")
        );
        assert_eq!(event.field_text("served.status"), Some("404"));
        assert_eq!(
            event.field_text("served.request_id"),
            Some(RECONSTRUCTION_REQUEST_ID)
        );
        assert_eq!(event.field_text("served.repeat"), Some("0"));
    }
}

/// A write of bytes whose content the store goes on answering `404` for is
/// uploaded and bound twice more and no further. It then removes the object
/// it bound, after paths-info shows the path still carrying its hash and
/// one more ask finds the store still without the content, and is
/// `Transient` with a message that names what was found and no cause: no
/// object is left that `stat` would report and no read would serve. Each
/// unserved answer is a `debug` event, the spent repeats are one `warn`
/// event, and no event carries the bearer or the store's token.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_still_unserved_after_two_repeats_removes_its_object_and_is_transient() {
    const PATH: &str = "unserved/bytes.bin";
    let capture = ProcessLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let bytes = payload(62);
    let hash = learn_hash(&layer, &hub, &cas, &bytes).await;
    hub.script_hub(checked_write_routes(present(
        PATH,
        bytes.len() as u64,
        &hash,
    )));
    cas.script_reconstructions(&[404, 404, 404, 404]);

    let err = write_bytes(&layer, PATH, &bytes).await.unwrap_err();

    assert_eq!(err.code(), ErrorCode::Transient, "{err}");
    assert!(err.code().retryable(), "a retry layer repeats the write");
    assert_eq!(err.message(), UNSERVED_NOTHING_LEFT);
    let captures = hub.hub_captures();
    assert_eq!(
        wire(&captures),
        [
            "POST /api/buckets/acme/demo/batch",
            "POST /api/buckets/acme/demo/batch",
            "POST /api/buckets/acme/demo/batch",
            "POST /api/buckets/acme/demo/paths-info",
            "POST /api/buckets/acme/demo/batch",
        ],
        "the write and two repeats, then the lookup and the delete"
    );
    let posted = batches(&captures);
    for add in &posted[..3] {
        let line = batch_line(add);
        assert_eq!(line["type"], "addFile");
        assert_eq!(line["xetHash"], hash.as_str());
    }
    assert_eq!(
        batch_line(posted[3]),
        json!({ "type": "deleteFile", "path": PATH }),
        "the object the write bound is removed"
    );
    assert_eq!(
        cas_wire(&cas.captures()),
        [
            "POST /v2/shards",
            "GET /v1/reconstructions",
            ROUTE_ASK,
            "POST /v2/shards",
            "GET /v1/reconstructions",
            ROUTE_ASK,
            "POST /v2/shards",
            "GET /v1/reconstructions",
            ROUTE_ASK,
            "GET /v1/reconstructions",
            ROUTE_ASK,
        ],
        "one ask per upload and one before the delete, each `404` confirmed by the route"
    );

    let events = served_events(&capture, PATH);
    let (failed, unserved): (Vec<_>, Vec<_>) = events
        .iter()
        .partition(|event| event.field("served.left").is_some());
    assert_eq!(
        unserved
            .iter()
            .map(|event| (event.level(), event.field_text("served.repeat")))
            .collect::<Vec<_>>(),
        [
            (tracing::Level::DEBUG, Some("0")),
            (tracing::Level::DEBUG, Some("1")),
            (tracing::Level::DEBUG, Some("2")),
        ]
    );
    assert_eq!(failed.len(), 1, "{events:?}");
    assert_eq!(
        failed[0].level(),
        tracing::Level::WARN,
        "a write that was repeated and still failed"
    );
    assert_eq!(failed[0].target(), "ovstorage.huggingface.backend");
    assert_eq!(
        failed[0].message(),
        Some("huggingface bucket write: failed, the Hub does not serve the content")
    );
    assert_eq!(failed[0].field_text("served.repeats"), Some("2"));
    assert_eq!(failed[0].field_text("served.left"), Some("Removed"));
    for event in capture.recording().events() {
        for (name, value) in event.fields().iter().chain(event.span_fields()) {
            assert!(
                !value.contains(TOKEN) && !value.contains(CAS_TOKEN),
                "{name}={value}: a credential reached the log"
            );
        }
    }
}

/// A streamed write whose content the store does not hold is never `Ok`
/// and is not sent again: the stream is consumed, so the write removes the
/// object it bound and is `Transient` after one upload, one batch, one ask,
/// the lookup, the ask made before the delete, and the delete. The stream
/// is pulled no more than its one upload pulled it, and the failure is one
/// attempt's, logged at `debug`. The lookup and the ask before the delete
/// are sent together.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_streamed_write_the_store_does_not_hold_removes_its_object_and_is_transient() {
    const PATH: &str = "unserved/stream.bin";
    let capture = ProcessLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let chunks = vec![payload(63), payload(64)];
    let whole = chunks.concat();
    let hash = learn_hash(&layer, &hub, &cas, &whole).await;
    hub.script_hub(checked_write_routes(present(
        PATH,
        whole.len() as u64,
        &hash,
    )));
    cas.script_reconstructions(&[404, 404]);
    let pulls = Arc::new(AtomicUsize::new(0));

    let err = write(
        &layer,
        PATH,
        counting_stream(chunks, pulls.clone()),
        WriteOptions::default(),
        None,
    )
    .await
    .unwrap_err();

    assert_eq!(err.code(), ErrorCode::Transient, "{err}");
    assert_eq!(err.message(), UNSERVED_NOTHING_LEFT);
    let captures = hub.hub_captures();
    assert_eq!(
        wire(&captures),
        [
            "POST /api/buckets/acme/demo/batch",
            "POST /api/buckets/acme/demo/paths-info",
            "POST /api/buckets/acme/demo/batch",
        ],
        "one batch, then the lookup and the delete"
    );
    let posted = batches(&captures);
    assert_eq!(batch_line(posted[0])["xetHash"], hash.as_str());
    assert_eq!(
        batch_line(posted[1]),
        json!({ "type": "deleteFile", "path": PATH })
    );
    assert_eq!(
        served_checks(&cas).len(),
        2,
        "one after the batch, one before the delete"
    );
    assert_eq!(route_asks(&cas).len(), 2, "each `404` is confirmed");
    assert_eq!(shard_registrations(&cas.captures()), 1, "one upload");
    assert_eq!(
        pulls.load(Ordering::SeqCst),
        3,
        "two chunks and the end, pulled once"
    );
    let events = served_events(&capture, PATH);
    let failed: Vec<_> = events
        .iter()
        .filter(|event| event.field("served.left").is_some())
        .collect();
    assert_eq!(failed.len(), 1, "{events:?}");
    assert_eq!(failed[0].level(), tracing::Level::DEBUG);
    assert_eq!(failed[0].field_text("served.repeats"), Some("0"));
    assert_eq!(failed[0].field_text("served.left"), Some("Removed"));
}

/// What a write that ends unserved leaves at its path follows what the
/// bucket and the store show, which are asked together. The delete is sent
/// only while paths-info shows the write's own hash and the store, asked
/// again, still answers `404` on a route it serves: other content at the
/// path, and a path that is already gone, are left alone, and the message
/// says the path no longer shows the write's content rather than that it
/// is empty. A lookup that fails, an ask before the delete that gives no
/// verdict or whose `404` the route does not confirm, and a delete the Hub
/// does not apply leave the object unconfirmed: the message says the path
/// may still list the content, and the event is `warn`. The write is
/// `Transient` in every case.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unserved_write_deletes_only_its_own_object_and_says_what_it_left() {
    let capture = ProcessLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let bytes = payload(65);
    let hash = learn_hash(&layer, &hub, &cas, &bytes).await;
    let other = "e".repeat(64);
    let accepted = || json_response(200, &batch_result_json(true, 1, 1, &[]));

    struct Case {
        path: &'static str,
        batch: Route,
        paths_info: Route,
        store: &'static [u16],
        route: &'static [u16],
        checks: usize,
        batches: usize,
        message: &'static str,
        left: &'static str,
        level: tracing::Level,
    }
    let cases = [
        Case {
            path: "left/other-writer.bin",
            batch: batch_accepted_route(),
            paths_info: present("left/other-writer.bin", 7, &other),
            store: &[404, 404],
            route: &[],
            checks: 2,
            batches: 1,
            message: UNSERVED_LEFT_ALONE,
            left: "NotThisWrite",
            level: tracing::Level::DEBUG,
        },
        Case {
            path: "left/gone.bin",
            batch: batch_accepted_route(),
            paths_info: absent(),
            store: &[404, 404],
            route: &[],
            checks: 2,
            batches: 1,
            message: UNSERVED_LEFT_ALONE,
            left: "NotThisWrite",
            level: tracing::Level::DEBUG,
        },
        Case {
            path: "left/listed-with-no-hash.bin",
            batch: batch_accepted_route(),
            paths_info: route_json("POST", BUCKET_PATHS_INFO, 200, &{
                let mut entry = bucket_file_entry("left/listed-with-no-hash.bin", 7, &other);
                entry
                    .as_object_mut()
                    .expect("the entry is an object")
                    .remove("xetHash");
                json!([entry])
            }),
            store: &[404, 404],
            route: &[],
            checks: 2,
            batches: 1,
            message: UNSERVED_MAYBE_LISTED,
            left: "MaybeBound",
            level: tracing::Level::WARN,
        },
        Case {
            path: "left/lookup-failed.bin",
            batch: batch_accepted_route(),
            paths_info: route_status("POST", BUCKET_PATHS_INFO, 500),
            store: &[404, 404],
            route: &[],
            checks: 2,
            batches: 1,
            message: UNSERVED_MAYBE_LISTED,
            left: "MaybeBound",
            level: tracing::Level::WARN,
        },
        Case {
            path: "left/no-verdict-before-delete.bin",
            batch: batch_accepted_route(),
            paths_info: present(
                "left/no-verdict-before-delete.bin",
                bytes.len() as u64,
                &hash,
            ),
            store: &[404, 503],
            route: &[],
            checks: 2,
            batches: 1,
            message: UNSERVED_MAYBE_LISTED,
            left: "MaybeBound",
            level: tracing::Level::WARN,
        },
        Case {
            path: "left/route-unconfirmed-before-delete.bin",
            batch: batch_accepted_route(),
            paths_info: present(
                "left/route-unconfirmed-before-delete.bin",
                bytes.len() as u64,
                &hash,
            ),
            store: &[404, 404],
            route: &[400, 404],
            checks: 2,
            batches: 1,
            message: UNSERVED_MAYBE_LISTED,
            left: "MaybeBound",
            level: tracing::Level::WARN,
        },
        Case {
            path: "left/delete-refused.bin",
            batch: Route::sequence(
                "POST",
                BUCKET_BATCH,
                vec![
                    accepted(),
                    refused_line("left/delete-refused.bin", SECRET_TEXT),
                ],
            ),
            paths_info: present("left/delete-refused.bin", bytes.len() as u64, &hash),
            store: &[404, 404],
            route: &[],
            checks: 2,
            batches: 2,
            message: UNSERVED_MAYBE_LISTED,
            left: "MaybeBound",
            level: tracing::Level::WARN,
        },
    ];
    for case in cases {
        let path = case.path;
        hub.script_hub(vec![case.batch, case.paths_info]);
        cas.clear();
        cas.script_reconstructions(case.store);
        cas.script_reconstruction_route(case.route);

        let err = write(
            &layer,
            path,
            stream_of(vec![bytes.clone()]),
            WriteOptions::default(),
            None,
        )
        .await
        .unwrap_err();

        assert_eq!(err.code(), ErrorCode::Transient, "{path}: {err}");
        assert_eq!(err.message(), case.message, "{path}");
        assert!(!err.message().contains(SECRET_TEXT), "{path}");
        let captures = hub.hub_captures();
        assert_eq!(
            batches(&captures).len(),
            case.batches,
            "{path}: {:?}",
            wire(&captures)
        );
        assert_eq!(paths_info_posts(&captures), 1, "{path}: one lookup");
        assert_eq!(served_checks(&cas).len(), case.checks, "{path}");
        let events = served_events(&capture, path);
        let failed: Vec<_> = events
            .iter()
            .filter(|event| event.field("served.left").is_some())
            .collect();
        assert_eq!(failed.len(), 1, "{path}: {events:?}");
        assert_eq!(
            failed[0].field_text("served.left"),
            Some(case.left),
            "{path}"
        );
        assert_eq!(failed[0].level(), case.level, "{path}");
    }
}

/// A delete the Hub accepts without counting its line as succeeded does
/// not say the object is gone, so the write does not say so either: it
/// looks the path up once more and reports what that shows. The write's
/// hash still at the path, a file listed there with no hash, and a lookup
/// the Hub refuses, are the object possibly listed, at `warn`; nothing at
/// the path is the object removed; another hash there is another writer's
/// content and is left as it is. Each
/// write is `Transient`, with one upload, the batch, the lookup, the
/// delete and the second lookup.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_accepted_delete_that_counts_no_line_is_settled_by_a_lookup_of_the_path() {
    let capture = ProcessLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let bytes = payload(77);
    let hash = learn_hash(&layer, &hub, &cas, &bytes).await;
    let other = "e".repeat(64);
    let listed = |path: &str, xet_hash: &str| {
        json_response(
            200,
            &json!([bucket_file_entry(path, bytes.len() as u64, xet_hash)]),
        )
    };
    // An entry for the path that carries no `xetHash`: a file is there, and
    // the answer does not say whose content it is.
    let listed_without_hash = |path: &str| {
        let mut entry = bucket_file_entry(path, bytes.len() as u64, &other);
        entry
            .as_object_mut()
            .expect("the entry is an object")
            .remove("xetHash");
        json_response(200, &json!([entry]))
    };

    // The path, what the lookup after the delete answers, the message, and
    // the closing event's `served.left` and level.
    let cases = [
        (
            "uncounted/still-bound.bin",
            listed("uncounted/still-bound.bin", &hash),
            UNSERVED_MAYBE_LISTED,
            "MaybeBound",
            tracing::Level::WARN,
        ),
        (
            "uncounted/gone.bin",
            json_response(200, &json!([])),
            UNSERVED_NOTHING_LEFT,
            "Removed",
            tracing::Level::DEBUG,
        ),
        (
            "uncounted/other-content.bin",
            listed("uncounted/other-content.bin", &other),
            UNSERVED_LEFT_ALONE,
            "NotThisWrite",
            tracing::Level::DEBUG,
        ),
        (
            "uncounted/no-hash.bin",
            listed_without_hash("uncounted/no-hash.bin"),
            UNSERVED_MAYBE_LISTED,
            "MaybeBound",
            tracing::Level::WARN,
        ),
        (
            "uncounted/lookup-failed.bin",
            status_response(500),
            UNSERVED_MAYBE_LISTED,
            "MaybeBound",
            tracing::Level::WARN,
        ),
    ];
    for (path, after_delete, message, left, level) in cases {
        hub.script_hub(vec![
            Route::sequence(
                "POST",
                BUCKET_BATCH,
                vec![
                    json_response(200, &batch_result_json(true, 1, 1, &[])),
                    json_response(200, &batch_result_json(true, 1, 0, &[])),
                ],
            ),
            Route::sequence(
                "POST",
                BUCKET_PATHS_INFO,
                vec![listed(path, &hash), after_delete],
            ),
        ]);
        cas.clear();
        cas.script_reconstructions(&[404, 404]);

        let err = write(
            &layer,
            path,
            stream_of(vec![bytes.clone()]),
            WriteOptions::default(),
            None,
        )
        .await
        .unwrap_err();

        assert_eq!(err.code(), ErrorCode::Transient, "{path}: {err}");
        assert_eq!(err.message(), message, "{path}");
        let captures = hub.hub_captures();
        assert_eq!(
            wire(&captures),
            [
                "POST /api/buckets/acme/demo/batch",
                "POST /api/buckets/acme/demo/paths-info",
                "POST /api/buckets/acme/demo/batch",
                "POST /api/buckets/acme/demo/paths-info",
            ],
            "{path}: the batch, the lookup, the delete, the lookup that settles it"
        );
        assert_eq!(
            batch_line(batches(&captures)[1]),
            json!({ "type": "deleteFile", "path": path }),
            "{path}"
        );
        let events = served_events(&capture, path);
        let failed: Vec<_> = events
            .iter()
            .filter(|event| event.field("served.left").is_some())
            .collect();
        assert_eq!(failed.len(), 1, "{path}: {events:?}");
        assert_eq!(failed[0].field_text("served.left"), Some(left), "{path}");
        assert_eq!(failed[0].level(), level, "{path}");
    }
}

/// A check that gives no verdict leaves the write as landed: the batch was
/// accepted, and only the store's `404` for the bound hash shows an object
/// the Hub does not serve. The store refusing the token (`401`, `403`),
/// throttling (`429`), failing (`500`, `503`), redirecting, or closing the
/// connection without an answer: each write is `Ok` with one upload, one
/// batch and one ask, nothing is deleted, and one `debug` event names the
/// status. The `416` the store gives the first byte of an empty file it
/// holds is the content served, and logs nothing. A `404` is no verdict
/// either unless the route, asked for a segment that is no hash, answers
/// `400`: a store or a gateway that answers `404` for the route itself, or
/// anything else, or nothing, leaves the write `Ok` with nothing uploaded
/// again and nothing deleted, and the event is `warn` and names the route's
/// answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_that_gives_no_verdict_leaves_the_write_landed() {
    let capture = ProcessLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let bytes = payload(66);
    let hash = learn_hash(&layer, &hub, &cas, &bytes).await;

    // The status the store answers for the hash, or `0` for no answer;
    // what it answers the route's ask after a `404`; and the status the
    // event names, `None` where the answer is the content served.
    let cases: [(&str, u16, Option<u16>, Option<&str>); 13] = [
        ("verdict/store-401.bin", 401, None, Some("401")),
        ("verdict/store-403.bin", 403, None, Some("403")),
        ("verdict/store-429.bin", 429, None, Some("429")),
        ("verdict/store-500.bin", 500, None, Some("500")),
        ("verdict/store-503.bin", 503, None, Some("503")),
        ("verdict/store-302.bin", 302, None, Some("302")),
        ("verdict/store-400.bin", 400, None, Some("400")),
        ("verdict/store-lost.bin", 0, None, Some("0")),
        ("verdict/store-416.bin", 416, None, None),
        ("verdict/route-404.bin", 404, Some(404), Some("404")),
        ("verdict/route-200.bin", 404, Some(200), Some("200")),
        ("verdict/route-503.bin", 404, Some(503), Some("503")),
        ("verdict/route-lost.bin", 404, Some(0), Some("0")),
    ];
    for (path, answer, route, logged) in cases {
        hub.script_hub(checked_write_routes(present(
            path,
            bytes.len() as u64,
            &hash,
        )));
        cas.clear();
        cas.script_reconstructions(&[answer]);
        cas.script_reconstruction_route(route.as_slice());

        let written = write_bytes(&layer, path, &bytes)
            .await
            .unwrap_or_else(|error| panic!("{path}: {error}"));

        assert_eq!(written.info.etag.as_deref(), Some(hash.as_str()), "{path}");
        assert_eq!(
            wire(&hub.hub_captures()),
            [
                "POST /api/buckets/acme/demo/batch",
                "POST /api/buckets/acme/demo/paths-info",
            ],
            "{path}: one batch and the read-back; no repeat, no delete"
        );
        let mut expected = vec!["POST /v2/shards", "GET /v1/reconstructions"];
        expected.extend(route.map(|_| ROUTE_ASK));
        assert_eq!(
            cas_wire(&cas.captures()),
            expected,
            "{path}: one upload, one ask, and the route's after a `404`"
        );
        let events = served_events(&capture, path);
        let Some(status) = logged else {
            assert_eq!(events.len(), 0, "{path}: {events:?}");
            continue;
        };
        assert_eq!(events.len(), 1, "{path}: {events:?}");
        let (level, stage) = match route {
            Some(_) => (tracing::Level::WARN, "route"),
            None => (tracing::Level::DEBUG, "store"),
        };
        assert_eq!(events[0].level(), level, "{path}");
        assert_eq!(
            events[0].message(),
            Some("huggingface bucket write: the served check gave no verdict"),
            "{path}"
        );
        assert_eq!(events[0].field_text("served.stage"), Some(stage), "{path}");
        assert_eq!(
            events[0].field_text("served.status"),
            Some(status),
            "{path}"
        );
    }
}

/// A repeat whose own check gives no verdict is not reported as landed: the
/// store answered `404` for the hash before the repeat, so nothing shows
/// the repeat restored the content. The write is `Transient`, says the
/// path may still list the content, uploads nothing further and deletes
/// nothing, and the event is `warn`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeat_whose_check_gives_no_verdict_is_not_reported_as_landed() {
    const PATH: &str = "unserved/repeat-unchecked.bin";
    let capture = ProcessLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let bytes = payload(74);
    let hash = learn_hash(&layer, &hub, &cas, &bytes).await;
    hub.script_hub(checked_write_routes(present(
        PATH,
        bytes.len() as u64,
        &hash,
    )));
    cas.script_reconstructions(&[404, 503]);

    let err = write_bytes(&layer, PATH, &bytes).await.unwrap_err();

    assert_eq!(err.code(), ErrorCode::Transient, "{err}");
    assert_eq!(err.message(), UNSERVED_MAYBE_LISTED);
    assert_eq!(
        wire(&hub.hub_captures()),
        [
            "POST /api/buckets/acme/demo/batch",
            "POST /api/buckets/acme/demo/batch",
        ],
        "the write and one repeat; no lookup, no delete"
    );
    assert_eq!(
        cas_wire(&cas.captures()),
        [
            "POST /v2/shards",
            "GET /v1/reconstructions",
            ROUTE_ASK,
            "POST /v2/shards",
            "GET /v1/reconstructions",
        ],
        "one repeat and no further upload"
    );
    let events = served_events(&capture, PATH);
    let failed: Vec<_> = events
        .iter()
        .filter(|event| event.field("served.left").is_some())
        .collect();
    assert_eq!(failed.len(), 1, "{events:?}");
    assert_eq!(failed[0].level(), tracing::Level::WARN);
    assert_eq!(failed[0].field_text("served.repeats"), Some("1"));
    assert_eq!(failed[0].field_text("served.left"), Some("MaybeBound"));
}

/// The hash does not tell a write's object from one another writer bound
/// with the same bytes, and that writer's upload makes the store hold the
/// content again. So the store is asked once more, beside the lookup,
/// before the delete: a streamed write whose content the store answers `404` for
/// after the batch and holds at that ask sends no delete and is `Ok`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn content_the_store_holds_at_the_check_before_the_removal_is_not_removed() {
    const PATH: &str = "served/before-removal.bin";
    let capture = ProcessLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let bytes = payload(69);
    let hash = learn_hash(&layer, &hub, &cas, &bytes).await;
    hub.script_hub(checked_write_routes(present(
        PATH,
        bytes.len() as u64,
        &hash,
    )));
    cas.script_reconstructions(&[404]);

    let written = write(
        &layer,
        PATH,
        stream_of(vec![bytes.clone()]),
        WriteOptions::default(),
        None,
    )
    .await
    .unwrap();

    assert_eq!(written.info.etag.as_deref(), Some(hash.as_str()));
    assert_eq!(
        wire(&hub.hub_captures()),
        [
            "POST /api/buckets/acme/demo/batch",
            "POST /api/buckets/acme/demo/paths-info",
            "POST /api/buckets/acme/demo/paths-info",
        ],
        "the batch, the lookup, the read-back; no delete"
    );
    assert_eq!(
        served_checks(&cas)
            .iter()
            .map(|check| check.status)
            .collect::<Vec<_>>(),
        [404, 200]
    );
    assert_eq!(shard_registrations(&cas.captures()), 1, "one upload");
    let events = served_events(&capture, PATH);
    assert!(
        events.iter().any(|event| {
            event.level() == tracing::Level::DEBUG
                && event.message()
                    == Some(
                        "huggingface bucket write: the store holds the content at the check \
                         before the removal; the write stands",
                    )
        }),
        "{events:?}"
    );
    assert!(
        events
            .iter()
            .all(|event| event.field("served.left").is_none()),
        "the write did not fail: {events:?}"
    );
}

/// A repeat that fails does not hide its failure behind `Transient`. A
/// write of bytes whose content the store does not hold and whose repeated
/// `addFile` line the Hub refuses removes the object it bound and answers
/// with the repeat's code and message after the sentence saying what was
/// found and left; the Hub's text is in neither. The event is `warn`: the
/// write was repeated and still failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeat_that_fails_gives_the_write_its_code_and_message() {
    const PATH: &str = "unserved/repeat-refused.bin";
    let capture = ProcessLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let bytes = payload(70);
    let hash = learn_hash(&layer, &hub, &cas, &bytes).await;
    let accepted = || json_response(200, &batch_result_json(true, 1, 1, &[]));
    hub.script_hub(vec![
        Route::sequence(
            "POST",
            BUCKET_BATCH,
            vec![accepted(), refused_line(PATH, SECRET_TEXT), accepted()],
        ),
        present(PATH, bytes.len() as u64, &hash),
    ]);
    cas.script_reconstructions(&[404, 404]);

    let err = write_bytes(&layer, PATH, &bytes).await.unwrap_err();

    assert_eq!(err.code(), ErrorCode::Internal, "{err}");
    assert_eq!(
        err.message(),
        format!(
            "{UNSERVED_NOTHING_LEFT}; the repeat this write made failed: Hugging Face reported \
             the Storage Bucket write of this path as failed"
        )
    );
    assert!(!err.message().contains(SECRET_TEXT));
    let captures = hub.hub_captures();
    let posted = batches(&captures);
    assert_eq!(posted.len(), 3, "{:?}", wire(&captures));
    assert_eq!(
        batch_line(posted[2]),
        json!({ "type": "deleteFile", "path": PATH })
    );
    assert_eq!(shard_registrations(&cas.captures()), 2, "one repeat");
    let events = served_events(&capture, PATH);
    let failed: Vec<_> = events
        .iter()
        .filter(|event| event.field("served.left").is_some())
        .collect();
    assert_eq!(failed.len(), 1, "{events:?}");
    assert_eq!(failed[0].level(), tracing::Level::WARN);
    assert_eq!(failed[0].field_text("served.repeats"), Some("1"));
    assert_eq!(failed[0].field_text("served.left"), Some("Removed"));
}

/// A failed repeat keeps its typed context as well as its code and
/// message. A write of bytes whose repeated batch the Hub answers `401`
/// is `AuthRequired` with the `Auth` context and the reason a first batch
/// refused that way carries, so the connection treats it the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeat_the_hub_refuses_with_401_keeps_its_auth_context() {
    const PATH: &str = "unserved/repeat-unauthorized.bin";
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let bytes = payload(78);
    let hash = learn_hash(&layer, &hub, &cas, &bytes).await;
    let accepted = || json_response(200, &batch_result_json(true, 1, 1, &[]));
    hub.script_hub(vec![
        Route::sequence(
            "POST",
            BUCKET_BATCH,
            vec![accepted(), status_response(401), accepted()],
        ),
        present(PATH, bytes.len() as u64, &hash),
    ]);
    cas.script_reconstructions(&[404, 404]);

    let err = write_bytes(&layer, PATH, &bytes).await.unwrap_err();

    assert_eq!(err.code(), ErrorCode::AuthRequired, "{err}");
    assert_eq!(
        err.message(),
        format!(
            "{UNSERVED_NOTHING_LEFT}; the repeat this write made failed: Hugging Face request \
             requires authentication (HTTP 401)"
        )
    );
    assert!(
        matches!(
            err.context(),
            Some(ErrorContext::Auth { reason: Some(reason), .. }) if reason == "hf_unauthorized"
        ),
        "the repeat's context: {:?}",
        err.context()
    );
    let captures = hub.hub_captures();
    assert_eq!(batches(&captures).len(), 3, "{:?}", wire(&captures));
}

/// A local file that is uploaded again is read again, so the repeated
/// `addFile` line carries the modification time the file has then, and so
/// does the result. The file's time is moved while the first check is
/// held: the first line carries the earlier time and the repeat's the
/// later one. A bytes write repeats with the time it began with (the
/// repaired-write test above compares its two lines).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeated_local_file_write_carries_the_time_the_file_has_then() {
    const PATH: &str = "repaired/file-touched.bin";
    const FIRST_MS: u64 = 1_700_000_000_000;
    const SECOND_MS: u64 = FIRST_MS + 5_000;
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let bytes = payload(79);
    let hash = learn_hash(&layer, &hub, &cas, &bytes).await;
    let scratch = Scratch::new("bucket-writes-repeat-mtime");
    let file = scratch.file("a.bin", &bytes);
    let set_modified = |millis: u64| {
        std::fs::File::options()
            .write(true)
            .open(&file)
            .and_then(|handle| handle.set_modified(UNIX_EPOCH + Duration::from_millis(millis)))
            .expect("the scratch file's time is set");
    };
    set_modified(FIRST_MS);
    // The read-back shows nothing, so the result is built from what the
    // write committed.
    hub.script_hub(checked_write_routes(absent()));
    cas.script_reconstructions(&[404]);
    let hold = cas.hold_reconstructions();
    let writing = tokio::spawn({
        let layer = layer.clone();
        let file = file.clone();
        async move {
            write(
                &layer,
                PATH,
                Body::LocalFile(file),
                WriteOptions::default(),
                None,
            )
            .await
        }
    });
    hold.wait_requested().await;
    set_modified(SECOND_MS);
    hold.release();

    let written = writing.await.unwrap().unwrap();

    let captures = hub.hub_captures();
    let posted = batches(&captures);
    assert_eq!(posted.len(), 2, "{:?}", wire(&captures));
    let (first, second) = (batch_line(posted[0]), batch_line(posted[1]));
    assert_eq!(first["mtime"].as_u64(), Some(FIRST_MS), "{first}");
    assert_eq!(
        second["mtime"].as_u64(),
        Some(SECOND_MS),
        "the repeat carries the file's time as it is then: {second}"
    );
    assert_eq!(second["xetHash"], hash.as_str());
    assert_eq!(
        written.info.mtime,
        Some(UNIX_EPOCH + Duration::from_millis(SECOND_MS)),
        "the result reports the time the bound line carried"
    );
}

/// A caller that cancels while the check is unanswered gets the landed
/// write at once: the batch was accepted, so the write is `Ok`, nothing is
/// uploaded again or deleted, and one `debug` event says the check was
/// cancelled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancellation_during_the_check_leaves_the_write_landed() {
    const PATH: &str = "served/cancelled.bin";
    let capture = ProcessLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let bytes = payload(71);
    let hash = learn_hash(&layer, &hub, &cas, &bytes).await;
    hub.script_hub(checked_write_routes(present(
        PATH,
        bytes.len() as u64,
        &hash,
    )));
    let hold = cas.hold_reconstructions();
    let cancel = CancellationToken::new();
    let writing = tokio::spawn({
        let layer = layer.clone();
        let cancel = cancel.clone();
        let bytes = bytes.clone();
        async move {
            write(
                &layer,
                PATH,
                Body::Bytes(bytes),
                WriteOptions::default(),
                Some(cancel),
            )
            .await
        }
    });
    hold.wait_requested().await;
    let began = std::time::Instant::now();
    cancel.cancel();

    let written = writing.await.unwrap().unwrap();

    assert!(
        began.elapsed() < Duration::from_secs(3),
        "the write does not wait out the check's deadline: {:?}",
        began.elapsed()
    );
    assert_eq!(written.info.etag.as_deref(), Some(hash.as_str()));
    let captures = hub.hub_captures();
    assert_eq!(batches(&captures).len(), 1, "{:?}", wire(&captures));
    assert_eq!(shard_registrations(&cas.captures()), 1, "one upload");
    let events = served_events(&capture, PATH);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].level(), tracing::Level::DEBUG);
    assert_eq!(events[0].field_text("served.stage"), Some("cancelled"));
    hold.release();
}

/// A store that takes the check's request and never answers holds a landed
/// write for the check's own deadline of five seconds, not for the thirty
/// an API call is given: the write is `Ok` and the check is no verdict.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unanswered_check_ends_at_the_checks_own_deadline() {
    const PATH: &str = "served/unanswered.bin";
    let capture = ProcessLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let bytes = payload(72);
    let hash = learn_hash(&layer, &hub, &cas, &bytes).await;
    hub.script_hub(checked_write_routes(present(
        PATH,
        bytes.len() as u64,
        &hash,
    )));
    let hold = cas.hold_reconstructions();

    let began = std::time::Instant::now();
    let written = write_bytes(&layer, PATH, &bytes).await.unwrap();
    let elapsed = began.elapsed();
    hold.release();

    assert!(
        elapsed >= Duration::from_secs(5) && elapsed < Duration::from_secs(20),
        "the check's deadline, not the API deadline: {elapsed:?}"
    );
    assert_eq!(written.info.etag.as_deref(), Some(hash.as_str()));
    assert_eq!(served_checks(&cas).len(), 1);
    let events = served_events(&capture, PATH);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].field_text("served.stage"), Some("store"));
    assert_eq!(events[0].field_text("served.status"), Some("0"));
}

/// The check asks with the token the write holds while that token has not
/// expired, and with the connection's when it has: hf-xet refreshes its
/// own copy during an upload that outlasts the token, which the write's
/// copy does not follow. A write whose token expires while its shard
/// registration is held fetches a token for the check, asks the store with
/// that one, and is `Ok` on the store's answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_after_the_writes_token_expired_asks_with_a_fresh_one() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let token =
        |exp, access_token| json_response(200, &write_token_json(cas.url(), exp, access_token));
    hub.script_hub(vec![
        Route::sequence(
            "GET",
            BUCKET_WRITE_TOKEN,
            vec![
                token(now_secs() + 2, "cas-first"),
                token(far_future_exp(), "cas-second"),
                token(far_future_exp(), "cas-third"),
            ],
        ),
        batch_accepted_route(),
        absent(),
    ]);
    let hold = cas.hold_shard_registration();
    let writing = tokio::spawn({
        let layer = layer.clone();
        async move { write_bytes(&layer, FILE_PATH, &payload(73)).await }
    });
    hold.wait_requested().await;
    tokio::time::sleep(Duration::from_millis(3_100)).await;
    hold.release();

    writing.await.unwrap().unwrap();

    let captures = hub.hub_captures();
    assert_eq!(
        token_gets(&captures).len(),
        3,
        "the plugin's, hf-xet's refresh, and the check's: {:?}",
        wire(&captures)
    );
    let checks = served_checks(&cas);
    assert_eq!(checks.len(), 1);
    assert_eq!(
        checks[0].header("authorization"),
        Some("Bearer cas-third"),
        "the expired token is not what the store is asked with"
    );
    assert_eq!(checks[0].status, 200);
}

/// The check's deadline covers the fetch of a token as well as the ask. A
/// write whose token expired during its upload, and whose token route then
/// does not answer, is held for the check's five seconds and no longer: it
/// is `Ok`, the store is not asked, and the event names the grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_fetch_for_the_check_ends_at_the_checks_own_deadline() {
    let capture = ProcessLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let token =
        |exp, access_token| json_response(200, &write_token_json(cas.url(), exp, access_token));
    hub.script_hub(vec![
        Route::sequence(
            "GET",
            BUCKET_WRITE_TOKEN,
            vec![
                token(now_secs() + 2, "cas-first"),
                token(far_future_exp(), "cas-second"),
            ],
        ),
        batch_accepted_route(),
        absent(),
    ]);
    let hold = cas.hold_shard_registration();
    let writing = tokio::spawn({
        let layer = layer.clone();
        async move { write_bytes(&layer, FILE_PATH, &payload(75)).await }
    });
    hold.wait_requested().await;
    tokio::time::sleep(Duration::from_millis(3_100)).await;
    // The upload's own refresh is behind it; the next fetch is the check's.
    let gate = ResponseGate::new();
    hub.script_hub(vec![
        Route::held(
            "GET",
            BUCKET_WRITE_TOKEN,
            token(far_future_exp(), "cas-third"),
            &gate,
        ),
        batch_accepted_route(),
        absent(),
    ]);
    let began = std::time::Instant::now();
    hold.release();

    let written = writing.await.unwrap();
    let elapsed = began.elapsed();
    gate.release();

    written.unwrap();
    assert!(
        elapsed >= Duration::from_secs(5) && elapsed < Duration::from_secs(20),
        "the check's deadline, not the API deadline: {elapsed:?}"
    );
    assert_eq!(served_checks(&cas).len(), 0, "no token, no ask");
    let events = served_events(&capture, FILE_PATH);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].level(), tracing::Level::DEBUG);
    assert_eq!(events[0].field_text("served.stage"), Some("grant"));
}

/// Before a removal the lookup and the ask of the store are sent together,
/// so that neither answer is older at the delete than the other request
/// took: with the lookup's answer held, the store has already been asked
/// again. The delete follows only once both have answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_lookup_and_the_ask_before_a_removal_are_sent_together() {
    const PATH: &str = "unserved/together.bin";
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let bytes = payload(76);
    let hash = learn_hash(&layer, &hub, &cas, &bytes).await;
    let gate = ResponseGate::new();
    hub.script_hub(vec![
        batch_accepted_route(),
        Route::held(
            "POST",
            BUCKET_PATHS_INFO,
            json_response(
                200,
                &json!([bucket_file_entry(PATH, bytes.len() as u64, &hash)]),
            ),
            &gate,
        ),
    ]);
    cas.clear();
    cas.script_reconstructions(&[404, 404]);
    let writing = tokio::spawn({
        let layer = layer.clone();
        let bytes = bytes.clone();
        async move {
            write(
                &layer,
                PATH,
                stream_of(vec![bytes]),
                WriteOptions::default(),
                None,
            )
            .await
        }
    });
    tokio::task::spawn_blocking({
        let gate = gate.clone();
        move || gate.wait_requested()
    })
    .await
    .unwrap();

    let asked_again = tokio::time::timeout(Duration::from_secs(10), async {
        while route_asks(&cas).len() < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        asked_again.is_ok(),
        "the store is asked while the lookup is unanswered: {:?}",
        cas_wire(&cas.captures())
    );
    assert_eq!(
        batches(&hub.hub_captures()).len(),
        1,
        "nothing is deleted before the lookup answers"
    );
    gate.release();

    let err = writing.await.unwrap().unwrap_err();
    assert_eq!(err.message(), UNSERVED_NOTHING_LEFT);
    assert_eq!(batches(&hub.hub_captures()).len(), 2, "then the delete");
}
