// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Repository writes of a streamed body through the Hugging Face layer,
//! driven against a mock Hub and a mock Xet store (CAS).
//!
//! A stream is read ahead [`REPOSITORY_STREAM_PREFIX_BYTES`]. One that ends
//! within them is written as its bytes are: the small-case tests compare its
//! wire, request for request, with the wire of a `Body::Bytes` write of the
//! same content. One that outruns them is uploaded to the Xet store as it
//! is read and committed as one `lfsFile` line: the large-case tests pin the
//! order of its requests (`preupload`, the destination at the branch head,
//! the write token, the upload, the commit), that no Git LFS batch is sent,
//! that every refusal the Hub can give before the upload is given before a
//! byte past the read-ahead is pulled, the `412` re-arm, the lost-answer
//! rules, what a source error leaves behind, where a cancel is honoured and
//! where it is not (a Xet commit and a Hub commit in flight are settled),
//! the write token's route, cache and refresh, and that no answer of the
//! plugin's own is `Unsupported` once the stream was pulled.
//!
//! A large payload is sixteen chunks of one mebibyte unless a test says
//! otherwise: the read-ahead takes eleven and the upload's own puller the
//! other five and the end, so every large write that completes moves data
//! through the hand-over between the two. Every streamed test runs on
//! `write_stream` unless it says otherwise; a test marked "both slots" runs
//! on `write` too. A pull is observed with a counter inside the stream,
//! read once the stream has been dropped.
//!
//! The store is started with [`MockCas::start_with_xorb_grants`], the xorb
//! route the Hub's store was observed to serve, unless a test names the
//! other. The committed `oid` is checked against two oracles that are
//! independent of the plugin: the SHA-256 the test computes over the bytes
//! it streamed, and the SHA-256 decoded from the shard the store received.
//!
//! The tests that reach hf-xet run on a multi-thread runtime, the shape of
//! the plugin runtime. Every test that pulls a stream past the read-ahead
//! takes a turn first ([`large_run`]), so at most four run at once.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use ovstorage_plugin::{
    Body, BodyStream, CancellationToken, ChecksumAlgorithm, ConfigValue, Connection,
    ConnectionAuthState, ConnectionKey, Error, ErrorCode, ErrorContext, IfDestExists, LayerHandle,
    ObjectKind, Request, Result, UpdateConnectionCredentialsRequest, UserMetadata, WriteOptions,
    WriteRequest, WriteResult,
};
use ovstorage_plugin_huggingface::REPOSITORY_STREAM_PREFIX_BYTES;
use ovstorage_plugin_test::{CapturedRequest, ResponseGate, Route, ScriptedResponse};
use ovstorage_test_log::ProcessLogs;
use serde_json::{Value, json};
use sha1::Digest as _;

mod support;
use support::large_run;
use support::mock_cas::{CasCapture, GRANT_HEADER, GRANT_UPLOAD_PREFIX, MockCas};
use support::mock_hub::{
    MockHub, REPO_CONFIG, Scratch, add_connection, connection_request, empty_layer, far_future_exp,
    json_body, json_response, ndjson_lines, now_secs, repo_address, repo_layer, repo_layer_with,
    token_bundle, with_header, with_last_commit, write_token_json,
};
use support::repo_hub::{
    API, BEARER, COMMIT, COMMIT_DATE, COMMIT_OID, HEAD_1, HEAD_2, HEAD_3, PREUPLOAD, REVISION,
    TOKEN, XET_WRITE_TOKEN, absent_at, assert_bearer_on_every_request, binary, classified,
    classified_as, classified_holding, commit_answers, commit_header, commits, directory_entry,
    file_entry, fresh_exp, head, head_reads, hook_crashed, ignored, landed, lfs_batches, lookups,
    moving_head, no_object_text, parent_commit, paths_info_at, preupload_answers, preuploads,
    refusal, requests, revision_not_found, stale_parent, tag_refused, token_gets,
    unreadable_answer, wire, xet_file_entry, xet_token, xet_token_answers,
};

const MIB: usize = 1024 * 1024;
/// The read-ahead: a stream of at most this many bytes is the small case.
const PREFIX: usize = REPOSITORY_STREAM_PREFIX_BYTES;
/// The chunks of a large payload, one mebibyte each.
const LARGE_CHUNKS: usize = 16;
/// How many of them the read-ahead pulls: the eleventh crosses the prefix.
const HEAD_CHUNKS: usize = 11;
/// The bytes the read-ahead holds when it hands a large payload over.
const HEAD_LEN: u64 = (HEAD_CHUNKS * MIB) as u64;
/// The bytes of a large payload.
const LARGE_LEN: u64 = (LARGE_CHUNKS * MIB) as u64;

/// The path a large stream is written to, and a small one.
const FILE_PATH: &str = "weights/model.bin";
const TEXT_PATH: &str = "docs/a.txt";
/// The summary a write without a message gives its commit.
const DEFAULT_SUMMARY: &str = "Upload weights/model.bin with ovstorage";
/// The CAS token the scripted write-token answers hand out, and the bearer
/// every request on the store's own routes must carry.
const CAS_TOKEN: &str = "cas-secret-token";
const CAS_BEARER: &str = "Bearer cas-secret-token";
/// The xet hash a scripted read-back entry carries.
const XET_HASH: &str = "5e1a736cda6b6453cc0ba6bf01717bfee7859a846f7b86fb6736e281e7da7491";
/// A SHA-256 no payload of these tests has.
const OTHER_SHA256: &str = "83f147f9702b6febbcb09a304ed0ac83fec90fba2545496d4739562aed88c0f0";
/// The empty blob.
const EMPTY_OID: &str = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391";
/// The text a scripted refusal carries, which no message may echo.
const SECRET_TEXT: &str = "SECRET HUB TEXT";
/// How long a test waits for a write to return once nothing holds it.
const WRITE_BACKSTOP: Duration = Duration::from_secs(120);

// === Oracles and payloads ===

/// The lowercase hex SHA-256 of `content`, computed here: an oracle for the
/// `oid` a streamed commit names that is independent of the plugin and of
/// hf-xet.
fn sha256_hex(content: &[u8]) -> String {
    sha2::Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The git blob id of `content`, by git's own definition.
fn git_blob_oid(content: &[u8]) -> String {
    let mut hasher = sha1::Sha1::new();
    hasher.update(format!("blob {}\0", content.len()).as_bytes());
    hasher.update(content);
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn base64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// `len` pseudo-random bytes drawn from `seed`: every write gets its own, so
/// nothing of one deduplicates against another.
fn random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state: u64 = (0x9E37_79B9_7F4A_7C15 ^ (seed << 32)) | 1;
    let mut bytes = Vec::with_capacity(len + 8);
    while bytes.len() < len {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        bytes.extend_from_slice(&state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
    }
    bytes.truncate(len);
    bytes
}

/// `len` bytes of text drawn from `seed`.
fn text_bytes(seed: u64, len: usize) -> Vec<u8> {
    random_bytes(seed, len)
        .into_iter()
        .map(|byte| b'a' + byte % 26)
        .collect()
}

/// `content` cut into chunks of `size` bytes, the last one shorter.
fn chunked(content: &[u8], size: usize) -> Vec<Vec<u8>> {
    content.chunks(size).map(<[u8]>::to_vec).collect()
}

/// `content` cut at `lengths`, in order; a zero length is an empty chunk.
fn cut(content: &[u8], lengths: &[usize]) -> Vec<Vec<u8>> {
    assert_eq!(
        lengths.iter().sum::<usize>(),
        content.len(),
        "the cuts cover the content"
    );
    let mut rest = content;
    lengths
        .iter()
        .map(|length| {
            let (chunk, tail) = rest.split_at(*length);
            rest = tail;
            chunk.to_vec()
        })
        .collect()
}

/// The sixteen-mebibyte payload drawn from `seed`.
fn large_payload(seed: u64) -> Vec<u8> {
    random_bytes(seed, LARGE_CHUNKS * MIB)
}

// === Streams ===

/// What a test learns about a stream it handed to a write: how often it was
/// asked for a chunk, the ask that answered its end included, and when it
/// was dropped.
struct Asked {
    count: Arc<AtomicUsize>,
    /// Resolves when the stream is dropped: its closure owns the sender.
    dropped: tokio::sync::oneshot::Receiver<()>,
}

impl Asked {
    /// How long the stream's drop is waited for before the test fails.
    const DROP_BACKSTOP: Duration = Duration::from_secs(10);

    /// How often the stream has been asked so far.
    fn so_far(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }

    /// Wait for the stream to be dropped and answer how often it was asked.
    /// The drop is the last moment an ask could have happened, so the count
    /// read after it is final.
    async fn in_all(self) -> usize {
        // The sender goes with the stream, so the receiver resolves with an error.
        let _ = tokio::time::timeout(Self::DROP_BACKSTOP, self.dropped)
            .await
            .expect("the write dropped the body stream");
        self.count.load(Ordering::SeqCst)
    }
}

/// `items` as a streamed body that counts every ask, with the watch that
/// reports the count.
fn observed_items(items: Vec<Result<Vec<u8>>>) -> (Body, Asked) {
    let count = Arc::new(AtomicUsize::new(0));
    let (held, dropped) = tokio::sync::oneshot::channel::<()>();
    let counted = count.clone();
    let mut items = items.into_iter();
    let body = Body::Stream(BodyStream::from_iter(std::iter::from_fn(move || {
        let _held = &held;
        counted.fetch_add(1, Ordering::SeqCst);
        items.next()
    })));
    (body, Asked { count, dropped })
}

/// `chunks` as a streamed body that counts every ask.
fn observed(chunks: Vec<Vec<u8>>) -> (Body, Asked) {
    observed_items(chunks.into_iter().map(Ok).collect())
}

/// `chunks` as a streamed body nobody watches.
fn stream_of(chunks: Vec<Vec<u8>>) -> Body {
    Body::Stream(BodyStream::from_iter(chunks.into_iter().map(Ok)))
}

/// `content` as a watched stream of one-mebibyte chunks.
fn large_stream(content: &[u8]) -> (Body, Asked) {
    observed(chunked(content, MIB))
}

/// A stream that counts every ask before panicking on it.
fn untouchable_stream() -> (Body, Asked) {
    let count = Arc::new(AtomicUsize::new(0));
    let (held, dropped) = tokio::sync::oneshot::channel::<()>();
    let counted = count.clone();
    let body = Body::Stream(BodyStream::from_iter(std::iter::from_fn(
        move || -> Option<Result<Vec<u8>>> {
            let _held = &held;
            counted.fetch_add(1, Ordering::SeqCst);
            panic!("the body stream was pulled")
        },
    )));
    (body, Asked { count, dropped })
}

// === Layer calls ===

/// The slot a write is sent through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    Write,
    WriteStream,
}

const BOTH_SLOTS: [Slot; 2] = [Slot::Write, Slot::WriteStream];

async fn send(
    layer: &LayerHandle,
    slot: Slot,
    path: &str,
    body: Body,
    options: WriteOptions,
    cancel: Option<CancellationToken>,
) -> Result<WriteResult> {
    let request = Request::new(WriteRequest {
        address: repo_address(path),
        body,
        options,
    });
    match slot {
        Slot::Write => layer.write(request, cancel).await,
        Slot::WriteStream => layer.write_stream(request, cancel).await,
    }
}

/// `write_stream` of `body` to [`FILE_PATH`].
async fn stream_to(layer: &LayerHandle, body: Body, options: WriteOptions) -> Result<WriteResult> {
    send(layer, Slot::WriteStream, FILE_PATH, body, options, None).await
}

/// [`stream_to`] spawned as a task, so a test can act while it is pending.
fn spawn_stream_to(
    layer: &LayerHandle,
    body: Body,
    options: WriteOptions,
    cancel: Option<CancellationToken>,
) -> tokio::task::JoinHandle<Result<WriteResult>> {
    let layer = layer.clone();
    tokio::spawn(
        async move { send(&layer, Slot::WriteStream, FILE_PATH, body, options, cancel).await },
    )
}

fn fail_if_exists() -> WriteOptions {
    WriteOptions {
        if_dest: IfDestExists::Fail,
        ..WriteOptions::default()
    }
}

fn match_etag(etag: &str) -> WriteOptions {
    WriteOptions {
        if_dest: IfDestExists::MatchEtag(etag.to_string()),
        ..WriteOptions::default()
    }
}

fn with_size_hint(size_hint: Option<u64>) -> WriteOptions {
    WriteOptions {
        size_hint,
        ..WriteOptions::default()
    }
}

// === Hub scripts ===

/// A mock Hub, a mock store that grants xorb uploads, and a layer with one
/// tokened repository connection on `main`.
struct Stage {
    hub: MockHub,
    cas: MockCas,
    layer: LayerHandle,
}

/// A stage whose store grants xorb uploads, as the Hub's store does.
async fn stage() -> Stage {
    stage_on(MockCas::start_with_xorb_grants()).await
}

async fn stage_on(cas: MockCas) -> Stage {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    Stage { hub, cas, layer }
}

/// `GET xet-write-token/main` answering a far-future token naming `cas`.
fn token_route(cas: &MockCas) -> Route {
    xet_token_answers(vec![xet_token(cas.url(), far_future_exp(), CAS_TOKEN)])
}

/// `POST preupload/main` classing [`FILE_PATH`] as `lfs` at [`HEAD_1`].
fn lfs_preupload() -> Route {
    preupload_answers(vec![classified(FILE_PATH, HEAD_1)])
}

/// `POST paths-info/{COMMIT_OID}` answering the entry a streamed commit
/// leaves, as the Hub spells it with its last-commit facts.
fn read_back(sha256: &str, size: u64) -> Route {
    lookups(
        COMMIT_OID,
        vec![vec![with_last_commit(
            xet_file_entry(FILE_PATH, sha256, size, XET_HASH),
            COMMIT_OID,
            DEFAULT_SUMMARY,
            COMMIT_DATE,
        )]],
    )
}

/// The routes an unguarded large stream to [`FILE_PATH`] lands on: the path
/// classed `lfs`, the head at [`HEAD_1`] with nothing at the path, a write
/// token naming `cas`, a commit that lands, and a read-back that finds
/// nothing, so the result is built from the committed facts.
fn landing_routes(cas: &MockCas) -> Vec<Route> {
    vec![
        lfs_preupload(),
        head(HEAD_1),
        absent_at(HEAD_1),
        token_route(cas),
        commit_answers(vec![landed()]),
        absent_at(COMMIT_OID),
    ]
}

/// `routes` with the route of `replacement`'s method and path replaced.
fn replacing(mut routes: Vec<Route>, replacement: Route) -> Vec<Route> {
    let at = routes
        .iter()
        .position(|route| {
            route.method == replacement.method && route.path_prefix == replacement.path_prefix
        })
        .unwrap_or_else(|| {
            panic!(
                "no route for {} {}",
                replacement.method, replacement.path_prefix
            )
        });
    routes[at] = replacement;
    routes
}

/// A refusal of `status` carrying [`SECRET_TEXT`] in its header and body.
fn status_answer(status: u16) -> ScriptedResponse {
    refusal(status, SECRET_TEXT, SECRET_TEXT)
}

/// The head answer `GET revision/main` gives for `sha`.
fn head_answer(sha: &str) -> ScriptedResponse {
    json_response(200, &json!({ "sha": sha }))
}

/// A paths-info answer listing `entries`.
fn entries_answer(entries: Vec<Value>) -> ScriptedResponse {
    json_response(200, &Value::Array(entries))
}

// === Capture queries ===

/// The Hub wire of an unguarded large stream up to its upload.
fn wire_before_upload() -> Vec<String> {
    vec![
        format!("POST {PREUPLOAD}"),
        format!("GET {REVISION}"),
        format!("POST {}", paths_info_at(HEAD_1)),
        format!("GET {XET_WRITE_TOKEN}"),
    ]
}

/// The Hub wire of an unguarded large stream that landed.
fn wire_landed() -> Vec<String> {
    let mut wire = wire_before_upload();
    wire.push(format!("POST {COMMIT}"));
    wire.push(format!("POST {}", paths_info_at(COMMIT_OID)));
    wire
}

/// The store route kind of a capture: its method and the path up to the
/// per-object segment, so a wire assertion is independent of the hashes and
/// grant ids a run produces.
fn cas_route(capture: &CasCapture) -> String {
    let segments: Vec<&str> = capture.path.split('/').filter(|s| !s.is_empty()).collect();
    let kind = match segments.as_slice() {
        ["v1", "chunks", prefix, ..] => format!("/v1/chunks/{prefix}"),
        ["v1", "xorb-grants", prefix, ..] => format!("/v1/xorb-grants/{prefix}"),
        ["v1", "xorb-commits", prefix, ..] => format!("/v1/xorb-commits/{prefix}"),
        ["v1", "xorbs", prefix, ..] => format!("/v1/xorbs/{prefix}"),
        ["grant-uploads", ..] => "/grant-uploads".to_string(),
        _ => capture.path.clone(),
    };
    format!("{} {kind}", capture.method)
}

/// The store's wire without the global-dedup probes, which hf-xet sends
/// when it chooses to and which carry nothing of the upload.
fn cas_wire(captures: &[CasCapture]) -> Vec<String> {
    captures
        .iter()
        .map(cas_route)
        .filter(|route| route != "GET /v1/chunks/default")
        .collect()
}

/// How many shard registrations have reached the store.
fn shard_registrations(cas: &MockCas) -> usize {
    cas.captures()
        .iter()
        .filter(|capture| capture.path.ends_with("/shards"))
        .count()
}

/// How many requests carrying a xorb's bytes have reached the store, on
/// either route.
fn xorb_uploads(cas: &MockCas) -> usize {
    cas.captures()
        .iter()
        .filter(|capture| capture.is_grant_upload() || capture.is("POST", "/v1/xorbs/"))
        .count()
}

/// The one line a streamed commit carries beside its header: an `lfsFile`
/// naming `path` by `oid` and `size`.
fn assert_lfs_file_line(commit: &CapturedRequest, path: &str, oid: &str, size: u64) {
    assert_eq!(
        commit.header("content-type"),
        Some("application/x-ndjson"),
        "a commit is NDJSON"
    );
    let lines = ndjson_lines(commit);
    assert_eq!(lines.len(), 2, "a header and one file line: {lines:?}");
    assert_eq!(
        lines[1],
        json!({ "key": "lfsFile", "value": {
            "path": path, "algo": "sha256", "oid": oid, "size": size
        } }),
        "the commit names the uploaded object and carries no bytes"
    );
}

/// No request of a streamed write reaches the Git LFS batch endpoint.
fn assert_no_lfs_batch(captures: &[CapturedRequest]) {
    assert!(
        lfs_batches(captures).is_empty(),
        "a streamed write sends no LFS batch: {:?}",
        wire(captures)
    );
    assert!(
        captures
            .iter()
            .all(|capture| !capture.path.contains("/info/lfs/")),
        "nothing reaches the LFS endpoints: {:?}",
        wire(captures)
    );
}

/// Every request on the store's own routes carries the CAS token and names
/// its session; the upload to a grant's URL carries the grant's header and
/// no `Authorization`; no store request carries the Hub bearer.
fn assert_cas_credentials(captures: &[CasCapture], cas_bearer: &str) {
    assert!(!captures.is_empty(), "the store was reached");
    for capture in captures {
        assert_ne!(
            capture.header("authorization"),
            Some(BEARER),
            "{} {}: the Hub bearer never reaches the store",
            capture.method,
            capture.path
        );
        if capture.is_grant_upload() {
            assert_eq!(
                capture.header("authorization"),
                None,
                "{}: the upload to a grant's URL carries no store token",
                capture.path
            );
            assert_eq!(
                capture.header(GRANT_HEADER),
                capture.path.strip_prefix(GRANT_UPLOAD_PREFIX),
                "{}: the upload carries the header its grant asked for",
                capture.path
            );
        } else {
            assert_eq!(
                capture.header("authorization"),
                Some(cas_bearer),
                "{} {}: the store's own routes see the CAS token",
                capture.method,
                capture.path
            );
            assert!(
                capture
                    .header("x-xet-session-id")
                    .is_some_and(|id| !id.is_empty()),
                "{} {}: every request on the store's own routes names its session",
                capture.method,
                capture.path
            );
        }
    }
}

/// Two capture lists are the same wire: the same requests in the same
/// order, each with the same method, path, content type and body.
fn assert_same_wire(what: &str, bytes: &[CapturedRequest], stream: &[CapturedRequest]) {
    assert_eq!(wire(bytes), wire(stream), "{what}: the same requests");
    for (sent, streamed) in bytes.iter().zip(stream) {
        assert_eq!(
            sent.header("content-type"),
            streamed.header("content-type"),
            "{what}: {} {}",
            sent.method,
            sent.path
        );
        // Not `assert_eq!`: a body can be megabytes of base64.
        assert!(
            sent.body == streamed.body,
            "{what}: {} {} carries another body ({} and {} bytes)",
            sent.method,
            sent.path,
            sent.body.len(),
            streamed.body.len()
        );
    }
}

/// What one write on a stage of its own left behind.
struct Sent {
    outcome: Result<WriteResult>,
    captures: Vec<CapturedRequest>,
    cas_hits: usize,
}

/// One write of `body` on a new stage scripted with `routes`.
async fn sent(routes: &[Route], slot: Slot, path: &str, body: Body, options: WriteOptions) -> Sent {
    let stage = stage().await;
    stage.hub.script_hub(routes.to_vec());
    let outcome = send(&stage.layer, slot, path, body, options, None).await;
    Sent {
        outcome,
        captures: stage.hub.hub_captures(),
        cas_hits: stage.cas.hits(),
    }
}

/// A small stream never asks for a write token and never reaches the store.
fn assert_stayed_off_the_store(what: &str, sent: &Sent) {
    assert!(
        token_gets(&sent.captures).is_empty(),
        "{what}: no write token is asked for: {:?}",
        wire(&sent.captures)
    );
    assert_eq!(sent.cas_hits, 0, "{what}: the store is never reached");
}

/// The sentence a status of the shared table maps to.
fn table_sentence(status: u16) -> &'static str {
    match status {
        405 => "Hugging Face method not allowed",
        413 => "Hugging Face refused the request as too large (HTTP 413)",
        418 => "unsupported Hugging Face response status 418",
        other => panic!("no cell scripts {other}"),
    }
}

/// The answer a streamed write gives, once its stream was pulled, for a
/// refusal the plugin would otherwise code `Unsupported`: `Internal`, the
/// plugin's sentence around `inner`, and nothing of the scripted text.
fn assert_recoded(what: &str, error: &Error, inner: &str) {
    assert_ne!(error.code(), ErrorCode::Unsupported, "{what}: {error:?}");
    assert_eq!(error.code(), ErrorCode::Internal, "{what}: {error:?}");
    assert_eq!(
        error.message(),
        format!(
            "Hugging Face answered a streamed write, after its stream was read, with a refusal \
             this plugin does not expect there ({inner})"
        ),
        "{what}"
    );
    assert!(
        !format!("{error:?}").contains(SECRET_TEXT),
        "{what}: the answer carries none of the Hub's text: {error:?}"
    );
}

// === The small case: a stream that ends within the read-ahead ===

/// `POST preupload/main` classing `path` as a regular blob.
fn regular_preupload(path: &str) -> Route {
    preupload_answers(vec![classified_as(path, HEAD_1, "regular")])
}

/// `POST paths-info/{COMMIT_OID}` answering the regular file a commit left
/// at `path`, with its last-commit facts.
fn regular_read_back(path: &str, content: &[u8]) -> Route {
    lookups(
        COMMIT_OID,
        vec![vec![with_last_commit(
            file_entry(path, &git_blob_oid(content), content.len() as u64),
            COMMIT_OID,
            &format!("Upload {path} with ovstorage"),
            COMMIT_DATE,
        )]],
    )
}

/// The routes an unguarded write of regular `content` to `path` lands on.
fn regular_routes(path: &str, content: &[u8]) -> Vec<Route> {
    vec![
        regular_preupload(path),
        commit_answers(vec![landed()]),
        regular_read_back(path, content),
    ]
}

/// A stream the Hub classes as a regular file is the bytes write of the
/// same content, on `write` and on `write_stream` (both slots): the same
/// `preupload` with the stream's real size and leading bytes, the same
/// inline commit, the same read-back, and an equal result. The stream's
/// chunking, an empty chunk included, leaves no trace on the wire. No write
/// token is asked for and the store is never reached.
#[tokio::test]
async fn a_small_stream_the_hub_classes_as_regular_sends_the_wire_of_the_bytes_write() {
    let content = text_bytes(1, 3000);
    let routes = regular_routes(TEXT_PATH, &content);
    let bytes = sent(
        &routes,
        Slot::Write,
        TEXT_PATH,
        Body::Bytes(content.clone()),
        WriteOptions::default(),
    )
    .await;
    let written = bytes.outcome.as_ref().expect("the bytes write lands");
    assert_eq!(
        wire(&bytes.captures),
        [
            format!("POST {PREUPLOAD}"),
            format!("POST {COMMIT}"),
            format!("POST {}", paths_info_at(COMMIT_OID)),
        ]
    );

    for slot in BOTH_SLOTS {
        let what = format!("{slot:?}");
        let (body, asked) = observed(cut(&content, &[1000, 0, 1500, 500]));
        let stream = sent(&routes, slot, TEXT_PATH, body, WriteOptions::default()).await;
        let streamed = stream
            .outcome
            .as_ref()
            .unwrap_or_else(|err| panic!("{what}: {err:?}"));

        assert_same_wire(&what, &bytes.captures, &stream.captures);
        assert_eq!(streamed, written, "{what}: the result of the bytes write");
        assert_eq!(
            streamed.info.etag.as_deref(),
            Some(&*git_blob_oid(&content))
        );
        assert_eq!(
            json_body(&stream.captures[0]),
            json!({ "files": [{
                "path": TEXT_PATH, "size": 3000, "sample": base64(&content[..512])
            }] }),
            "{what}: the stream's real size and its leading bytes are classified"
        );
        assert_eq!(
            ndjson_lines(&stream.captures[1])[1],
            json!({ "key": "file", "value": {
                "path": TEXT_PATH, "content": base64(&content), "encoding": "base64"
            } }),
            "{what}: the commit carries the stream's bytes inline"
        );
        assert_eq!(
            asked.in_all().await,
            5,
            "{what}: four chunks and the end, once through"
        );
        assert_stayed_off_the_store(&what, &stream);
    }
}

/// A guarded small stream is the guarded bytes write: the head is read, the
/// destination looked up there, and the commit names that head as
/// `parentCommit`, for the stream as for the bytes.
#[tokio::test]
async fn a_small_guarded_stream_sends_the_wire_of_the_guarded_bytes_write() {
    let content = text_bytes(2, 3000);
    let routes = vec![
        regular_preupload(TEXT_PATH),
        head(HEAD_1),
        absent_at(HEAD_1),
        commit_answers(vec![landed()]),
        regular_read_back(TEXT_PATH, &content),
    ];
    let bytes = sent(
        &routes,
        Slot::Write,
        TEXT_PATH,
        Body::Bytes(content.clone()),
        fail_if_exists(),
    )
    .await;
    let stream = sent(
        &routes,
        Slot::WriteStream,
        TEXT_PATH,
        stream_of(cut(&content, &[1, 2998, 1])),
        fail_if_exists(),
    )
    .await;

    assert_eq!(
        stream.outcome.as_ref().expect("the stream lands"),
        bytes.outcome.as_ref().expect("the bytes write lands")
    );
    assert_eq!(
        wire(&stream.captures),
        [
            format!("POST {PREUPLOAD}"),
            format!("GET {REVISION}"),
            format!("POST {}", paths_info_at(HEAD_1)),
            format!("POST {COMMIT}"),
            format!("POST {}", paths_info_at(COMMIT_OID)),
        ]
    );
    assert_same_wire("Fail on an absent path", &bytes.captures, &stream.captures);
    for (what, captures) in [("bytes", &bytes.captures), ("stream", &stream.captures)] {
        let posted = commits(captures);
        assert_eq!(posted.len(), 1, "{what}");
        assert_eq!(
            parent_commit(posted[0]).as_deref(),
            Some(HEAD_1),
            "{what}: the commit is pinned to the head the precondition was judged at"
        );
    }
    assert_stayed_off_the_store("stream", &stream);
}

/// A small stream of the bytes the path already holds is elided as the
/// bytes write is: `preupload` reports the content's git blob id, the entry
/// at the head still carries it, and no commit is sent.
#[tokio::test]
async fn a_small_stream_of_bytes_already_at_the_path_is_elided_like_the_bytes_write() {
    let content = text_bytes(3, 3000);
    let oid = git_blob_oid(&content);
    let routes = vec![
        preupload_answers(vec![json_response(
            200,
            &json!({
                "files": [{
                    "path": TEXT_PATH, "uploadMode": "regular", "shouldIgnore": false, "oid": oid,
                }],
                "commitOid": HEAD_1,
            }),
        )]),
        head(HEAD_1),
        lookups(HEAD_1, vec![vec![file_entry(TEXT_PATH, &oid, 3000)]]),
        commit_answers(vec![landed()]),
    ];
    let bytes = sent(
        &routes,
        Slot::Write,
        TEXT_PATH,
        Body::Bytes(content.clone()),
        WriteOptions::default(),
    )
    .await;
    let stream = sent(
        &routes,
        Slot::WriteStream,
        TEXT_PATH,
        stream_of(chunked(&content, 700)),
        WriteOptions::default(),
    )
    .await;

    let elided = stream.outcome.as_ref().expect("the stream is elided");
    assert_eq!(
        elided,
        bytes.outcome.as_ref().expect("the bytes are elided")
    );
    assert_eq!(elided.info.etag.as_deref(), Some(&*oid));
    assert_eq!(
        elided.info.version.as_deref(),
        Some(HEAD_1),
        "the result is the entry at the head that was read"
    );
    assert_eq!(
        wire(&stream.captures),
        [
            format!("POST {PREUPLOAD}"),
            format!("GET {REVISION}"),
            format!("POST {}", paths_info_at(HEAD_1)),
        ]
    );
    assert_same_wire("elided", &bytes.captures, &stream.captures);
    assert!(
        commits(&stream.captures).is_empty(),
        "nothing is committed for bytes the path already holds"
    );
    assert_stayed_off_the_store("stream", &stream);
}

/// A stream of no bytes commits an empty inline file whatever the Hub
/// classes the path as, and never reaches the store: a stream of no chunks
/// and one of two empty chunks each announce size `0` with an empty sample
/// and send one `file` line of empty content.
#[tokio::test]
async fn a_zero_length_stream_commits_an_inline_empty_file_and_never_reaches_the_store() {
    let routes = vec![
        lfs_preupload(),
        commit_answers(vec![landed()]),
        lookups(
            COMMIT_OID,
            vec![vec![with_last_commit(
                file_entry(FILE_PATH, EMPTY_OID, 0),
                COMMIT_OID,
                DEFAULT_SUMMARY,
                COMMIT_DATE,
            )]],
        ),
    ];
    for (what, chunks, asks) in [
        ("no chunks", Vec::new(), 1),
        ("two empty chunks", vec![Vec::new(), Vec::new()], 3),
    ] {
        let (body, asked) = observed(chunks);
        let stream = sent(
            &routes,
            Slot::WriteStream,
            FILE_PATH,
            body,
            WriteOptions::default(),
        )
        .await;
        let result = stream
            .outcome
            .as_ref()
            .unwrap_or_else(|err| panic!("{what}: {err:?}"));

        assert_eq!(result.info.etag.as_deref(), Some(EMPTY_OID), "{what}");
        assert_eq!(result.info.size, Some(0), "{what}");
        assert_eq!(
            wire(&stream.captures),
            [
                format!("POST {PREUPLOAD}"),
                format!("POST {COMMIT}"),
                format!("POST {}", paths_info_at(COMMIT_OID)),
            ],
            "{what}"
        );
        assert_eq!(
            json_body(&stream.captures[0]),
            json!({ "files": [{ "path": FILE_PATH, "size": 0, "sample": "" }] }),
            "{what}: size zero and an empty sample"
        );
        assert_eq!(
            ndjson_lines(&stream.captures[1])[1],
            json!({ "key": "file", "value": {
                "path": FILE_PATH, "content": "", "encoding": "base64"
            } }),
            "{what}: one inline line of empty content, never an lfsFile"
        );
        assert_eq!(asked.in_all().await, asks, "{what}");
        assert_stayed_off_the_store(what, &stream);
    }
}

/// A stream of exactly the read-ahead is the small case: ten mebibytes in
/// three chunks announce their real size, are committed inline in one
/// `file` line whose content decodes to the stream's bytes, and ask for no
/// write token. The stream is asked once more than it has chunks: the ask
/// that answers its end is what tells it from a longer one.
#[tokio::test]
async fn a_stream_of_exactly_the_prefix_takes_the_bytes_path() {
    let content = text_bytes(4, PREFIX);
    let routes = vec![
        regular_preupload(FILE_PATH),
        commit_answers(vec![landed()]),
        absent_at(COMMIT_OID),
    ];
    let (body, asked) = observed(cut(&content, &[4 * MIB, 4 * MIB, 2 * MIB]));
    let stream = sent(
        &routes,
        Slot::WriteStream,
        FILE_PATH,
        body,
        WriteOptions::default(),
    )
    .await;
    let result = stream.outcome.as_ref().expect("the stream lands");

    assert_eq!(result.info.size, Some(10_485_760));
    assert_eq!(result.info.etag.as_deref(), Some(&*git_blob_oid(&content)));
    assert_eq!(
        wire(&stream.captures),
        [
            format!("POST {PREUPLOAD}"),
            format!("POST {COMMIT}"),
            format!("POST {}", paths_info_at(COMMIT_OID)),
        ]
    );
    let announced = json_body(&stream.captures[0]);
    assert_eq!(announced["files"][0]["size"], 10_485_760);
    assert_eq!(announced["files"][0]["sample"], base64(&content[..512]));
    let lines = ndjson_lines(&stream.captures[1]);
    assert_eq!(lines.len(), 2, "a header and one file line");
    assert_eq!(lines[1]["key"], "file");
    assert_eq!(lines[1]["value"]["path"], FILE_PATH);
    let inline = base64::engine::general_purpose::STANDARD
        .decode(lines[1]["value"]["content"].as_str().expect("content"))
        .expect("the inline content is base64");
    assert!(inline == content, "the commit carries the stream's bytes");
    assert_eq!(asked.in_all().await, 4, "three chunks and the end");
    assert_stayed_off_the_store("exactly the prefix", &stream);
}

/// One byte past the read-ahead is the large case: the size announced is
/// the bytes in hand, 10,485,761, with the stream's first 512 bytes as the
/// sample; one write token is fetched with the Hub bearer; the store
/// registers one shard; and the commit is one `lfsFile` line whose `oid` is
/// the SHA-256 the test computes and the SHA-256 the shard carries, with
/// the size the store registered. No Git LFS batch is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_one_byte_past_the_prefix_takes_the_xet_path() {
    let _turn = large_run().await;
    let stage = stage().await;
    stage.hub.script_hub(landing_routes(&stage.cas));
    let content = random_bytes(5, PREFIX + 1);
    let digest = sha256_hex(&content);
    let (body, asked) = observed(cut(&content, &[4 * MIB, 4 * MIB, 2 * MIB + 1]));

    let result = stream_to(&stage.layer, body, WriteOptions::default())
        .await
        .expect("the stream lands");

    assert_eq!(result.info.size, Some(10_485_761));
    assert_eq!(result.info.etag.as_deref(), Some(&*digest));
    let captures = stage.hub.hub_captures();
    assert_eq!(wire(&captures), wire_landed());
    assert_eq!(
        preuploads(&captures),
        [json!({ "files": [{
            "path": FILE_PATH, "size": 10_485_761, "sample": base64(&content[..512])
        }] })]
    );
    let gets = token_gets(&captures);
    assert_eq!(gets.len(), 1, "one write token");
    assert_eq!(gets[0].header("authorization"), Some(BEARER));
    let registered = stage.cas.registered_files();
    assert_eq!(registered.len(), 1, "one shard registration, one file");
    assert_eq!(shard_registrations(&stage.cas), 1);
    let posted = commits(&captures);
    assert_eq!(posted.len(), 1);
    assert_lfs_file_line(posted[0], FILE_PATH, &digest, 10_485_761);
    assert_eq!(
        registered[0].sha256.as_deref(),
        Some(&*digest),
        "the shard the store received carries the digest the commit names"
    );
    assert_eq!(registered[0].size, 10_485_761);
    assert_no_lfs_batch(&captures);
    assert_eq!(asked.in_all().await, 4, "three chunks and the end");
}

/// A small stream of one-byte chunks is the bytes write too: 200,000 asks
/// and the one for the end, and a wire that shows none of them.
#[tokio::test]
async fn a_small_stream_of_tiny_chunks_is_the_bytes_write_too() {
    let content = text_bytes(6, 200_000);
    let routes = regular_routes(TEXT_PATH, &content);
    let bytes = sent(
        &routes,
        Slot::Write,
        TEXT_PATH,
        Body::Bytes(content.clone()),
        WriteOptions::default(),
    )
    .await;
    let (body, asked) = observed(chunked(&content, 1));
    let stream = sent(
        &routes,
        Slot::WriteStream,
        TEXT_PATH,
        body,
        WriteOptions::default(),
    )
    .await;

    assert_eq!(
        stream.outcome.as_ref().expect("the stream lands"),
        bytes.outcome.as_ref().expect("the bytes write lands")
    );
    assert_same_wire("one-byte chunks", &bytes.captures, &stream.captures);
    assert_eq!(asked.in_all().await, 200_001);
    assert_stayed_off_the_store("one-byte chunks", &stream);
}

/// `write_stream` is the write whatever the body kind: bytes and a local
/// file sent through it leave the wire and the result they leave through
/// `write`.
#[tokio::test]
async fn write_stream_takes_bytes_and_a_local_file_as_write_does() {
    let content = text_bytes(7, 3000);
    let routes = regular_routes(TEXT_PATH, &content);
    let scratch = Scratch::new("repo-stream-writes-local");
    let file = scratch.file("a.txt", &content);
    type MakeBody<'a> = Box<dyn Fn() -> Body + 'a>;
    let bodies: [(&str, MakeBody<'_>); 2] = [
        ("bytes", Box::new(|| Body::Bytes(content.clone()))),
        ("a local file", Box::new(|| Body::LocalFile(file.clone()))),
    ];
    for (what, body) in bodies {
        let through_write = sent(
            &routes,
            Slot::Write,
            TEXT_PATH,
            body(),
            WriteOptions::default(),
        )
        .await;
        let through_stream = sent(
            &routes,
            Slot::WriteStream,
            TEXT_PATH,
            body(),
            WriteOptions::default(),
        )
        .await;
        assert_eq!(
            through_stream
                .outcome
                .as_ref()
                .unwrap_or_else(|err| panic!("{what}: {err:?}")),
            through_write
                .outcome
                .as_ref()
                .unwrap_or_else(|err| panic!("{what}: {err:?}")),
            "{what}"
        );
        assert_eq!(through_stream.captures.len(), 3, "{what}");
        assert_same_wire(what, &through_write.captures, &through_stream.captures);
        assert_stayed_off_the_store(what, &through_stream);
    }
}

// === The large case: a stream that outruns the read-ahead ===

/// A stream past the read-ahead is `preupload`, the destination read at the
/// branch head, the write token, the upload, one `lfsFile` commit and the
/// read-back, in that order, on `write` and on `write_stream` (both slots).
/// No Git LFS batch is sent. Every Hub request carries the Hub bearer. The
/// store's wire is the one the Hub's store was observed to serve: a grant,
/// the upload to the grant's URL, the grant's commit, then the shard. The
/// store's own routes see the CAS token, the upload to a grant's URL
/// carries the grant's header and no `Authorization`, and the Hub bearer
/// never reaches the store. The `oid` committed is the SHA-256 the test
/// computes and the one the shard carries; the size committed is the size
/// the store registered. An unguarded write names no `parentCommit`. The
/// stream is asked once through: sixteen chunks and the end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_stream_sends_preupload_the_reads_the_token_and_one_lfs_file_commit() {
    let _turn = large_run().await;
    for (seed, slot) in (10u64..).zip(BOTH_SLOTS) {
        let what = format!("{slot:?}");
        let stage = stage().await;
        let content = large_payload(seed);
        let digest = sha256_hex(&content);
        stage.hub.script_hub(replacing(
            landing_routes(&stage.cas),
            read_back(&digest, LARGE_LEN),
        ));
        let (body, asked) = large_stream(&content);

        let result = send(
            &stage.layer,
            slot,
            FILE_PATH,
            body,
            WriteOptions::default(),
            None,
        )
        .await
        .unwrap_or_else(|err| panic!("{what}: {err:?}"));

        let captures = stage.hub.hub_captures();
        assert_eq!(wire(&captures), wire_landed(), "{what}");
        assert_no_lfs_batch(&captures);
        assert_bearer_on_every_request(&stage.hub);
        assert_eq!(
            preuploads(&captures),
            [json!({ "files": [{
                "path": FILE_PATH, "size": HEAD_LEN, "sample": base64(&content[..512])
            }] })],
            "{what}: the bytes in hand and the stream's first bytes are announced"
        );
        assert!(captures[3].body.is_empty(), "the token GET carries no body");

        let cas_captures = stage.cas.captures();
        assert_eq!(
            cas_wire(&cas_captures),
            [
                "POST /v1/xorb-grants/default",
                "PUT /grant-uploads",
                "POST /v1/xorb-commits/default",
                "POST /v2/shards",
            ],
            "{what}: a grant, the upload to its URL, its commit, then the shard"
        );
        assert_cas_credentials(&cas_captures, CAS_BEARER);
        let statuses: Vec<u16> = cas_captures
            .iter()
            .filter(|capture| !capture.is("GET", "/v1/chunks/"))
            .map(|capture| capture.status)
            .collect();
        assert_eq!(statuses, [201, 200, 200, 200], "{what}");

        let registered = stage.cas.registered_files();
        assert_eq!(registered.len(), 1, "{what}: one file in one shard");
        let posted = commits(&captures);
        assert_eq!(posted.len(), 1, "{what}");
        assert_lfs_file_line(posted[0], FILE_PATH, &digest, LARGE_LEN);
        assert_eq!(
            registered[0].sha256.as_deref(),
            Some(&*digest),
            "{what}: the commit names the SHA-256 the shard carries"
        );
        assert_eq!(registered[0].size, 16_777_216, "{what}");
        assert_eq!(
            commit_header(posted[0]),
            json!({ "summary": DEFAULT_SUMMARY }),
            "{what}: an unguarded write names no parentCommit"
        );
        assert_eq!(
            json_body(&captures[5]),
            json!({ "paths": [FILE_PATH], "expand": true }),
            "{what}: the read-back asks for the entry's commit facts"
        );

        let info = &result.info;
        assert_eq!(info.address, repo_address(FILE_PATH), "{what}");
        assert_eq!(info.kind, ObjectKind::File, "{what}");
        assert_eq!(info.etag.as_deref(), Some(&*digest), "{what}");
        assert_eq!(info.size, Some(LARGE_LEN), "{what}");
        assert_eq!(info.version.as_deref(), Some(COMMIT_OID), "{what}");
        assert!(
            info.checksums.get(&ChecksumAlgorithm::sha256()).is_some(),
            "{what}: the read-back entry's SHA-256 is the checksum"
        );
        assert_eq!(
            asked.in_all().await,
            LARGE_CHUNKS + 1,
            "{what}: every chunk and the end, once"
        );
    }
}

/// The size `preupload` is told for a stream still being read is the
/// caller's hint unless the bytes in hand disprove it, and is above the
/// Hub's 10,485,760-byte boundary either way. The size committed is the
/// byte count the upload reported, whatever the hint said.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_stream_announces_a_size_above_the_hubs_boundary() {
    let _turn = large_run().await;
    let stage = stage().await;
    let cases = [
        ("no hint", None, HEAD_LEN),
        ("the real size", Some(LARGE_LEN), LARGE_LEN),
        ("a hint of five bytes", Some(5), HEAD_LEN),
        ("one below the bytes in hand", Some(HEAD_LEN - 1), HEAD_LEN),
        (
            "one above the bytes in hand",
            Some(HEAD_LEN + 1),
            HEAD_LEN + 1,
        ),
    ];
    for (seed, (what, hint, announced)) in (20u64..).zip(cases) {
        stage.hub.script_hub(landing_routes(&stage.cas));
        let content = large_payload(seed);
        let result = stream_to(
            &stage.layer,
            stream_of(chunked(&content, MIB)),
            with_size_hint(hint),
        )
        .await
        .unwrap_or_else(|err| panic!("{what}: {err:?}"));

        let captures = stage.hub.hub_captures();
        let told = preuploads(&captures);
        assert_eq!(told.len(), 1, "{what}");
        assert_eq!(told[0]["files"][0]["size"], announced, "{what}");
        assert!(
            announced > PREFIX as u64,
            "{what}: a stream past the read-ahead announces a size the Hub classes as lfs"
        );
        let posted = commits(&captures);
        assert_eq!(posted.len(), 1, "{what}");
        assert_lfs_file_line(posted[0], FILE_PATH, &sha256_hex(&content), LARGE_LEN);
        assert_eq!(
            result.info.size,
            Some(LARGE_LEN),
            "{what}: the size reported is the bytes uploaded, never the hint"
        );
    }
}

/// Chunks of any size, empty ones among them, arrive in order and whole:
/// the head the read-ahead took and the rest the upload pulled are one
/// object, with the SHA-256 and the size of the bytes the stream yielded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_stream_of_irregular_chunks_commits_every_byte_in_order() {
    let _turn = large_run().await;
    let stage = stage().await;
    stage.hub.script_hub(landing_routes(&stage.cas));
    let lengths = [
        4 * MIB,
        0,
        4 * MIB,
        0,
        2 * MIB + 1,
        0,
        3 * MIB + 7,
        1,
        0,
        5 * MIB,
        0,
    ];
    let total: usize = lengths.iter().sum();
    let content = random_bytes(30, total);
    let digest = sha256_hex(&content);
    let (body, asked) = observed(cut(&content, &lengths));

    let result = stream_to(&stage.layer, body, WriteOptions::default())
        .await
        .expect("the stream lands");

    assert_eq!(result.info.size, Some(total as u64));
    let captures = stage.hub.hub_captures();
    let posted = commits(&captures);
    assert_eq!(posted.len(), 1);
    assert_lfs_file_line(posted[0], FILE_PATH, &digest, total as u64);
    let registered = stage.cas.registered_files();
    assert_eq!(registered.len(), 1);
    assert_eq!(registered[0].sha256.as_deref(), Some(&*digest));
    assert_eq!(registered[0].size, total as u64);
    assert_eq!(
        asked.in_all().await,
        lengths.len() + 1,
        "every chunk and the end, once"
    );
}

/// The Xet commit has landed before a commit reaches the Hub. With the
/// shard registration read by the store and its answer held, the stream has
/// been read to its end, the Hub has seen `preupload`, the two reads and
/// the token fetch and nothing else, and the write is still pending; once
/// the answer is released the commit and the read-back follow. The shard is
/// registered once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_commit_reaches_the_hub_until_the_shard_registration_is_answered() {
    let _turn = large_run().await;
    let stage = stage().await;
    let hold = stage.cas.hold_shard_registration();
    stage.hub.script_hub(landing_routes(&stage.cas));
    let content = large_payload(31);
    let (body, asked) = large_stream(&content);
    let mut pending = spawn_stream_to(&stage.layer, body, WriteOptions::default(), None);

    hold.wait_requested().await;
    assert_eq!(
        asked.so_far(),
        LARGE_CHUNKS + 1,
        "the stream is read to its end before the Xet commit"
    );
    assert_eq!(
        cas_wire(&stage.cas.captures()).last().map(String::as_str),
        Some("POST /v2/shards"),
        "the Xet commit's shard registration is at the store, unanswered"
    );
    assert_eq!(
        wire(&stage.hub.hub_captures()),
        wire_before_upload(),
        "the Hub has seen everything before the upload and nothing after it"
    );
    // A commit racing the Xet commit would land inside this window.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut pending)
            .await
            .is_err(),
        "the write waits on the Xet commit"
    );
    let held = stage.hub.hub_captures();
    assert!(
        commits(&held).is_empty(),
        "no commit while the Xet commit is unanswered: {:?}",
        wire(&held)
    );
    assert_eq!(
        wire(&held),
        wire_before_upload(),
        "no lookup beyond the one at the head"
    );

    hold.release();
    let result = tokio::time::timeout(WRITE_BACKSTOP, pending)
        .await
        .expect("the write lands once the Xet commit is answered")
        .expect("the write task ends")
        .expect("the write lands");

    assert_eq!(result.info.etag.as_deref(), Some(&*sha256_hex(&content)));
    let captures = stage.hub.hub_captures();
    assert_eq!(wire(&captures), wire_landed());
    assert_eq!(commits(&captures).len(), 1, "one commit");
    assert_eq!(
        shard_registrations(&stage.cas),
        1,
        "the held shard is registered once, not sent again"
    );
}

/// A stream past the read-ahead is committed as an `lfsFile` line even
/// when `preupload` classes the path `regular`: the upload mode does not
/// choose the path of a stream that long.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_stream_the_hub_classes_as_regular_is_committed_as_an_lfs_file() {
    let _turn = large_run().await;
    let stage = stage().await;
    stage.hub.script_hub(replacing(
        landing_routes(&stage.cas),
        regular_preupload(FILE_PATH),
    ));
    let content = large_payload(32);

    stream_to(
        &stage.layer,
        stream_of(chunked(&content, MIB)),
        WriteOptions::default(),
    )
    .await
    .expect("the stream lands");

    let captures = stage.hub.hub_captures();
    assert_eq!(wire(&captures), wire_landed());
    let posted = commits(&captures);
    assert_eq!(posted.len(), 1);
    assert_lfs_file_line(posted[0], FILE_PATH, &sha256_hex(&content), LARGE_LEN);
    assert!(
        ndjson_lines(posted[0])
            .iter()
            .all(|line| line["key"] != "file"),
        "no inline file line for a stream past the read-ahead"
    );
    assert_no_lfs_batch(&captures);
}

/// What a large stream that is refused before its upload leaves behind:
/// `outcome` is the refusal, the Hub saw exactly `hub_wire`, no write token
/// was asked for unless the wire lists it, the store was never reached, and
/// the stream was asked for the eleven chunks of the read-ahead and no
/// more, then dropped.
async fn assert_refused_before_the_upload(
    what: &str,
    stage: &Stage,
    asked: Asked,
    hub_wire: &[String],
) {
    let captures = stage.hub.hub_captures();
    assert_eq!(wire(&captures), hub_wire, "{what}");
    assert!(
        commits(&captures).is_empty(),
        "{what}: nothing is committed"
    );
    assert_eq!(stage.cas.hits(), 0, "{what}: nothing is uploaded");
    assert_eq!(
        asked.in_all().await,
        HEAD_CHUNKS,
        "{what}: nothing past the chunk that crossed the read-ahead is pulled"
    );
}

/// A large stream whose refusal is the only thing asserted: `write_stream`
/// of a fresh sixteen-mebibyte payload on `stage`, expected to fail.
async fn refused_large_stream(stage: &Stage, seed: u64, options: WriteOptions) -> (Error, Asked) {
    let content = large_payload(seed);
    let (body, asked) = large_stream(&content);
    let error = stream_to(&stage.layer, body, options)
        .await
        .expect_err("the stream is refused");
    (error, asked)
}

/// A `preupload` answer the plugin cannot read as a classification refuses
/// a large stream before any upload: an upload mode it does not know, none
/// at all, no ignore classification, and no file for the path are each
/// `Internal` in fixed words, with no head read, no token fetch and no
/// store traffic, after the eleven chunks of the read-ahead.
#[tokio::test]
async fn a_large_stream_with_an_unrecognised_or_missing_classification_is_refused_before_any_upload()
 {
    let _turn = large_run().await;
    let cases = [
        (
            "an upload mode the plugin does not know",
            json!({ "path": FILE_PATH, "uploadMode": "xet", "shouldIgnore": false }),
            "Hugging Face preupload answered an unrecognised upload mode",
        ),
        (
            "no upload mode",
            json!({ "path": FILE_PATH, "shouldIgnore": false }),
            "Hugging Face preupload answered an unrecognised upload mode",
        ),
        (
            "no ignore classification",
            json!({ "path": FILE_PATH, "uploadMode": "lfs" }),
            "Hugging Face preupload answered without an ignore classification",
        ),
        (
            "a file for another path",
            json!({ "path": "weights/other.bin", "uploadMode": "lfs", "shouldIgnore": false }),
            "Hugging Face preupload answer names no classification for the path",
        ),
    ];
    for (seed, (what, file, sentence)) in (40u64..).zip(cases) {
        let stage = stage().await;
        stage.hub.script_hub(replacing(
            landing_routes(&stage.cas),
            preupload_answers(vec![json_response(
                200,
                &json!({ "files": [file], "commitOid": HEAD_1 }),
            )]),
        ));

        let (error, asked) = refused_large_stream(&stage, seed, WriteOptions::default()).await;

        assert_eq!(error.code(), ErrorCode::Internal, "{what}: {error:?}");
        assert_eq!(error.message(), sentence, "{what}");
        assert_refused_before_the_upload(what, &stage, asked, &[format!("POST {PREUPLOAD}")]).await;
    }
}

/// A path the repository's ignore rules exclude refuses a large stream
/// before anything else: `InvalidArgument` after `preupload` alone, with no
/// head read, no token fetch and no store traffic, the stream asked for the
/// read-ahead's eleven chunks and dropped.
#[tokio::test]
async fn a_large_stream_to_an_ignored_path_is_refused_before_any_upload() {
    let _turn = large_run().await;
    let stage = stage().await;
    stage.hub.script_hub(replacing(
        landing_routes(&stage.cas),
        preupload_answers(vec![ignored(FILE_PATH, HEAD_1)]),
    ));

    let (error, asked) = refused_large_stream(&stage, 45, WriteOptions::default()).await;

    assert_eq!(error.code(), ErrorCode::InvalidArgument, "{error:?}");
    assert_eq!(
        error.message(),
        "the repository's ignore rules exclude this path"
    );
    let captures = stage.hub.hub_captures();
    assert_eq!(head_reads(&captures), 0, "the head is not read");
    assert!(token_gets(&captures).is_empty(), "no token is fetched");
    assert_refused_before_the_upload(
        "an ignored path",
        &stage,
        asked,
        &[format!("POST {PREUPLOAD}")],
    )
    .await;
}

/// An unguarded large stream looks its destination up once before the
/// upload, so a directory at the path, or an entry of a kind the plugin
/// does not recognise, is refused with nothing uploaded: `preupload`, the
/// head read, one lookup at that head, and nothing else.
#[tokio::test]
async fn an_unguarded_large_stream_onto_a_directory_is_refused_before_any_upload() {
    let _turn = large_run().await;
    let cases = [
        (
            "a directory",
            directory_entry(FILE_PATH),
            ErrorCode::InvalidArgument,
            "write target is a directory",
        ),
        (
            "an entry of an unknown kind",
            json!({ "type": "commit", "oid": HEAD_2, "size": 0, "path": FILE_PATH }),
            ErrorCode::Internal,
            "write target has an entry type this plugin does not recognise",
        ),
    ];
    for (seed, (what, entry, code, sentence)) in (46u64..).zip(cases) {
        let stage = stage().await;
        stage.hub.script_hub(replacing(
            landing_routes(&stage.cas),
            lookups(HEAD_1, vec![vec![entry]]),
        ));

        let (error, asked) = refused_large_stream(&stage, seed, WriteOptions::default()).await;

        assert_eq!(error.code(), code, "{what}: {error:?}");
        assert_eq!(error.message(), sentence, "{what}");
        assert_refused_before_the_upload(what, &stage, asked, &wire_before_upload()[..3]).await;
    }
}

/// A directory that takes the path during the upload is the Hub's refusal
/// of the commit: `InvalidArgument` in the status table's sentence, with
/// none of the push hook's text, after one upload and one commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_directory_that_appears_during_the_upload_is_the_hubs_refusal() {
    let _turn = large_run().await;
    let stage = stage().await;
    stage.hub.script_hub(replacing(
        landing_routes(&stage.cas),
        commit_answers(vec![hook_crashed()]),
    ));

    let (error, asked) = refused_large_stream(&stage, 48, WriteOptions::default()).await;

    assert_eq!(error.code(), ErrorCode::InvalidArgument, "{error:?}");
    assert_eq!(
        error.message(),
        "Hugging Face rejected the request as malformed (HTTP 400)"
    );
    let rendered = format!("{error:?}");
    for hub_text in ["hook", "check-file-count", "Request ID", "Unexpected"] {
        assert!(!rendered.contains(hub_text), "{hub_text}: {rendered}");
    }
    let captures = stage.hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "one commit, refused");
    assert_eq!(shard_registrations(&stage.cas), 1, "one upload");
    assert_eq!(asked.in_all().await, LARGE_CHUNKS + 1);
}

/// A precondition on a large stream is judged at the branch head before
/// anything past the read-ahead is pulled: `Fail` on a path that exists is
/// `AlreadyExists`, `MatchEtag` on an absent path is `NotFound`, and
/// `MatchEtag` on another etag is `PreconditionFailed` carrying the etag
/// found. Each costs `preupload`, the head read and one lookup, with no
/// token fetch and no store traffic.
#[tokio::test]
async fn a_precondition_on_a_large_stream_is_judged_before_anything_past_the_prefix_is_pulled() {
    let _turn = large_run().await;
    let present = vec![xet_file_entry(FILE_PATH, OTHER_SHA256, 7, XET_HASH)];
    let cases = [
        (
            "Fail on a path that exists",
            fail_if_exists(),
            present.clone(),
            ErrorCode::AlreadyExists,
            "Hugging Face path already exists and the write asked for a fresh object",
            None,
        ),
        (
            "MatchEtag on an absent path",
            match_etag(OTHER_SHA256),
            Vec::new(),
            ErrorCode::NotFound,
            "Hugging Face path not found",
            None,
        ),
        (
            "MatchEtag on another etag",
            match_etag("0000000000000000000000000000000000000000000000000000000000000001"),
            present,
            ErrorCode::PreconditionFailed,
            "Hugging Face object etag changed",
            Some(ErrorContext::Identity {
                new_etag: Some(OTHER_SHA256.into()),
            }),
        ),
    ];
    for (seed, (what, options, entries, code, sentence, context)) in (50u64..).zip(cases) {
        let stage = stage().await;
        stage.hub.script_hub(replacing(
            landing_routes(&stage.cas),
            lookups(HEAD_1, vec![entries]),
        ));

        let (error, asked) = refused_large_stream(&stage, seed, options).await;

        assert_eq!(error.code(), code, "{what}: {error:?}");
        assert_eq!(error.message(), sentence, "{what}");
        assert_eq!(error.context(), context.as_ref(), "{what}");
        assert!(
            token_gets(&stage.hub.hub_captures()).is_empty(),
            "{what}: no token is fetched"
        );
        assert_refused_before_the_upload(what, &stage, asked, &wire_before_upload()[..3]).await;
    }
}

/// A guarded large stream names the head its precondition was judged at as
/// the commit's `parentCommit`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guarded_large_stream_names_the_head_it_judged_as_parent_commit() {
    let _turn = large_run().await;
    let stage = stage().await;
    stage.hub.script_hub(landing_routes(&stage.cas));
    let content = large_payload(53);

    stream_to(
        &stage.layer,
        stream_of(chunked(&content, MIB)),
        fail_if_exists(),
    )
    .await
    .expect("the guarded stream lands");

    let captures = stage.hub.hub_captures();
    assert_eq!(wire(&captures), wire_landed());
    let posted = commits(&captures);
    assert_eq!(posted.len(), 1);
    assert_eq!(
        commit_header(posted[0]),
        json!({ "summary": DEFAULT_SUMMARY, "parentCommit": HEAD_1 })
    );
    assert_lfs_file_line(posted[0], FILE_PATH, &sha256_hex(&content), LARGE_LEN);
}

/// The routes of a guarded large stream whose branch moves under it: the
/// head answers [`HEAD_1`] and then [`HEAD_2`], with `at_second` at the path
/// on the second, and the commit answers `commit_script` in order.
fn rearm_routes(
    cas: &MockCas,
    at_second: Vec<Value>,
    commit_script: Vec<ScriptedResponse>,
) -> Vec<Route> {
    vec![
        lfs_preupload(),
        moving_head(&[HEAD_1, HEAD_2]),
        absent_at(HEAD_1),
        lookups(HEAD_2, vec![at_second]),
        token_route(cas),
        commit_answers(commit_script),
        absent_at(COMMIT_OID),
    ]
}

/// A stale `parentCommit` re-arms a streamed commit without a second
/// upload: the head is read again, the precondition judged there, and the
/// same `lfsFile` line is posted under the new head. The store has taken
/// one xorb and one shard when the second commit is sent and takes nothing
/// more, and the stream is asked once through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_parent_commit_recommits_the_streamed_file_without_a_second_upload() {
    let _turn = large_run().await;
    let stage = stage().await;
    stage.hub.script_hub(rearm_routes(
        &stage.cas,
        Vec::new(),
        vec![stale_parent(), landed()],
    ));
    let content = large_payload(54);
    let digest = sha256_hex(&content);
    let (body, asked) = large_stream(&content);

    let result = stream_to(&stage.layer, body, fail_if_exists())
        .await
        .expect("the re-armed commit lands");

    assert_eq!(result.info.etag.as_deref(), Some(&*digest));
    let captures = stage.hub.hub_captures();
    assert_eq!(
        wire(&captures),
        [
            format!("POST {PREUPLOAD}"),
            format!("GET {REVISION}"),
            format!("POST {}", paths_info_at(HEAD_1)),
            format!("GET {XET_WRITE_TOKEN}"),
            format!("POST {COMMIT}"),
            format!("GET {REVISION}"),
            format!("POST {}", paths_info_at(HEAD_2)),
            format!("POST {COMMIT}"),
            format!("POST {}", paths_info_at(COMMIT_OID)),
        ]
    );
    let posted = commits(&captures);
    assert_eq!(parent_commit(posted[0]).as_deref(), Some(HEAD_1));
    assert_eq!(parent_commit(posted[1]).as_deref(), Some(HEAD_2));
    for commit in &posted {
        assert_lfs_file_line(commit, FILE_PATH, &digest, LARGE_LEN);
    }
    assert_eq!(
        shard_registrations(&stage.cas),
        1,
        "the re-arm registers nothing again"
    );
    assert_eq!(
        xorb_uploads(&stage.cas),
        1,
        "the re-arm uploads nothing again"
    );
    assert_eq!(token_gets(&captures).len(), 1);
    assert_eq!(
        asked.in_all().await,
        LARGE_CHUNKS + 1,
        "the stream is read once"
    );
}

/// A precondition that stops holding at a re-arm fails the streamed write
/// after its upload: the path is found at the new head, the write is
/// `AlreadyExists`, and the one commit sent is the stale one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_precondition_that_stops_holding_after_a_412_fails_the_streamed_write_after_its_upload() {
    let _turn = large_run().await;
    let stage = stage().await;
    stage.hub.script_hub(rearm_routes(
        &stage.cas,
        vec![xet_file_entry(FILE_PATH, OTHER_SHA256, 7, XET_HASH)],
        vec![stale_parent(), landed()],
    ));

    let (error, _asked) = refused_large_stream(&stage, 55, fail_if_exists()).await;

    assert_eq!(error.code(), ErrorCode::AlreadyExists, "{error:?}");
    assert_eq!(
        error.message(),
        "Hugging Face path already exists and the write asked for a fresh object"
    );
    let captures = stage.hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "the stale commit and no other");
    assert_eq!(shard_registrations(&stage.cas), 1, "one upload");
}

/// Three stale heads in a row are a conflict: three commits are sent, each
/// naming the head read before it, and the write is `Conflict` with nothing
/// applied, after one upload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn three_stale_heads_are_a_conflict_for_a_streamed_write() {
    let _turn = large_run().await;
    let stage = stage().await;
    stage.hub.script_hub(vec![
        lfs_preupload(),
        moving_head(&[HEAD_1, HEAD_2, HEAD_3]),
        absent_at(HEAD_1),
        absent_at(HEAD_2),
        absent_at(HEAD_3),
        token_route(&stage.cas),
        commit_answers(vec![stale_parent()]),
    ]);

    let (error, _asked) = refused_large_stream(&stage, 56, fail_if_exists()).await;

    assert_eq!(error.code(), ErrorCode::Conflict, "{error:?}");
    assert_eq!(
        error.message(),
        "Hugging Face branch head moved 3 times during the write; the commit was not applied"
    );
    assert_eq!(
        error.next_action(),
        Some("repeat the write when the branch is quieter")
    );
    let captures = stage.hub.hub_captures();
    let posted = commits(&captures);
    assert_eq!(posted.len(), 3, "the bound is three commits");
    assert_eq!(
        posted
            .iter()
            .map(|commit| parent_commit(commit))
            .collect::<Vec<_>>(),
        [
            Some(HEAD_1.to_string()),
            Some(HEAD_2.to_string()),
            Some(HEAD_3.to_string()),
        ]
    );
    assert_eq!(shard_registrations(&stage.cas), 1, "one upload");
    assert_eq!(xorb_uploads(&stage.cas), 1);
}

/// A streamed commit whose answer is lost is reconciled by the digest the
/// upload computed. Unguarded, the head is read once more: an LFS entry
/// carrying the digest is the write, reported at that head, and any other
/// entry is `CommitAmbiguous`. Guarded, the head is not consulted and the
/// answer is `CommitAmbiguous`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_stream_whose_commit_answer_is_lost_is_reconciled_by_its_digest() {
    let _turn = large_run().await;
    let lost_routes = |cas: &MockCas, at_second: Vec<Value>| {
        rearm_routes(cas, at_second, vec![unreadable_answer()])
    };

    // The head shows the digest: the commit landed.
    let stage_a = stage().await;
    let content = large_payload(57);
    let digest = sha256_hex(&content);
    stage_a.hub.script_hub(lost_routes(
        &stage_a.cas,
        vec![xet_file_entry(FILE_PATH, &digest, LARGE_LEN, XET_HASH)],
    ));
    let result = stream_to(
        &stage_a.layer,
        stream_of(chunked(&content, MIB)),
        WriteOptions::default(),
    )
    .await
    .expect("the head shows the committed digest");
    assert_eq!(result.info.etag.as_deref(), Some(&*digest));
    assert_eq!(result.info.size, Some(LARGE_LEN));
    assert_eq!(
        result.info.version.as_deref(),
        Some(HEAD_2),
        "the result is reported at the head that showed it"
    );
    let captures = stage_a.hub.hub_captures();
    assert_eq!(
        commits(&captures).len(),
        1,
        "a lost commit is not sent again"
    );
    assert_eq!(head_reads(&captures), 2);

    // The head shows another object: unknown.
    let stage_b = stage().await;
    stage_b.hub.script_hub(lost_routes(
        &stage_b.cas,
        vec![xet_file_entry(FILE_PATH, OTHER_SHA256, LARGE_LEN, XET_HASH)],
    ));
    let (error, _asked) = refused_large_stream(&stage_b, 58, WriteOptions::default()).await;
    assert_eq!(error.code(), ErrorCode::CommitAmbiguous, "{error:?}");
    assert!(
        error.message().contains("the branch head does not show it"),
        "{}",
        error.message()
    );
    assert_eq!(commits(&stage_b.hub.hub_captures()).len(), 1);

    // Guarded: the head cannot tell this commit from a concurrent one.
    let stage_c = stage().await;
    stage_c.hub.script_hub(lost_routes(
        &stage_c.cas,
        vec![xet_file_entry(FILE_PATH, OTHER_SHA256, LARGE_LEN, XET_HASH)],
    ));
    let (error, _asked) = refused_large_stream(&stage_c, 59, fail_if_exists()).await;
    assert_eq!(error.code(), ErrorCode::CommitAmbiguous, "{error:?}");
    assert!(
        error.message().contains("under a precondition"),
        "{}",
        error.message()
    );
    let captures = stage_c.hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1);
    assert_eq!(
        head_reads(&captures),
        1,
        "a guarded write does not read the head after its commit"
    );
    assert_eq!(shard_registrations(&stage_c.cas), 1);
}

/// A commit the Hub refuses because its LFS store does not hold the object
/// is the plugin's own answer: `Transient`, the code that leaves the repeat
/// of a stream to its caller, in fixed words with what to do next and none
/// of the Hub's, whether the Hub states the refusal in its header or in its
/// body. Nothing is committed, and the write token stays: the next streamed
/// write fetches none. The refusal records one `debug` event naming the
/// object as one that reached the store through `xet`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_commit_the_store_does_not_back_is_transient_and_commits_nothing() {
    let _turn = large_run().await;
    let capture = ProcessLogs::start();
    let text = no_object_text(FILE_PATH);
    let cases = [
        ("the header alone", refusal(400, &text, "Bad request")),
        ("the body alone", refusal(400, "Bad request", &text)),
    ];
    for (seed, (what, answer)) in (60u64..).step_by(2).zip(cases) {
        // Tests running in parallel record into the same capture, so the
        // event is read by the request id its answer carried.
        let request_id = format!("Root=1-6b0f41ad-stream-{seed}");
        let answer = with_header(answer, "x-request-id", &request_id);
        let stage = stage().await;
        stage.hub.script_hub(replacing(
            landing_routes(&stage.cas),
            commit_answers(vec![answer]),
        ));

        let (error, _asked) = refused_large_stream(&stage, seed, WriteOptions::default()).await;

        assert_eq!(error.code(), ErrorCode::Transient, "{what}: {error:?}");
        assert_eq!(
            error.message(),
            "Hugging Face did not find the object the commit names in its LFS store (HTTP 400) \
             and committed nothing; repeating the write uploads it again",
            "{what}"
        );
        assert_eq!(
            error.next_action(),
            Some(
                "repeat the write; if a streamed write is refused this way again, write the \
                 content as bytes or from a local file"
            ),
            "{what}"
        );
        let rendered = format!("{error:?}");
        for hub_text in [
            "Your push",
            "LFS pointer",
            "Offending",
            "Bad request",
            FILE_PATH,
        ] {
            assert!(
                !rendered.contains(hub_text),
                "{what}: {hub_text}: {rendered}"
            );
        }
        let captures = stage.hub.hub_captures();
        assert_eq!(commits(&captures).len(), 1, "{what}: one commit, refused");
        assert_eq!(
            head_reads(&captures),
            1,
            "{what}: no re-arm, no reconciliation"
        );
        assert_eq!(token_gets(&captures).len(), 1, "{what}");

        let events: Vec<_> = capture
            .recording()
            .events_with("lfs.source")
            .into_iter()
            .filter(|event| event.field_text("commit.request_id") == Some(request_id.as_str()))
            .collect();
        assert_eq!(events.len(), 1, "{what}: {events:?}");
        let event = &events[0];
        assert_eq!(event.level(), tracing::Level::DEBUG, "{what}");
        assert_eq!(event.field_text("commit.op"), Some("write"), "{what}");
        assert_eq!(event.field_text("lfs.path"), Some(FILE_PATH), "{what}");
        assert_eq!(
            event.field_text("lfs.oid"),
            Some(sha256_hex(&large_payload(seed)).as_str()),
            "{what}"
        );
        assert_eq!(
            event.field_text("lfs.size"),
            Some((LARGE_CHUNKS * MIB).to_string().as_str()),
            "{what}"
        );
        assert_eq!(event.field_text("lfs.source"), Some("xet"), "{what}");

        // Scripting again clears the captures: the count below is the next write's.
        stage.hub.script_hub(landing_routes(&stage.cas));
        stream_to(
            &stage.layer,
            stream_of(chunked(&large_payload(seed + 1), MIB)),
            WriteOptions::default(),
        )
        .await
        .unwrap_or_else(|err| panic!("{what}: the next write lands: {err:?}"));
        assert!(
            token_gets(&stage.hub.hub_captures()).is_empty(),
            "{what}: a refused commit never drops the cached token"
        );
    }
}

/// A read-back that finds nothing after a streamed commit still reports the
/// write, from what the plugin holds: the digest as etag and as the SHA-256
/// checksum, the size uploaded, the commit as version, and no `hf.oid`,
/// which for an LFS entry is a pointer blob the plugin never sees.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_read_back_after_a_streamed_commit_reports_the_digest_and_size() {
    let _turn = large_run().await;
    let stage = stage().await;
    stage.hub.script_hub(landing_routes(&stage.cas));
    let content = large_payload(64);
    let digest = sha256_hex(&content);

    let result = stream_to(
        &stage.layer,
        stream_of(chunked(&content, MIB)),
        WriteOptions::default(),
    )
    .await
    .expect("the commit landed, so the write did");

    let info = &result.info;
    assert_eq!(info.etag.as_deref(), Some(&*digest));
    assert_eq!(info.size, Some(LARGE_LEN));
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));
    assert_eq!(info.versioned_address, None);
    assert_eq!(info.mtime, None);
    let checksum: String = info
        .checksums
        .get(&ChecksumAlgorithm::sha256())
        .expect("the digest is the SHA-256 checksum")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(checksum, digest);
    assert!(
        info.system_metadata
            .as_ref()
            .is_none_or(|metadata| !metadata.contains_key("hf.oid")),
        "an LFS entry's oid is its pointer blob, which the plugin never sees"
    );
    assert_eq!(wire(&stage.hub.hub_captures()), wire_landed());
}

/// An unguarded large stream of the content the path already holds commits
/// nothing: `preupload` reports the digest the upload then computes, the
/// head read after the upload still shows it, and the result is that entry
/// at that head. When the head shows another object by then, the commit is
/// sent. The content is uploaded either way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unguarded_large_stream_of_content_already_at_the_path_commits_nothing() {
    let _turn = large_run().await;
    let content = large_payload(65);
    let digest = sha256_hex(&content);
    let holding = |cas: &MockCas, after_upload: Vec<Value>| {
        vec![
            preupload_answers(vec![classified_holding(FILE_PATH, HEAD_1, &digest)]),
            head(HEAD_1),
            lookups(
                HEAD_1,
                vec![
                    vec![xet_file_entry(FILE_PATH, &digest, LARGE_LEN, XET_HASH)],
                    after_upload,
                ],
            ),
            token_route(cas),
            commit_answers(vec![landed()]),
            absent_at(COMMIT_OID),
        ]
    };

    let stage_a = stage().await;
    stage_a.hub.script_hub(holding(
        &stage_a.cas,
        vec![xet_file_entry(FILE_PATH, &digest, LARGE_LEN, XET_HASH)],
    ));
    let result = stream_to(
        &stage_a.layer,
        stream_of(chunked(&content, MIB)),
        WriteOptions::default(),
    )
    .await
    .expect("the write is elided");
    assert_eq!(result.info.etag.as_deref(), Some(&*digest));
    assert_eq!(result.info.version.as_deref(), Some(HEAD_1));
    let captures = stage_a.hub.hub_captures();
    assert_eq!(
        wire(&captures),
        [
            format!("POST {PREUPLOAD}"),
            format!("GET {REVISION}"),
            format!("POST {}", paths_info_at(HEAD_1)),
            format!("GET {XET_WRITE_TOKEN}"),
            format!("GET {REVISION}"),
            format!("POST {}", paths_info_at(HEAD_1)),
        ],
        "the elision reads the head after the upload"
    );
    assert!(commits(&captures).is_empty(), "nothing is committed");
    assert_eq!(
        shard_registrations(&stage_a.cas),
        1,
        "the content is uploaded"
    );

    let stage_b = stage().await;
    stage_b.hub.script_hub(holding(
        &stage_b.cas,
        vec![xet_file_entry(FILE_PATH, OTHER_SHA256, 7, XET_HASH)],
    ));
    stream_to(
        &stage_b.layer,
        stream_of(chunked(&content, MIB)),
        WriteOptions::default(),
    )
    .await
    .expect("the write lands");
    let captures = stage_b.hub.hub_captures();
    let posted = commits(&captures);
    assert_eq!(
        posted.len(),
        1,
        "another object at the head: the commit is sent"
    );
    assert_lfs_file_line(posted[0], FILE_PATH, &digest, LARGE_LEN);
    assert_eq!(parent_commit(posted[0]), None);
}

/// An exclusive large stream is never credited by the bytes at a later
/// head. `Fail` finds the path absent at the head it judges; `preupload`
/// reported the digest and a competing writer puts that content at the path
/// during the upload. The elision is judged on the entry the precondition
/// was judged on, which is absent, so the commit is sent naming that head,
/// and its `412` re-arm finds the path taken: `AlreadyExists`, after exactly
/// two head reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exclusive_large_stream_is_never_credited_by_the_bytes_at_a_later_head() {
    let _turn = large_run().await;
    let stage = stage().await;
    let content = large_payload(66);
    let digest = sha256_hex(&content);
    stage.hub.script_hub(replacing(
        rearm_routes(
            &stage.cas,
            vec![xet_file_entry(FILE_PATH, &digest, LARGE_LEN, XET_HASH)],
            vec![stale_parent()],
        ),
        preupload_answers(vec![classified_holding(FILE_PATH, HEAD_1, &digest)]),
    ));

    let error = stream_to(
        &stage.layer,
        stream_of(chunked(&content, MIB)),
        fail_if_exists(),
    )
    .await
    .expect_err("an exclusive create is not credited by a competing writer's bytes");

    assert_eq!(error.code(), ErrorCode::AlreadyExists, "{error:?}");
    let captures = stage.hub.hub_captures();
    let posted = commits(&captures);
    assert_eq!(posted.len(), 1, "the commit is sent, not elided");
    assert_eq!(parent_commit(posted[0]).as_deref(), Some(HEAD_1));
    assert_lfs_file_line(posted[0], FILE_PATH, &digest, LARGE_LEN);
    assert_eq!(
        head_reads(&captures),
        2,
        "the guard's read and the re-arm's"
    );
    assert_eq!(
        wire(&captures),
        [
            format!("POST {PREUPLOAD}"),
            format!("GET {REVISION}"),
            format!("POST {}", paths_info_at(HEAD_1)),
            format!("GET {XET_WRITE_TOKEN}"),
            format!("POST {COMMIT}"),
            format!("GET {REVISION}"),
            format!("POST {}", paths_info_at(HEAD_2)),
        ]
    );
}

/// A `MatchEtag` large stream of the content it matched is elided at the
/// head it judged: one head read and one lookup, both before the token
/// fetch, no commit, and the entry reported at that head.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_match_etag_large_stream_of_the_content_it_matched_is_elided_at_the_head_it_judged() {
    let _turn = large_run().await;
    let stage = stage().await;
    let content = large_payload(67);
    let digest = sha256_hex(&content);
    stage.hub.script_hub(vec![
        preupload_answers(vec![classified_holding(FILE_PATH, HEAD_1, &digest)]),
        moving_head(&[HEAD_1, HEAD_2]),
        lookups(
            HEAD_1,
            vec![vec![xet_file_entry(
                FILE_PATH, &digest, LARGE_LEN, XET_HASH,
            )]],
        ),
        absent_at(HEAD_2),
        token_route(&stage.cas),
        commit_answers(vec![landed()]),
    ]);

    let result = stream_to(
        &stage.layer,
        stream_of(chunked(&content, MIB)),
        match_etag(&digest),
    )
    .await
    .expect("the write is elided");

    assert_eq!(result.info.etag.as_deref(), Some(&*digest));
    assert_eq!(
        result.info.version.as_deref(),
        Some(HEAD_1),
        "the entry is reported at the head the precondition was judged at"
    );
    let captures = stage.hub.hub_captures();
    assert_eq!(
        wire(&captures),
        wire_before_upload(),
        "one head read and one lookup, both before the token fetch, and no commit"
    );
    assert_eq!(
        shard_registrations(&stage.cas),
        1,
        "the content is uploaded"
    );
}

/// A message becomes the streamed commit's summary and description; without
/// one the summary names the path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_message_becomes_the_streamed_commits_summary_and_description() {
    let _turn = large_run().await;
    let stage = stage().await;
    for (seed, message, header) in [
        (
            68,
            Some("title\n\nbody"),
            json!({ "summary": "title", "description": "body" }),
        ),
        (69, None, json!({ "summary": DEFAULT_SUMMARY })),
    ] {
        stage.hub.script_hub(landing_routes(&stage.cas));
        stream_to(
            &stage.layer,
            stream_of(chunked(&large_payload(seed), MIB)),
            WriteOptions {
                message: message.map(str::to_string),
                ..WriteOptions::default()
            },
        )
        .await
        .unwrap_or_else(|err| panic!("{message:?}: {err:?}"));
        let captures = stage.hub.hub_captures();
        let posted = commits(&captures);
        assert_eq!(posted.len(), 1, "{message:?}");
        assert_eq!(commit_header(posted[0]), header, "{message:?}");
    }
}

// === No answer of the plugin's own is `Unsupported` after the first pull ===

/// The statuses a cell answers one request with: the two the shared table
/// codes `Unsupported` by name, and one it does not list.
const UNEXPECTED_STATUSES: [u16; 3] = [405, 413, 418];

/// One cell of the matrix on a small stream: the write of `content` in
/// three chunks under `options`, with the routes of `routes`, one of which
/// answers `status`. The answer is the recoded refusal, the request named
/// `counted` was served `served` times, the Hub saw `requests` requests in
/// all, no commit landed, and the stream was read to its end.
async fn small_cell(
    what: &str,
    status: u16,
    content: &[u8],
    options: WriteOptions,
    routes: Vec<Route>,
    counted: (&str, &str),
    requests_in_all: usize,
) {
    let what = format!("{what} answered {status}");
    let (body, asked) = observed(cut(content, &[1000, 1500, 500]));
    let run = sent(&routes, Slot::WriteStream, TEXT_PATH, body, options).await;
    let error = run.outcome.expect_err("the write is refused");
    assert_recoded(&what, &error, table_sentence(status));
    assert_eq!(
        requests(&run.captures, counted.0, counted.1).len(),
        1,
        "{what}: the scripted request is served once: {:?}",
        wire(&run.captures)
    );
    assert_eq!(
        run.captures.len(),
        requests_in_all,
        "{what}: nothing follows the refusal: {:?}",
        wire(&run.captures)
    );
    assert_eq!(asked.in_all().await, 4, "{what}: the stream was read");
    assert_eq!(run.cas_hits, 0, "{what}");
}

/// Once a small stream has been pulled, no answer of the plugin's own is
/// `Unsupported`. Each request such a write sends is answered in turn with
/// a status the shared table codes that way: `preupload` and the commit of
/// an unguarded regular write, the head read and the lookup of an elision,
/// and the head read and the lookup of a guarded write. Every answer is
/// `Internal`, carrying the table's own sentence for the status inside the
/// plugin's and none of the Hub's text, and nothing is committed after it.
#[tokio::test]
async fn no_answer_of_the_plugins_own_is_unsupported_once_a_small_stream_was_pulled() {
    let content = text_bytes(70, 3000);
    let oid = git_blob_oid(&content);
    let reporting = || {
        preupload_answers(vec![json_response(
            200,
            &json!({
                "files": [{
                    "path": TEXT_PATH, "uploadMode": "regular", "shouldIgnore": false, "oid": oid,
                }],
                "commitOid": HEAD_1,
            }),
        )])
    };
    let lookup_at_head = paths_info_at(HEAD_1);
    for status in UNEXPECTED_STATUSES {
        let refused = |method: &str, path: &str| Route::new(method, path, status_answer(status));

        // Unguarded, regular: preupload, then the commit.
        small_cell(
            "preupload",
            status,
            &content,
            WriteOptions::default(),
            vec![refused("POST", PREUPLOAD), commit_answers(vec![landed()])],
            ("POST", PREUPLOAD),
            1,
        )
        .await;
        small_cell(
            "the inline commit",
            status,
            &content,
            WriteOptions::default(),
            vec![regular_preupload(TEXT_PATH), refused("POST", COMMIT)],
            ("POST", COMMIT),
            2,
        )
        .await;

        // Unguarded, elided: the head read and the lookup the elision makes.
        small_cell(
            "the elision's head read",
            status,
            &content,
            WriteOptions::default(),
            vec![
                reporting(),
                refused("GET", REVISION),
                commit_answers(vec![landed()]),
            ],
            ("GET", REVISION),
            2,
        )
        .await;
        small_cell(
            "the elision's lookup",
            status,
            &content,
            WriteOptions::default(),
            vec![
                reporting(),
                head(HEAD_1),
                refused("POST", &lookup_at_head),
                commit_answers(vec![landed()]),
            ],
            ("POST", &lookup_at_head),
            3,
        )
        .await;

        // Guarded: the head read and the lookup the precondition makes.
        small_cell(
            "the guard's head read",
            status,
            &content,
            fail_if_exists(),
            vec![
                regular_preupload(TEXT_PATH),
                refused("GET", REVISION),
                commit_answers(vec![landed()]),
            ],
            ("GET", REVISION),
            2,
        )
        .await;
        small_cell(
            "the guard's lookup",
            status,
            &content,
            fail_if_exists(),
            vec![
                regular_preupload(TEXT_PATH),
                head(HEAD_1),
                refused("POST", &lookup_at_head),
                commit_answers(vec![landed()]),
            ],
            ("POST", &lookup_at_head),
            3,
        )
        .await;
    }
}

/// Once a large stream has been pulled, no answer of the plugin's own is
/// `Unsupported`. Before the upload, `preupload`, the head read, the lookup
/// and the token fetch are each answered with a status the shared table
/// codes that way: the stream is asked for the read-ahead and no more and
/// nothing is uploaded. After a full upload the same is done to the commit,
/// to the two reads the elision makes, and the commit is refused as binary
/// content. Every answer is `Internal`, carrying the table's or the commit
/// engine's own sentence inside the plugin's and none of the Hub's text.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_answer_of_the_plugins_own_is_unsupported_once_a_large_stream_was_pulled() {
    let _turn = large_run().await;
    let lookup_at_head = paths_info_at(HEAD_1);
    let mut seed = 100u64;
    for status in UNEXPECTED_STATUSES {
        let refused = |method: &str, path: &str| Route::new(method, path, status_answer(status));

        // Before the upload.
        let before: [(&str, &str, &str, usize); 4] = [
            ("preupload", "POST", PREUPLOAD, 1),
            ("the head read", "GET", REVISION, 2),
            ("the lookup at the head", "POST", &lookup_at_head, 3),
            ("the token fetch", "GET", XET_WRITE_TOKEN, 4),
        ];
        for (name, method, path, requests_in_all) in before {
            let what = format!("{name} answered {status}");
            let stage = stage().await;
            stage
                .hub
                .script_hub(replacing(landing_routes(&stage.cas), refused(method, path)));
            seed += 1;
            let (error, asked) = refused_large_stream(&stage, seed, WriteOptions::default()).await;
            assert_recoded(&what, &error, table_sentence(status));
            assert_eq!(
                requests(&stage.hub.hub_captures(), method, path).len(),
                1,
                "{what}: the scripted request is served once"
            );
            assert_refused_before_the_upload(
                &what,
                &stage,
                asked,
                &wire_before_upload()[..requests_in_all],
            )
            .await;
        }

        // The commit, after a full upload.
        {
            let what = format!("the commit answered {status}");
            let stage = stage().await;
            stage.hub.script_hub(replacing(
                landing_routes(&stage.cas),
                refused("POST", COMMIT),
            ));
            seed += 1;
            let (error, asked) = refused_large_stream(&stage, seed, WriteOptions::default()).await;
            assert_recoded(&what, &error, table_sentence(status));
            let captures = stage.hub.hub_captures();
            assert_eq!(commits(&captures).len(), 1, "{what}: served once");
            assert_eq!(wire(&captures).len(), 5, "{what}: nothing follows");
            assert_eq!(shard_registrations(&stage.cas), 1, "{what}: one upload");
            assert_eq!(asked.in_all().await, LARGE_CHUNKS + 1, "{what}");
        }

        // The two reads the elision makes after the upload.
        for (name, head_script, lookup_script, head_reads_served, lookups_served) in [
            (
                "the elision's head read",
                vec![head_answer(HEAD_1), status_answer(status)],
                None,
                2,
                1,
            ),
            (
                "the elision's lookup",
                vec![head_answer(HEAD_1)],
                Some(status_answer(status)),
                2,
                2,
            ),
        ] {
            let what = format!("{name} answered {status}");
            let stage = stage().await;
            seed += 1;
            let content = large_payload(seed);
            let digest = sha256_hex(&content);
            let held = entries_answer(vec![xet_file_entry(
                FILE_PATH, &digest, LARGE_LEN, XET_HASH,
            )]);
            let mut lookup_answers = vec![held];
            lookup_answers.extend(lookup_script);
            stage.hub.script_hub(vec![
                preupload_answers(vec![classified_holding(FILE_PATH, HEAD_1, &digest)]),
                Route::sequence("GET", REVISION, head_script),
                Route::sequence("POST", &lookup_at_head, lookup_answers),
                token_route(&stage.cas),
                commit_answers(vec![landed()]),
            ]);
            let error = stream_to(
                &stage.layer,
                stream_of(chunked(&content, MIB)),
                WriteOptions::default(),
            )
            .await
            .expect_err("the elision's read is refused");
            assert_recoded(&what, &error, table_sentence(status));
            let captures = stage.hub.hub_captures();
            assert_eq!(head_reads(&captures), head_reads_served, "{what}");
            assert_eq!(
                requests(&captures, "POST", &lookup_at_head).len(),
                lookups_served,
                "{what}"
            );
            assert!(commits(&captures).is_empty(), "{what}: no commit");
            assert_eq!(shard_registrations(&stage.cas), 1, "{what}: one upload");
        }
    }

    // The `lfsFile` commit refused as binary content: no upload stands in for it.
    let stage = stage().await;
    stage.hub.script_hub(replacing(
        landing_routes(&stage.cas),
        commit_answers(vec![binary(FILE_PATH)]),
    ));
    let (error, _asked) = refused_large_stream(&stage, 99, WriteOptions::default()).await;
    assert_ne!(error.code(), ErrorCode::Unsupported, "{error:?}");
    assert_eq!(error.code(), ErrorCode::Internal, "{error:?}");
    assert_eq!(
        error.message(),
        "Hugging Face answered a streamed write, after its stream was read, with a refusal this \
         plugin does not expect there (Hugging Face refused the write: the commit carries binary \
         content the repository stores only through LFS (HTTP 400))"
    );
    assert!(
        error.next_action().is_some(),
        "the refusal's next action is kept: {error:?}"
    );
    let rendered = format!("{error:?}");
    for hub_text in ["Your push", "binary files", "Offending", "refs/heads"] {
        assert!(!rendered.contains(hub_text), "{hub_text}: {rendered}");
    }
    let captures = stage.hub.hub_captures();
    assert_eq!(
        commits(&captures).len(),
        1,
        "one commit, refused, not repeated"
    );
    assert_no_lfs_batch(&captures);
    assert_eq!(shard_registrations(&stage.cas), 1);
}

/// The other half of the rule: an error the stream itself yields is the
/// source's statement and is returned as the source gave it, the code
/// `Unsupported` included, within the read-ahead and past it. Nothing is
/// committed, and for the error past the read-ahead nothing is registered
/// with the store.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_source_error_coded_unsupported_is_returned_as_the_source_gave_it() {
    let _turn = large_run().await;
    let source_error = Error::new(ErrorCode::Unsupported, "source says no")
        .with_next_action("ask the source")
        .with_context(ErrorContext::Identity {
            new_etag: Some("source-etag".into()),
        });
    for (seed, what, good_chunks) in [(110u64, "within the read-ahead", 1), (111, "past it", 12)] {
        let stage = stage().await;
        stage.hub.script_hub(landing_routes(&stage.cas));
        let content = random_bytes(seed, good_chunks * MIB);
        let mut items: Vec<Result<Vec<u8>>> = chunked(&content, MIB).into_iter().map(Ok).collect();
        items.push(Err(source_error.clone()));
        let (body, asked) = observed_items(items);

        let error = stream_to(&stage.layer, body, WriteOptions::default())
            .await
            .expect_err("the source failed");

        assert_eq!(error.code(), ErrorCode::Unsupported, "{what}: {error:?}");
        assert_eq!(error.message(), "source says no", "{what}");
        assert_eq!(error.next_action(), Some("ask the source"), "{what}");
        assert_eq!(error, source_error, "{what}: the source's own value");
        let captures = stage.hub.hub_captures();
        assert!(
            commits(&captures).is_empty(),
            "{what}: {:?}",
            wire(&captures)
        );
        assert_eq!(shard_registrations(&stage.cas), 0, "{what}");
        assert_eq!(
            asked.in_all().await,
            good_chunks + 1,
            "{what}: the stream is not asked again after its error"
        );
    }
}

// === Source errors ===

/// A source error within the read-ahead is returned unchanged before any
/// request: the same code, message, next action and context, in a class the
/// plugin's own failures map to and in one they never do.
#[tokio::test]
async fn a_source_error_within_the_prefix_is_returned_unchanged_before_any_request() {
    let stage = stage().await;
    stage.hub.script_hub(landing_routes(&stage.cas));
    for (seed, code) in (120u64..).zip([
        ErrorCode::Transient,
        ErrorCode::Internal,
        ErrorCode::PreconditionFailed,
    ]) {
        let source_error = Error::new(code, "REST request body read error: boom")
            .with_next_action("retry the upload")
            .with_context(ErrorContext::Identity {
                new_etag: Some("source-etag".into()),
            });
        let (body, asked) =
            observed_items(vec![Ok(random_bytes(seed, MIB)), Err(source_error.clone())]);

        let error = stream_to(&stage.layer, body, WriteOptions::default())
            .await
            .expect_err("the source failed");

        assert_eq!(error.code(), code, "{error:?}");
        assert_eq!(error.message(), "REST request body read error: boom");
        assert_eq!(error.next_action(), Some("retry the upload"), "{code:?}");
        assert_eq!(
            error.context(),
            Some(&ErrorContext::Identity {
                new_etag: Some("source-etag".into()),
            }),
            "{code:?}"
        );
        assert_eq!(error, source_error, "{code:?}: the source's own value");
        assert_eq!(asked.in_all().await, 2, "{code:?}: not asked again");
    }
    assert_eq!(
        stage.hub.hub_hits(),
        0,
        "no request for a stream that failed"
    );
    assert_eq!(stage.cas.hits(), 0);
}

/// A source error past the read-ahead is returned unchanged and commits
/// nothing: the thirteenth chunk fails while the upload is under way, the
/// write answers the source's own value, no shard is registered and no
/// commit is sent. A source failing says nothing about the store, so the
/// write token stays and the next streamed write fetches none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_source_error_past_the_prefix_is_returned_unchanged_and_commits_nothing() {
    let _turn = large_run().await;
    let stage = stage().await;
    stage.hub.script_hub(landing_routes(&stage.cas));
    let source_error = Error::new(ErrorCode::Transient, "REST request body read error: boom")
        .with_next_action("retry the upload")
        .with_context(ErrorContext::Identity {
            new_etag: Some("source-etag".into()),
        });
    let mut items: Vec<Result<Vec<u8>>> = chunked(&random_bytes(123, 12 * MIB), MIB)
        .into_iter()
        .map(Ok)
        .collect();
    items.push(Err(source_error.clone()));
    let (body, asked) = observed_items(items);

    let error = stream_to(&stage.layer, body, WriteOptions::default())
        .await
        .expect_err("the source failed");

    assert_eq!(error.code(), ErrorCode::Transient, "{error:?}");
    assert_eq!(error.message(), "REST request body read error: boom");
    assert_eq!(error.next_action(), Some("retry the upload"));
    assert_eq!(
        error.context(),
        Some(&ErrorContext::Identity {
            new_etag: Some("source-etag".into()),
        })
    );
    assert_eq!(error, source_error, "the source's own value");
    let captures = stage.hub.hub_captures();
    assert_eq!(
        wire(&captures),
        wire_before_upload(),
        "the upload had begun; no commit follows a failed source"
    );
    assert_eq!(
        shard_registrations(&stage.cas),
        0,
        "nothing of a failed stream is registered"
    );
    assert_eq!(asked.in_all().await, 13, "the stream is not asked again");

    stage.hub.script_hub(landing_routes(&stage.cas));
    stream_to(
        &stage.layer,
        stream_of(chunked(&large_payload(124), MIB)),
        WriteOptions::default(),
    )
    .await
    .expect("the next write lands");
    let captures = stage.hub.hub_captures();
    assert!(
        token_gets(&captures).is_empty(),
        "a source error never drops the cached token: {:?}",
        wire(&captures)
    );
    assert_eq!(commits(&captures).len(), 1);
}

/// A stream that dies without reporting its end is not taken for one that
/// ended. The source panics on its second ask, within the read-ahead, and
/// on its thirteenth, past it: the write is `Internal` in the fixed
/// sentence, and nothing is registered or committed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_that_dies_without_an_end_is_internal_and_commits_nothing() {
    let _turn = large_run().await;
    for (seed, dies_at) in [(125u64, 2usize), (126, 13)] {
        let stage = stage().await;
        stage.hub.script_hub(landing_routes(&stage.cas));
        let mut chunks = chunked(&random_bytes(seed, (dies_at - 1) * MIB), MIB).into_iter();
        let body = Body::Stream(BodyStream::from_iter(std::iter::from_fn(
            move || -> Option<Result<Vec<u8>>> {
                match chunks.next() {
                    Some(chunk) => Some(Ok(chunk)),
                    None => panic!("the source died on ask {dies_at}"),
                }
            },
        )));

        let error = stream_to(&stage.layer, body, WriteOptions::default())
            .await
            .expect_err("a stream that died did not end");

        assert_eq!(
            error.code(),
            ErrorCode::Internal,
            "ask {dies_at}: {error:?}"
        );
        assert_eq!(
            error.message(),
            "the write's stream ended without its end marker",
            "ask {dies_at}"
        );
        let captures = stage.hub.hub_captures();
        assert!(
            commits(&captures).is_empty(),
            "ask {dies_at}: {:?}",
            wire(&captures)
        );
        assert_eq!(shard_registrations(&stage.cas), 0, "ask {dies_at}");
        if dies_at == 2 {
            assert!(captures.is_empty(), "nothing is sent for a dead read-ahead");
        } else {
            assert_eq!(wire(&captures), wire_before_upload());
        }
    }
}

// === Cancellation ===

/// A token cancelled beforehand refuses a streamed write before a pull and
/// before any request, on both slots.
#[tokio::test]
async fn a_cancelled_token_refuses_a_streamed_write_before_a_pull() {
    let stage = stage().await;
    stage.hub.script_hub(landing_routes(&stage.cas));
    for slot in BOTH_SLOTS {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let (body, asked) = untouchable_stream();
        let error = send(
            &stage.layer,
            slot,
            FILE_PATH,
            body,
            WriteOptions::default(),
            Some(cancel),
        )
        .await
        .expect_err("a cancelled write does not start");
        assert_eq!(error.code(), ErrorCode::Cancelled, "{slot:?}: {error:?}");
        assert_eq!(error.message(), "cancelled by host", "{slot:?}");
        assert_eq!(
            asked.in_all().await,
            0,
            "{slot:?}: the stream is never asked"
        );
    }
    assert_eq!(stage.hub.hub_hits(), 0);
    assert_eq!(stage.cas.hits(), 0);
}

/// `chunks` one-mebibyte chunks drawn from `seed` as a stream whose source
/// cancels `cancel` while it produces chunk number `cancel_at` (counted
/// from one), with the watch on its asks.
fn cancelling_stream(
    seed: u64,
    chunks: usize,
    cancel_at: usize,
    cancel: &CancellationToken,
) -> (Body, Asked) {
    let count = Arc::new(AtomicUsize::new(0));
    let (held, dropped) = tokio::sync::oneshot::channel::<()>();
    let counted = count.clone();
    let cancel = cancel.clone();
    let mut produced = chunked(&random_bytes(seed, chunks * MIB), MIB).into_iter();
    let body = Body::Stream(BodyStream::from_iter(std::iter::from_fn(move || {
        let _held = &held;
        if counted.fetch_add(1, Ordering::SeqCst) + 1 == cancel_at {
            cancel.cancel();
        }
        produced.next().map(Ok)
    })));
    (body, Asked { count, dropped })
}

/// A cancel during the read-ahead sends nothing. The source cancels the
/// write while it produces its second chunk: the write is `Cancelled` in
/// the host's words, no request reaches the Hub or the store, and the
/// stream is asked no further than the read-ahead reaches.
#[tokio::test]
async fn a_cancel_during_the_prefix_sends_nothing() {
    const CHUNKS: usize = 20;
    let stage = stage().await;
    stage.hub.script_hub(landing_routes(&stage.cas));
    let cancel = CancellationToken::new();
    let (body, asked) = cancelling_stream(127, CHUNKS, 2, &cancel);

    let error = send(
        &stage.layer,
        Slot::WriteStream,
        FILE_PATH,
        body,
        WriteOptions::default(),
        Some(cancel),
    )
    .await
    .expect_err("a cancelled write does not land");

    assert_eq!(error.code(), ErrorCode::Cancelled, "{error:?}");
    assert_eq!(error.message(), "cancelled by host");
    let asks = asked.in_all().await;
    assert!(
        asks <= HEAD_CHUNKS,
        "the stream of {CHUNKS} chunks is not read past the read-ahead after a cancel: {asks} asks"
    );
    assert_eq!(stage.hub.hub_hits(), 0, "nothing is sent");
    assert_eq!(stage.cas.hits(), 0);
}

/// A cancel that fires while the stream is uploaded ends the write
/// `Cancelled`, naming the streamed upload. The source cancels the write
/// while it produces its thirteenth chunk, which only the upload's puller
/// asks for: the stream is not drained, no shard is registered, no commit
/// is sent, and the write token stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_streamed_write_cancelled_mid_upload_commits_nothing() {
    const CHUNKS: usize = 24;
    let _turn = large_run().await;
    let stage = stage().await;
    stage.hub.script_hub(landing_routes(&stage.cas));
    let cancel = CancellationToken::new();
    let (body, asked) = cancelling_stream(128, CHUNKS, 13, &cancel);

    let error = send(
        &stage.layer,
        Slot::WriteStream,
        FILE_PATH,
        body,
        WriteOptions::default(),
        Some(cancel),
    )
    .await
    .expect_err("a cancelled write does not land");

    assert_eq!(error.code(), ErrorCode::Cancelled, "{error:?}");
    assert_eq!(error.message(), "cancelled during the streamed upload");
    let asks = asked.in_all().await;
    assert!(
        (13..CHUNKS).contains(&asks),
        "the stream was not drained after the cancel: {asks} asks"
    );
    let captures = stage.hub.hub_captures();
    assert_eq!(
        wire(&captures),
        wire_before_upload(),
        "no commit follows a cancelled upload"
    );
    assert_eq!(
        shard_registrations(&stage.cas),
        0,
        "a cancelled stream is not registered"
    );

    stage.hub.script_hub(landing_routes(&stage.cas));
    stream_to(
        &stage.layer,
        stream_of(chunked(&large_payload(129), MIB)),
        WriteOptions::default(),
    )
    .await
    .expect("the next write lands");
    assert!(
        token_gets(&stage.hub.hub_captures()).is_empty(),
        "a cancel never drops the cached token"
    );
}

/// A cancel during the Xet commit sends no commit to the Hub. With the
/// shard registration held at the store, the write is cancelled: it does
/// not return, since an hf-xet commit is never abandoned, and the Hub sees
/// no commit. Once the store answers, the write is `Cancelled` before its
/// commit is sent: the shard was registered once and nothing was committed,
/// then or shortly after.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancel_during_the_xet_commit_sends_no_hub_commit() {
    let _turn = large_run().await;
    let stage = stage().await;
    let hold = stage.cas.hold_shard_registration();
    stage.hub.script_hub(landing_routes(&stage.cas));
    let cancel = CancellationToken::new();
    let mut pending = spawn_stream_to(
        &stage.layer,
        stream_of(chunked(&large_payload(130), MIB)),
        WriteOptions::default(),
        Some(cancel.clone()),
    );

    hold.wait_requested().await;
    cancel.cancel();
    // A write that abandoned the Xet commit, or posted its commit beside
    // it, would show inside this window.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut pending)
            .await
            .is_err(),
        "the Xet commit is not abandoned on a cancel"
    );
    assert!(
        commits(&stage.hub.hub_captures()).is_empty(),
        "no commit while the Xet commit is unanswered"
    );

    hold.release();
    let error = tokio::time::timeout(WRITE_BACKSTOP, pending)
        .await
        .expect("the write returns once the Xet commit is answered")
        .expect("the write task ends")
        .expect_err("a cancelled write does not commit");

    assert_eq!(error.code(), ErrorCode::Cancelled, "{error:?}");
    assert_eq!(error.message(), "cancelled before the commit was sent");
    assert_eq!(shard_registrations(&stage.cas), 1, "the Xet commit landed");
    assert_eq!(wire(&stage.hub.hub_captures()), wire_before_upload());
    // A commit that trails the answer would arrive inside this window.
    let trailing = tokio::time::timeout(Duration::from_millis(200), async {
        loop {
            if !commits(&stage.hub.hub_captures()).is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(trailing.is_err(), "no commit follows the cancelled write");
}

/// Wait, off the runtime, until the held request has been captured.
async fn wait_for(gate: &ResponseGate) {
    let gate = gate.clone();
    tokio::task::spawn_blocking(move || gate.wait_requested())
        .await
        .expect("the wait completes");
}

/// A cancel while a large stream's requests before the upload are in
/// flight ends the write there. The Hub holds the token fetch and the write
/// is cancelled: it answers `Cancelled` in the host's words without the
/// Hub's answer, nothing reaches the store, nothing is committed, and the
/// stream is asked no further than the read-ahead reached, then dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancel_while_the_write_token_is_fetched_uploads_nothing() {
    let _turn = large_run().await;
    let stage = stage().await;
    let gate = ResponseGate::new();
    stage.hub.script_hub(replacing(
        landing_routes(&stage.cas),
        Route::held(
            "GET",
            XET_WRITE_TOKEN,
            xet_token(stage.cas.url(), far_future_exp(), CAS_TOKEN),
            &gate,
        ),
    ));
    let cancel = CancellationToken::new();
    let (body, asked) = large_stream(&large_payload(171));
    let mut pending = spawn_stream_to(
        &stage.layer,
        body,
        WriteOptions::default(),
        Some(cancel.clone()),
    );

    wait_for(&gate).await;
    cancel.cancel();
    // The Hub's hold lasts far longer than this, so a write that waits for
    // the token cannot return in time.
    let error = tokio::time::timeout(Duration::from_secs(30), &mut pending)
        .await
        .expect("the cancelled write waited for the Hub")
        .expect("the write task ends")
        .expect_err("a cancelled write does not land");

    assert_eq!(error.code(), ErrorCode::Cancelled, "{error:?}");
    assert_eq!(error.message(), "cancelled by host");
    assert_eq!(
        wire(&stage.hub.hub_captures()),
        wire_before_upload(),
        "nothing follows the held token fetch"
    );
    assert_eq!(stage.cas.hits(), 0, "nothing is uploaded");
    assert_eq!(
        asked.in_all().await,
        HEAD_CHUNKS,
        "the stream is dropped as the read-ahead left it"
    );
    gate.release();
}

/// A cancel during the lookup an elision makes after the upload ends the
/// write there. `preupload` reported the digest the upload computes, so
/// the head is read again once the Xet commit has landed; the Hub holds
/// the lookup at that head and the write is cancelled: it answers
/// `Cancelled` in the host's words and no commit is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancel_during_the_elision_read_commits_nothing() {
    let _turn = large_run().await;
    let stage = stage().await;
    let content = large_payload(172);
    let digest = sha256_hex(&content);
    let held = xet_file_entry(FILE_PATH, &digest, LARGE_LEN, XET_HASH);
    let gate = ResponseGate::new();
    stage.hub.script_hub(vec![
        preupload_answers(vec![classified_holding(FILE_PATH, HEAD_1, &digest)]),
        moving_head(&[HEAD_1, HEAD_2]),
        lookups(HEAD_1, vec![vec![held.clone()]]),
        Route::held(
            "POST",
            &paths_info_at(HEAD_2),
            entries_answer(vec![held]),
            &gate,
        ),
        token_route(&stage.cas),
        commit_answers(vec![landed()]),
        absent_at(COMMIT_OID),
    ]);
    let cancel = CancellationToken::new();
    let mut pending = spawn_stream_to(
        &stage.layer,
        stream_of(chunked(&content, MIB)),
        WriteOptions::default(),
        Some(cancel.clone()),
    );

    wait_for(&gate).await;
    assert_eq!(
        shard_registrations(&stage.cas),
        1,
        "the Xet commit landed before the elision read"
    );
    cancel.cancel();
    let error = tokio::time::timeout(Duration::from_secs(30), &mut pending)
        .await
        .expect("the cancelled write waited for the Hub")
        .expect("the write task ends")
        .expect_err("a cancelled write does not land");

    assert_eq!(error.code(), ErrorCode::Cancelled, "{error:?}");
    assert_eq!(error.message(), "cancelled by host");
    let captures = stage.hub.hub_captures();
    let mut expected = wire_before_upload();
    expected.push(format!("GET {REVISION}"));
    expected.push(format!("POST {}", paths_info_at(HEAD_2)));
    assert_eq!(wire(&captures), expected, "nothing follows the held lookup");
    assert!(commits(&captures).is_empty(), "nothing is committed");
    gate.release();
}

/// A commit in flight is settled, never raced against the caller's cancel.
/// The Hub holds the commit's answer and the write is cancelled: it stays
/// pending, since a commit abandoned mid-flight is the one thing a retry
/// turns into a duplicate. Once the Hub answers, the write reports the
/// commit that landed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancel_while_the_streamed_commit_is_in_flight_does_not_abandon_it() {
    let _turn = large_run().await;
    let stage = stage().await;
    let gate = ResponseGate::new();
    stage.hub.script_hub(replacing(
        landing_routes(&stage.cas),
        Route::held("POST", COMMIT, landed(), &gate),
    ));
    let content = large_payload(173);
    let cancel = CancellationToken::new();
    let mut pending = spawn_stream_to(
        &stage.layer,
        stream_of(chunked(&content, MIB)),
        WriteOptions::default(),
        Some(cancel.clone()),
    );

    wait_for(&gate).await;
    cancel.cancel();
    // A write that raced its commit against the cancel would return inside
    // this window.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut pending)
            .await
            .is_err(),
        "a commit that was sent is not abandoned on a cancel"
    );

    gate.release();
    let result = tokio::time::timeout(WRITE_BACKSTOP, pending)
        .await
        .expect("the write returns once the commit is answered")
        .expect("the write task ends")
        .expect("the commit landed, so the write did");

    assert_eq!(result.info.etag.as_deref(), Some(&*sha256_hex(&content)));
    assert_eq!(result.info.version.as_deref(), Some(COMMIT_OID));
    let captures = stage.hub.hub_captures();
    assert_eq!(wire(&captures), wire_landed());
    assert_eq!(commits(&captures).len(), 1, "one commit, sent once");
}

// === The write token ===

/// One connection fetches its repository write token once: two streamed
/// writes share it, and the one `GET` goes to the repository's token route
/// at the connection's revision with the Hub bearer. The plugin reads the
/// token from the answer's body: a Hub that answers the body without the
/// `X-Xet-*` headers serves the write as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_repository_write_token_is_fetched_once_across_streamed_writes() {
    let _turn = large_run().await;
    let stage = stage().await;
    let two_writes = |token_answer: ScriptedResponse| {
        vec![
            preupload_answers(vec![
                classified("weights/one.bin", HEAD_1),
                classified("weights/two.bin", HEAD_1),
            ]),
            head(HEAD_1),
            absent_at(HEAD_1),
            xet_token_answers(vec![token_answer]),
            commit_answers(vec![landed()]),
            absent_at(COMMIT_OID),
        ]
    };
    stage.hub.script_hub(two_writes(xet_token(
        stage.cas.url(),
        far_future_exp(),
        CAS_TOKEN,
    )));
    for (seed, path) in [(140u64, "weights/one.bin"), (141, "weights/two.bin")] {
        send(
            &stage.layer,
            Slot::WriteStream,
            path,
            stream_of(chunked(&large_payload(seed), MIB)),
            WriteOptions::default(),
            None,
        )
        .await
        .unwrap_or_else(|err| panic!("{path}: {err:?}"));
    }

    let captures = stage.hub.hub_captures();
    let gets = token_gets(&captures);
    assert_eq!(
        gets.len(),
        1,
        "the second write uses the cached token: {:?}",
        wire(&captures)
    );
    assert_eq!(gets[0].path, XET_WRITE_TOKEN);
    assert_eq!(gets[0].header("authorization"), Some(BEARER));
    assert_eq!(commits(&captures).len(), 2);
    assert_eq!(shard_registrations(&stage.cas), 2);
    assert_cas_credentials(&stage.cas.captures(), CAS_BEARER);

    // The body alone: no `X-Xet-*` header on the answer.
    let plain = self::stage().await;
    plain.hub.script_hub(two_writes(json_response(
        200,
        &write_token_json(plain.cas.url(), far_future_exp(), CAS_TOKEN),
    )));
    send(
        &plain.layer,
        Slot::WriteStream,
        "weights/one.bin",
        stream_of(chunked(&large_payload(142), MIB)),
        WriteOptions::default(),
        None,
    )
    .await
    .expect("the token is read from the answer's body");
    assert_cas_credentials(&plain.cas.captures(), CAS_BEARER);
}

/// The scripts of two streamed writes whose token route answers `first`
/// and then `second`.
fn two_token_routes(first: ScriptedResponse, second: ScriptedResponse) -> Vec<Route> {
    vec![
        lfs_preupload(),
        head(HEAD_1),
        absent_at(HEAD_1),
        xet_token_answers(vec![first, second]),
        commit_answers(vec![landed()]),
        absent_at(COMMIT_OID),
    ]
}

/// A write token the store refuses is not handed to the next streamed
/// write: the refused upload answers `Transient` in the fixed sentence and
/// commits nothing, the token is dropped from the connection's cache, and
/// the next write fetches a fresh one and lands under it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_the_store_refuses_is_dropped_and_the_next_streamed_write_fetches_a_fresh_one() {
    let _turn = large_run().await;
    let stage = stage().await;
    stage.cas.refuse_bearer("cas-first");
    stage.hub.script_hub(two_token_routes(
        xet_token(stage.cas.url(), far_future_exp(), "cas-first"),
        xet_token(stage.cas.url(), far_future_exp(), "cas-second"),
    ));

    let (error, _asked) = refused_large_stream(&stage, 143, WriteOptions::default()).await;
    assert_eq!(error.code(), ErrorCode::Transient, "{error:?}");
    assert_eq!(
        error.message(),
        "the Xet storage upload failed on the network or at the storage service"
    );
    assert!(
        !error.message().contains("cas-first") && !error.message().contains(stage.cas.url()),
        "{}",
        error.message()
    );
    let captures = stage.hub.hub_captures();
    assert!(commits(&captures).is_empty(), "{:?}", wire(&captures));
    assert_eq!(token_gets(&captures).len(), 1);
    assert_eq!(
        shard_registrations(&stage.cas),
        0,
        "nothing is registered under a refused token"
    );

    stream_to(
        &stage.layer,
        stream_of(chunked(&large_payload(144), MIB)),
        WriteOptions::default(),
    )
    .await
    .expect("the next write lands under a fresh token");
    let captures = stage.hub.hub_captures();
    assert_eq!(
        token_gets(&captures).len(),
        2,
        "the refused token is not handed out again: {:?}",
        wire(&captures)
    );
    assert_eq!(commits(&captures).len(), 1);
    assert_bearer_on_every_request(&stage.hub);
}

/// A layer with one tokened repository connection on `main`, and the
/// connection's row, for a test that rotates its credentials.
async fn repo_connection(hub: &MockHub, token: &str) -> (LayerHandle, Connection) {
    let layer = empty_layer().await;
    let connection = add_connection(
        &layer,
        connection_request(hub, REPO_CONFIG, token_bundle(token)),
    )
    .await
    .expect("a repository connection adds");
    assert!(
        matches!(
            connection.auth_state,
            ConnectionAuthState::Authenticated { .. }
        ),
        "{:?}",
        connection.auth_state
    );
    (layer, connection)
}

/// Rotating the connection's bearer invalidates the cached repository
/// write token: the next streamed write fetches a new one with the new
/// bearer, and its store requests carry the token the new bearer minted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rotated_bearer_invalidates_the_cached_repository_token() {
    let _turn = large_run().await;
    let hub = MockHub::start();
    let cas = MockCas::start_with_xorb_grants();
    let (layer, connection) = repo_connection(&hub, "hf_A").await;
    hub.script_hub(two_token_routes(
        xet_token(cas.url(), far_future_exp(), "cas-under-a"),
        xet_token(cas.url(), far_future_exp(), "cas-under-b"),
    ));

    stream_to(
        &layer,
        stream_of(chunked(&large_payload(145), MIB)),
        WriteOptions::default(),
    )
    .await
    .expect("the first write lands");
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
        .expect("the rotation verifies");

    stream_to(
        &layer,
        stream_of(chunked(&large_payload(146), MIB)),
        WriteOptions::default(),
    )
    .await
    .expect("the second write lands");
    assert_cas_credentials(&cas.captures(), "Bearer cas-under-b");

    let captures = hub.hub_captures();
    let mut expected = wire_landed();
    expected.push("GET /api/whoami-v2".to_string());
    expected.extend(wire_landed());
    assert_eq!(
        wire(&captures),
        expected,
        "the rotation verifies, then the next write fetches a token again"
    );
    for capture in &captures[..6] {
        assert_eq!(
            capture.header("authorization"),
            Some("Bearer hf_A"),
            "{}",
            capture.path
        );
    }
    for capture in &captures[6..] {
        assert_eq!(
            capture.header("authorization"),
            Some("Bearer hf_B"),
            "{}",
            capture.path
        );
    }
}

/// A repository token the Hub mints within hf-xet's own refresh margin
/// (thirty seconds) is refreshed by hf-xet before its first store request,
/// at the route the plugin handed it: the repository's token route at the
/// connection's revision, with the Hub bearer. Every store request then
/// carries the refreshed token and none the first. Nothing is in flight
/// when this refresh happens; the test below is the one that holds a xorb
/// across it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hf_xet_refreshes_a_repository_token_already_inside_its_margin_at_the_revisioned_route() {
    let _turn = large_run().await;
    let stage = stage().await;
    stage.hub.script_hub(two_token_routes(
        xet_token(stage.cas.url(), now_secs() + 20, "cas-first"),
        xet_token(stage.cas.url(), fresh_exp(), "cas-second"),
    ));

    stream_to(
        &stage.layer,
        stream_of(chunked(&large_payload(147), MIB)),
        WriteOptions::default(),
    )
    .await
    .expect("the write lands under the refreshed token");

    let captures = stage.hub.hub_captures();
    let gets = token_gets(&captures);
    assert_eq!(
        gets.len(),
        2,
        "the plugin's token GET and hf-xet's refresh: {:?}",
        wire(&captures)
    );
    for get in &gets {
        assert_eq!(get.path, XET_WRITE_TOKEN, "the refresh uses the same route");
        assert_eq!(
            get.header("authorization"),
            Some(BEARER),
            "every token GET carries the Hub bearer"
        );
    }
    assert_eq!(commits(&captures).len(), 1);
    assert_bearer_on_every_request(&stage.hub);
    let cas_captures = stage.cas.captures();
    assert_cas_credentials(&cas_captures, "Bearer cas-second");
    assert!(
        cas_captures
            .iter()
            .all(|capture| capture.header("authorization") != Some("Bearer cas-first")),
        "the near-expiry token never reaches the store"
    );
}

/// hf-xet refreshes a repository token that nears its expiry while a xorb
/// is in flight. The first token has forty seconds left: it reaches the
/// store on the xorb's grant request, and the store then holds the upload
/// to the grant's URL. Once the token is inside hf-xet's thirty-second
/// margin the upload is released: hf-xet fetches the route again with the
/// Hub bearer, and the held xorb's commit, the shard registration and every
/// later request on the store's own routes carry the second token. The
/// write lands with one `lfsFile` commit naming the content's SHA-256. A
/// xorb granted under one token is committed under the next, on hf-xet's
/// side and the plugin's; this mock store accepts any token, so what the
/// Hub's store answers there is not shown here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hf_xet_refreshes_a_repository_token_that_nears_expiry_while_a_xorb_is_in_flight() {
    let _turn = large_run().await;
    let stage = stage().await;
    let exp = now_secs() + 40;
    stage.hub.script_hub(two_token_routes(
        xet_token(stage.cas.url(), exp, "cas-first"),
        xet_token(stage.cas.url(), fresh_exp(), "cas-second"),
    ));
    let hold = stage.cas.hold_xorb_uploads();
    let content = large_payload(148);
    let pending = spawn_stream_to(
        &stage.layer,
        stream_of(chunked(&content, MIB)),
        WriteOptions::default(),
        None,
    );

    hold.wait_held(1).await;
    let before = stage.cas.captures();
    let held_at = before
        .iter()
        .rposition(CasCapture::is_grant_upload)
        .expect("the held request is the upload to a grant's URL");
    let granted = before[..held_at]
        .iter()
        .rfind(|capture| capture.is("POST", "/v1/xorb-grants/"))
        .expect("a grant precedes the upload");
    assert_eq!(
        granted.header("authorization"),
        Some("Bearer cas-first"),
        "the first token reached the store on the grant request"
    );
    assert_eq!(
        token_gets(&stage.hub.hub_captures()).len(),
        1,
        "one token fetch so far: the plugin's"
    );

    // The condition waited for is the clock passing hf-xet's refresh margin.
    while now_secs() + 30 <= exp {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    hold.release();
    let result = tokio::time::timeout(WRITE_BACKSTOP, pending)
        .await
        .expect("the write lands once the store answers")
        .expect("the write task ends")
        .expect("the write lands under the refreshed token");

    let digest = sha256_hex(&content);
    assert_eq!(result.info.etag.as_deref(), Some(&*digest));
    let captures = stage.hub.hub_captures();
    let gets = token_gets(&captures);
    assert_eq!(
        gets.len(),
        2,
        "the plugin's token GET and hf-xet's refresh: {:?}",
        wire(&captures)
    );
    for get in &gets {
        assert_eq!(get.header("authorization"), Some(BEARER));
    }
    let after = &stage.cas.captures()[before.len()..];
    let own_routes: Vec<&CasCapture> = after
        .iter()
        .filter(|capture| !capture.is_grant_upload())
        .collect();
    assert!(
        own_routes
            .iter()
            .any(|capture| capture.is("POST", "/v1/xorb-commits/")),
        "the held xorb is committed after the release: {:?}",
        cas_wire(after)
    );
    assert!(
        own_routes
            .iter()
            .any(|capture| capture.path.ends_with("/shards")),
        "the shard is registered after the release"
    );
    for capture in own_routes {
        assert_eq!(
            capture.header("authorization"),
            Some("Bearer cas-second"),
            "{} {}: sent after the refresh, under the second token",
            capture.method,
            capture.path
        );
    }
    let posted = commits(&captures);
    assert_eq!(posted.len(), 1);
    assert_lfs_file_line(posted[0], FILE_PATH, &digest, LARGE_LEN);
    assert_eq!(
        stage.cas.registered_files()[0].sha256.as_deref(),
        Some(&*digest)
    );
}

/// A token fetch the Hub refuses fails the streamed write with nothing
/// uploaded and nothing committed: `401`, `403` and `404` map by the shared
/// table, after `preupload` and the two reads.
#[tokio::test]
async fn a_refused_token_fetch_fails_the_streamed_write_without_an_upload_or_a_commit() {
    let _turn = large_run().await;
    for (seed, (status, code)) in (150u64..).zip([
        (401, ErrorCode::AuthRequired),
        (403, ErrorCode::PermissionDenied),
        (404, ErrorCode::NotFound),
    ]) {
        let what = format!("the token route answered {status}");
        let stage = stage().await;
        stage.hub.script_hub(replacing(
            landing_routes(&stage.cas),
            xet_token_answers(vec![status_answer(status)]),
        ));

        let (error, asked) = refused_large_stream(&stage, seed, WriteOptions::default()).await;

        assert_eq!(error.code(), code, "{what}: {error:?}");
        assert!(
            !format!("{error:?}").contains(SECRET_TEXT),
            "{what}: {error:?}"
        );
        assert_refused_before_the_upload(&what, &stage, asked, &wire_before_upload()).await;
    }
}

/// A token answer naming a store this plugin does not send to is refused
/// for a repository before any store request: a `file:` URL, cleartext
/// `http` to a host that is not loopback, and a URL carrying credentials
/// are each `PermissionDenied`, naming the rule and never the URL. Nothing
/// is cached by a refusal.
#[tokio::test]
async fn a_cas_endpoint_off_https_or_loopback_is_refused_for_a_repository_before_any_cas_request() {
    let _turn = large_run().await;
    let stage = stage().await;
    let refused = [
        "file:///tmp/cas",
        "http://cas.example",
        "https://user:secret@cas.example",
    ];
    stage.hub.script_hub(replacing(
        landing_routes(&stage.cas),
        xet_token_answers(
            refused
                .iter()
                .map(|url| xet_token(url, far_future_exp(), CAS_TOKEN))
                .collect(),
        ),
    ));

    for (index, (seed, url)) in (155u64..).zip(refused).enumerate() {
        let (error, asked) = refused_large_stream(&stage, seed, WriteOptions::default()).await;
        assert_eq!(error.code(), ErrorCode::PermissionDenied, "{url}: {error}");
        assert!(
            error.message().starts_with(
                "Hugging Face named a Xet storage endpoint this plugin does not send to"
            ),
            "{url}: {}",
            error.message()
        );
        assert!(
            !error.message().contains("file:")
                && !error.message().contains("cas.example")
                && !error.message().contains("secret"),
            "{url}: the refusal names no URL: {}",
            error.message()
        );
        assert_eq!(asked.in_all().await, HEAD_CHUNKS, "{url}");
        assert_eq!(
            token_gets(&stage.hub.hub_captures()).len(),
            index + 1,
            "{url}: nothing is cached by a refusal"
        );
    }
    assert_eq!(
        stage.cas.hits(),
        0,
        "a refused endpoint is never sent a byte"
    );
    assert!(commits(&stage.hub.hub_captures()).is_empty());
}

/// A revision with a slash is one percent-encoded segment of the token
/// route, as it is of every other route of the write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revision_with_a_slash_is_one_encoded_segment_of_the_token_route() {
    let _turn = large_run().await;
    let hub = MockHub::start();
    let cas = MockCas::start_with_xorb_grants();
    let layer = repo_layer_with(
        &hub,
        Some(TOKEN),
        vec![("revision", ConfigValue::String("feature/x".into()))],
    )
    .await;
    hub.script_hub(vec![
        Route::new(
            "POST",
            &format!("{API}/preupload/"),
            classified(FILE_PATH, HEAD_1),
        ),
        Route::new("GET", &format!("{API}/revision/"), head_answer(HEAD_1)),
        Route::new(
            "POST",
            &format!("{API}/paths-info/"),
            entries_answer(Vec::new()),
        ),
        Route::new(
            "GET",
            &format!("{API}/xet-write-token/"),
            xet_token(cas.url(), far_future_exp(), CAS_TOKEN),
        ),
        Route::new("POST", &format!("{API}/commit/"), landed()),
    ]);

    stream_to(
        &layer,
        stream_of(chunked(&large_payload(160), MIB)),
        WriteOptions::default(),
    )
    .await
    .expect("the stream lands on a branch whose name has a slash");

    assert_eq!(
        wire(&hub.hub_captures()),
        [
            format!("POST {API}/preupload/feature%2Fx"),
            format!("GET {API}/revision/feature%2Fx"),
            format!("POST {}", paths_info_at(HEAD_1)),
            format!("GET {API}/xet-write-token/feature%2Fx"),
            format!("POST {API}/commit/feature%2Fx"),
            format!("POST {}", paths_info_at(COMMIT_OID)),
        ]
    );
}

// === Refusals before the first pull ===

/// A streamed repository write that cannot start never pulls its stream,
/// on `write` and on `write_stream` (both slots): user metadata, a
/// directory address, an address pinned with `?revision=`, an empty
/// `MatchEtag` and a token cancelled beforehand are each refused before any
/// request, with the stream dropped unasked.
#[tokio::test]
async fn a_stream_is_not_pulled_when_the_repository_write_cannot_start() {
    let stage = stage().await;
    stage.hub.script_hub(landing_routes(&stage.cas));
    let mut metadata = UserMetadata::new();
    metadata.insert("owner".into(), "tester".into());
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let refusals = [
        (
            "user metadata",
            FILE_PATH,
            WriteOptions {
                user_metadata: Some(metadata),
                ..WriteOptions::default()
            },
            None,
            ErrorCode::Unsupported,
            Some("the Hugging Face Hub stores no per-object user metadata"),
        ),
        (
            "a directory address",
            "weights/dir/",
            WriteOptions::default(),
            None,
            ErrorCode::InvalidArgument,
            Some("write target is a directory"),
        ),
        (
            "an address pinned to a revision",
            "weights/model.bin?revision=main",
            WriteOptions::default(),
            None,
            ErrorCode::InvalidArgument,
            None,
        ),
        (
            "an empty MatchEtag",
            FILE_PATH,
            match_etag(""),
            None,
            ErrorCode::InvalidArgument,
            Some("if_dest names an empty etag; supply the etag a stat or write returned"),
        ),
        (
            "a token cancelled beforehand",
            FILE_PATH,
            WriteOptions::default(),
            Some(cancelled),
            ErrorCode::Cancelled,
            Some("cancelled by host"),
        ),
    ];
    for slot in BOTH_SLOTS {
        for (what, path, options, cancel, code, sentence) in refusals.clone() {
            let (body, asked) = untouchable_stream();
            let error = send(&stage.layer, slot, path, body, options, cancel)
                .await
                .expect_err("the write cannot start");
            assert_eq!(error.code(), code, "{what}, {slot:?}: {error:?}");
            if let Some(sentence) = sentence {
                assert_eq!(error.message(), sentence, "{what}, {slot:?}");
            }
            assert_eq!(
                asked.in_all().await,
                0,
                "{what}, {slot:?}: the stream is never asked"
            );
        }
    }
    assert_eq!(stage.hub.hub_hits(), 0, "the refusals precede any request");
    assert_eq!(stage.cas.hits(), 0);
}

// === Where the stream is pulled ===

/// A repository stream is pulled off the runtime's worker, by the
/// read-ahead and by the upload's puller alike. On a runtime with one
/// worker, the shape of the plugin's own, the source here produces each
/// chunk by asking a task on that same runtime and blocking until it
/// answers. Pulled on the worker, the pull would block the only thread that
/// can run the answering task and the write would never return; the test
/// thread waits on its own clock, since a blocked worker stops the
/// runtime's timer too. A small stream and a large one both land.
#[test]
fn a_repository_stream_whose_source_needs_the_runtime_is_still_pulled() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a one-worker runtime builds");
    let (done, outcome) = std::sync::mpsc::channel();
    runtime.spawn(async move {
        let _turn = large_run().await;
        let mut landed_sizes = Vec::new();
        for (seed, large) in [(161u64, false), (162, true)] {
            let stage = stage().await;
            let chunks = if large {
                stage.hub.script_hub(landing_routes(&stage.cas));
                chunked(&large_payload(seed), MIB)
            } else {
                let content = text_bytes(seed, 3000);
                stage.hub.script_hub(vec![
                    regular_preupload(FILE_PATH),
                    commit_answers(vec![landed()]),
                    absent_at(COMMIT_OID),
                ]);
                chunked(&content, 1000)
            };
            let total: usize = chunks.iter().map(Vec::len).sum();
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
            let result = stream_to(&stage.layer, body, WriteOptions::default()).await;
            let posted = commits(&stage.hub.hub_captures()).len();
            landed_sizes.push((result, posted, total));
        }
        let _ = done.send(landed_sizes);
    });

    let Ok(landed_sizes) = outcome.recv_timeout(WRITE_BACKSTOP) else {
        // Dropping a runtime whose worker is blocked waits for that worker.
        std::mem::forget(runtime);
        panic!("the stream was pulled on the runtime's worker");
    };
    assert_eq!(landed_sizes.len(), 2);
    for (result, posted, total) in landed_sizes {
        let result = result.unwrap_or_else(|err| panic!("{total} bytes: {err:?}"));
        assert_eq!(result.info.size, Some(total as u64));
        assert_eq!(posted, 1, "{total} bytes: one commit for the write");
    }
}

// === Logs ===

/// Nothing a streamed repository write logs carries a credential: neither
/// the Hub bearer nor the CAS token appears in any field of any event
/// recorded on any thread while the write runs, hf-xet's own events
/// included, while the write's own milestone is logged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_streamed_repository_write_logs_neither_the_hub_bearer_nor_the_cas_token() {
    /// Credentials no other test of this binary uses, so an event another
    /// test logs meanwhile cannot hold them.
    const LOGGED_TOKEN: &str = "hf_logged_stream_token";
    const LOGGED_CAS_TOKEN: &str = "cas-logged-stream-token";
    let _turn = large_run().await;
    let capture = ProcessLogs::start();
    let hub = MockHub::start();
    let cas = MockCas::start_with_xorb_grants();
    let layer = repo_layer(&hub, Some(LOGGED_TOKEN)).await;
    hub.script_hub(replacing(
        landing_routes(&cas),
        xet_token_answers(vec![xet_token(
            cas.url(),
            far_future_exp(),
            LOGGED_CAS_TOKEN,
        )]),
    ));

    stream_to(
        &layer,
        stream_of(chunked(&large_payload(163), MIB)),
        WriteOptions::default(),
    )
    .await
    .expect("the stream lands");
    assert!(
        cas.captures().iter().any(|capture| {
            capture.header("authorization") == Some(&*format!("Bearer {LOGGED_CAS_TOKEN}"))
        }),
        "the CAS token was in use while the events were recorded"
    );

    let events = capture.events();
    assert!(
        events.iter().any(|event| {
            event
                .field_text("message")
                .is_some_and(|message| message.contains("the Xet commit landed"))
        }),
        "the Xet commit is logged: {events:?}"
    );
    for event in &events {
        for (name, value) in event.fields().iter().chain(event.span_fields()) {
            assert!(
                !value.contains(LOGGED_TOKEN) && !value.contains(LOGGED_CAS_TOKEN),
                "{name}={value}: a credential reached the log"
            );
        }
    }
}

// === A revision that is not a branch ===

/// A large stream on a branch that does not exist is refused by
/// `preupload`, its first request: `NotFound` in the shared table's
/// sentence with none of the Hub's words, unguarded and under `Fail`, with
/// no head read, no token fetch and no store traffic, after the read-ahead
/// and no further pull.
#[tokio::test]
async fn a_large_stream_on_a_branch_that_does_not_exist_is_refused_by_preupload() {
    let _turn = large_run().await;
    for (seed, (what, options)) in (164u64..).zip([
        ("unguarded", WriteOptions::default()),
        ("under Fail", fail_if_exists()),
    ]) {
        let stage = stage().await;
        stage.hub.script_hub(replacing(
            landing_routes(&stage.cas),
            preupload_answers(vec![revision_not_found("main")]),
        ));

        let (error, asked) = refused_large_stream(&stage, seed, options).await;

        assert_eq!(error.code(), ErrorCode::NotFound, "{what}: {error:?}");
        assert_eq!(
            error.message(),
            "Hugging Face path not found (x-error-code: RevisionNotFound)",
            "{what}"
        );
        assert!(
            !format!("{error:?}").contains("Invalid rev id"),
            "{what}: {error:?}"
        );
        assert_refused_before_the_upload(what, &stage, asked, &[format!("POST {PREUPLOAD}")]).await;
    }
}

/// A branch that goes away once `preupload` has passed is refused at the
/// head read, unguarded and under `Fail` alike: `NotFound` after two
/// requests, with no token fetch and nothing uploaded.
#[tokio::test]
async fn a_branch_that_goes_away_after_preupload_is_refused_at_the_head_read() {
    let _turn = large_run().await;
    for (seed, (what, options)) in (166u64..).zip([
        ("unguarded", WriteOptions::default()),
        ("under Fail", fail_if_exists()),
    ]) {
        let stage = stage().await;
        stage.hub.script_hub(replacing(
            landing_routes(&stage.cas),
            Route::new("GET", REVISION, revision_not_found("main")),
        ));

        let (error, asked) = refused_large_stream(&stage, seed, options).await;

        assert_eq!(error.code(), ErrorCode::NotFound, "{what}: {error:?}");
        assert!(
            !format!("{error:?}").contains("Invalid rev id"),
            "{what}: {error:?}"
        );
        assert_refused_before_the_upload(what, &stage, asked, &wire_before_upload()[..2]).await;
    }
}

/// A large stream to a tag-named revision is refused at the commit, after
/// its upload: nothing before the commit tells a tag from a branch, so the
/// answer is the commit's `400` in the status table's sentence, with none
/// of the Hub's words, after one upload and one commit. The write token
/// stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_stream_to_a_tag_named_revision_is_refused_at_the_commit_after_its_upload() {
    let _turn = large_run().await;
    let stage = stage().await;
    stage.hub.script_hub(replacing(
        landing_routes(&stage.cas),
        commit_answers(vec![tag_refused()]),
    ));

    let (error, asked) = refused_large_stream(&stage, 168, WriteOptions::default()).await;

    assert_eq!(error.code(), ErrorCode::InvalidArgument, "{error:?}");
    assert_eq!(
        error.message(),
        "Hugging Face rejected the request as malformed (HTTP 400)"
    );
    let rendered = format!("{error:?}");
    for hub_text in ["tag", "You cannot commit", "same name"] {
        assert!(!rendered.contains(hub_text), "{hub_text}: {rendered}");
    }
    let captures = stage.hub.hub_captures();
    assert_eq!(wire(&captures).len(), 5, "everything up to the commit");
    assert_eq!(commits(&captures).len(), 1, "one commit, refused");
    assert_eq!(
        shard_registrations(&stage.cas),
        1,
        "the whole upload was made"
    );
    assert_eq!(asked.in_all().await, LARGE_CHUNKS + 1);

    stage.hub.script_hub(landing_routes(&stage.cas));
    stream_to(
        &stage.layer,
        stream_of(chunked(&large_payload(169), MIB)),
        WriteOptions::default(),
    )
    .await
    .expect("the next write lands");
    assert!(
        token_gets(&stage.hub.hub_captures()).is_empty(),
        "a refused commit never drops the cached token"
    );
}

// === The store's other xorb route ===

/// A store that grants no xorb uploads is served through hf-xet's direct
/// route: the grant request is answered `404` and the xorb is posted to the
/// store itself. The Hub's wire and the `lfsFile` line are those of a write
/// on the grant route, and every store request carries the CAS token.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_stream_lands_through_the_direct_xorb_route_when_the_store_grants_none() {
    let _turn = large_run().await;
    let stage = stage_on(MockCas::start()).await;
    stage.hub.script_hub(landing_routes(&stage.cas));
    let content = large_payload(170);
    let digest = sha256_hex(&content);

    let result = stream_to(
        &stage.layer,
        stream_of(chunked(&content, MIB)),
        WriteOptions::default(),
    )
    .await
    .expect("the stream lands through the direct route");

    assert_eq!(result.info.etag.as_deref(), Some(&*digest));
    let captures = stage.hub.hub_captures();
    assert_eq!(wire(&captures), wire_landed());
    assert_no_lfs_batch(&captures);
    let posted = commits(&captures);
    assert_lfs_file_line(posted[0], FILE_PATH, &digest, LARGE_LEN);
    let cas_captures = stage.cas.captures();
    assert_eq!(
        cas_wire(&cas_captures),
        [
            "POST /v1/xorb-grants/default",
            "POST /v1/xorbs/default",
            "POST /v2/shards",
        ],
        "a grant that is refused, the xorb posted directly, the shard"
    );
    let statuses: Vec<u16> = cas_captures
        .iter()
        .filter(|capture| !capture.is("GET", "/v1/chunks/"))
        .map(|capture| capture.status)
        .collect();
    assert_eq!(statuses, [404, 200, 200]);
    assert!(
        cas_captures
            .iter()
            .all(|capture| !capture.is_grant_upload()),
        "no upload to a grant's URL on a store that grants none"
    );
    assert_cas_credentials(&cas_captures, CAS_BEARER);
    let registered = stage.cas.registered_files();
    assert_eq!(registered[0].sha256.as_deref(), Some(&*digest));
    assert_eq!(registered[0].size, LARGE_LEN);
}
