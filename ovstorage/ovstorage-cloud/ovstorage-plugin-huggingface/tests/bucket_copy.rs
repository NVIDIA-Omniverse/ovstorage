// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Storage Bucket `copy` and `rename` through the Hugging Face layer, driven
//! against a mock Hub: the wire shape of a copy (the source's paths-info
//! lookup, one `copyFile` batch line naming the xet hash that lookup read,
//! the destination's read-back) and of a rename (the lookup, the `copyFile`
//! batch, then the `deleteFile` batch, with the destination's read-back
//! between them and the source's lookup after them only when a batch answer
//! counts no line as applied), that neither fetches a Xet write
//! token nor reaches a store, how `if_source` is judged against the source's
//! xet hash, the refusals answered before any request (the same object at
//! both ends, a precondition the batch cannot judge, a pinned or
//! directory-shaped address, two connections, a connection that advertises
//! neither slot), how the Hub's lookup and batch answers map without echoing
//! their text, what a copy and a rename make of an accepted batch answer
//! that counts no line as applied, what a rename makes of such an answer to
//! its delete batch, where cancellation is honoured, and what a rename
//! reports when its copy landed and its delete was not confirmed.
//!
//! No test here reaches hf-xet, so all run on the default runtime. A mock
//! Xet store is started wherever a batch lands, only to show it was never
//! reached.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ovstorage_plugin::{
    Body, CancellationToken, Capabilities, ConfigValue, ConnectionAuthState, CopyOptions,
    CopyRequest, DeleteOptions, DeleteRequest, ErrorCode, ErrorContext, EtagStrength, Extensions,
    IfDestExists, LayerHandle, ObjectInfo, ObjectKind, RenameOptions, RenameRequest, Request,
    Result, Url, WriteOptions, WriteRequest, WriteResult, WriteStep,
};
use ovstorage_plugin_test::{CapturedRequest, ResponseGate, Route, ScriptedResponse};
use ovstorage_test_log::ProcessLogs;
use serde_json::json;

mod support;
use support::mock_cas::MockCas;
use support::mock_hub::{
    BUCKET_BATCH, BUCKET_CONFIG, BUCKET_ENTRY_MTIME, BUCKET_ENTRY_UPLOADED_AT, BUCKET_PATHS_INFO,
    BUCKET_TREE, BUCKET_WRITE_TOKEN, MockHub, REPO_CONFIG, add_bucket_connection, add_connection,
    batch_result_json, bucket_address, bucket_address_in, bucket_file_entry, bucket_layer,
    bucket_layer_with, connection_request, cut_short, empty_layer, far_future_exp, json_body,
    json_response, ndjson_lines, redirect_response, repo_address, request_path, request_query,
    route_json, route_status, timestamp, token_bundle, under_retry, with_header, write_token_route,
};

const TOKEN: &str = "hf_tok";
const BEARER: &str = "Bearer hf_tok";
/// The object every copy and rename here reads, and where it puts it.
const SRC: &str = "data/a.bin";
const DST: &str = "copies/b.bin";
/// The xet hash and size the scripted paths-info reports for the source.
const HASH: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
const SIZE: u64 = 4096;
/// A xet hash of other content: what a caller's stale etag names, and what
/// another writer leaves at a path.
const OTHER_HASH: &str = "1b4f0e9851971998e732078544c96b36c3d01cedf7caa332359d6f1d83567014";
/// The error text a scripted Hub answer carries, which no message may echo.
const SECRET_TEXT: &str = "SECRET TEXT";
/// The second bucket a cross-connection test puts on the layer.
const OTHER_BUCKET: &str = "acme/other";
/// The next action a half-done rename reports for [`SRC`], [`DST`] and
/// [`HASH`], spelled out here independently of the plugin.
const HALF_DONE_NEXT_ACTION: &str = "The destination 'copies/b.bin' is committed with etag \
     9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08. Whether the source \
     'data/a.bin' was deleted is unknown: a delete can be applied and still report failure when \
     its answer is lost. Inspect both addresses before deleting either one. The source is the \
     renamed object only while its etag is still \
     9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08; a Storage Bucket delete \
     takes no precondition, so another writer can replace the source between that check and the \
     delete.";
/// What a copy reports when its batch answer counts no line as applied and
/// its read-back does not show the copied hash, spelled out here
/// independently of the plugin.
const COPY_UNCONFIRMED_MESSAGE: &str = "Hugging Face answered the Storage Bucket copy batch \
     without reporting its line as applied, and the destination's read-back did not show the \
     copied content";
const COPY_UNCONFIRMED_NEXT_ACTION: &str = "The source is untouched and the destination's state \
     is unknown: the Hub's answer does not say whether it holds the copy. Inspect the \
     destination before relying on it or removing the source. Repeating the copy is safe.";
/// What a rename reports when its copy batch answer counts no line as
/// applied and the destination's read-back does not show the copied hash,
/// spelled out here independently of the plugin.
const RENAME_COPY_UNCONFIRMED_MESSAGE: &str = "Hugging Face answered the Storage Bucket rename's \
     copy batch without reporting its line as applied, and the destination's read-back did not \
     show the copied content; the delete of the source was not sent";
const RENAME_COPY_UNCONFIRMED_NEXT_ACTION: &str = "The source is untouched and the destination's \
     state is unknown: neither the Hub's answer nor the read-back shows that it holds the copy. \
     Inspect the destination before repeating the rename.";
/// The message of a half-done rename of [`SRC`] to [`DST`], up to the
/// sentence it quotes for what left the delete unconfirmed.
const HALF_DONE_PREFIX: &str = "Hugging Face Storage Bucket rename copied 'data/a.bin' to \
     'copies/b.bin', but the delete of the source was not confirmed (";
/// How long a call that must return while the Hub still holds an answer is
/// waited for before the test fails.
const RETURN_BACKSTOP: Duration = Duration::from_secs(30);

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("the clock is past the epoch")
            .as_millis(),
    )
    .expect("milliseconds fit")
}

// === Layer calls ===

async fn copy(
    layer: &LayerHandle,
    source: Url,
    destination: Url,
    options: CopyOptions,
    cancel: Option<CancellationToken>,
) -> Result<WriteStep> {
    layer
        .copy(
            Request::new(CopyRequest {
                source,
                destination,
                options,
            }),
            cancel,
        )
        .await
}

async fn rename(
    layer: &LayerHandle,
    source: Url,
    destination: Url,
    options: RenameOptions,
    cancel: Option<CancellationToken>,
) -> Result<()> {
    layer
        .rename(
            Request::new(RenameRequest {
                source,
                destination,
                options,
            }),
            cancel,
        )
        .await
}

/// [`copy`] of [`SRC`] to [`DST`] with default options, as the result it
/// lands.
async fn copy_lands(layer: &LayerHandle) -> WriteResult {
    done(
        copy(
            layer,
            bucket_address(SRC),
            bucket_address(DST),
            CopyOptions::default(),
            None,
        )
        .await
        .expect("the copy lands"),
    )
}

/// The result of a copy that completed.
fn done(step: WriteStep) -> WriteResult {
    match step {
        WriteStep::Done(result) => result,
        other => panic!("a bucket copy completes in one step: {other:?}"),
    }
}

/// The two-address operations, for the refusals both answer alike.
#[derive(Clone, Copy, Debug)]
enum Op {
    Copy,
    Rename,
}

impl Op {
    const BOTH: [Self; 2] = [Self::Copy, Self::Rename];

    /// The operation's name in the plugin's messages.
    fn name(self) -> &'static str {
        match self {
            Self::Copy => "copy",
            Self::Rename => "rename",
        }
    }

    /// Run the operation with `if_dest` and `cancel` and nothing else set,
    /// discarding what a copy reports.
    async fn run(
        self,
        layer: &LayerHandle,
        source: Url,
        destination: Url,
        if_dest: IfDestExists,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        match self {
            Self::Copy => {
                let options = CopyOptions {
                    if_dest,
                    ..CopyOptions::default()
                };
                copy(layer, source, destination, options, cancel)
                    .await
                    .map(|_| ())
            }
            Self::Rename => {
                let options = RenameOptions {
                    if_dest,
                    ..RenameOptions::default()
                };
                rename(layer, source, destination, options, cancel).await
            }
        }
    }

    /// [`Self::run`] with no precondition and no cancellation.
    async fn plain(self, layer: &LayerHandle, source: Url, destination: Url) -> Result<()> {
        self.run(layer, source, destination, IfDestExists::Overwrite, None)
            .await
    }
}

async fn root_capabilities(layer: &LayerHandle, root: &Url) -> Capabilities {
    layer
        .root_info_for(root, &Extensions::default(), None)
        .await
        .unwrap()
        .capabilities
}

/// Wait, off the runtime's worker, until the request `gate` holds has
/// reached the Hub.
async fn held_request_arrived(gate: &ResponseGate) {
    let arrived = gate.clone();
    tokio::task::spawn_blocking(move || arrived.wait_requested())
        .await
        .expect("the held request reached the Hub");
}

// === Hub scripts ===

/// The source as paths-info and a tree page spell a file.
fn source_entry(path: &str, size: u64, hash: &str) -> serde_json::Value {
    bucket_file_entry(path, size, hash)
}

/// A paths-info answer naming one entry.
fn found(entry: serde_json::Value) -> ScriptedResponse {
    json_response(200, &json!([entry]))
}

/// A paths-info answer naming nothing: no file at the path.
fn nothing() -> ScriptedResponse {
    json_response(200, &json!([]))
}

/// `POST paths-info` answering `responses` in order, the last one repeated.
fn lookups(responses: Vec<ScriptedResponse>) -> Route {
    Route::sequence("POST", BUCKET_PATHS_INFO, responses)
}

/// `POST paths-info` naming [`SRC`] as a file with [`HASH`] on every hit.
fn source_present() -> Route {
    lookups(vec![found(source_entry(SRC, SIZE, HASH))])
}

/// `POST batch` answering `responses` in order, the last one repeated.
fn batch_answers(responses: Vec<ScriptedResponse>) -> Route {
    Route::sequence("POST", BUCKET_BATCH, responses)
}

/// The batch answer that accepts its one line.
fn accepted() -> ScriptedResponse {
    json_response(200, &batch_result_json(true, 1, 1, &[]))
}

/// The batch answers that report success and list no failure, yet do not
/// count the one line as applied: nothing processed, processed and not
/// succeeded, and no counts at all.
fn accepted_without_an_applied_line() -> [(&'static str, ScriptedResponse); 3] {
    [
        (
            "nothing processed",
            json_response(200, &batch_result_json(true, 0, 0, &[])),
        ),
        (
            "processed and not succeeded",
            json_response(200, &batch_result_json(true, 1, 0, &[])),
        ),
        (
            "no counts",
            json_response(200, &json!({ "success": true, "failed": [] })),
        ),
    ]
}

/// The destination read-backs that do not show [`DST`] carrying [`HASH`]:
/// nothing at the path, other content there, and a lookup the Hub refuses.
fn read_backs_without_the_copied_hash() -> [(&'static str, ScriptedResponse); 3] {
    [
        ("an empty read-back", nothing()),
        (
            "a read-back showing other content",
            found(bucket_file_entry(DST, 3, OTHER_HASH)),
        ),
        (
            "a refused read-back",
            json_response(500, &json!({ "error": SECRET_TEXT })),
        ),
    ]
}

/// The batch answer that lists `path` as failed, under `status`: `422` is
/// what the Hub gives a batch whose only line failed, `200` what it gives a
/// batch of several lines of which some failed.
fn refused(status: u16, path: &str) -> ScriptedResponse {
    json_response(
        status,
        &batch_result_json(false, 1, 0, &[(path, SECRET_TEXT)]),
    )
}

/// `GET tree/...` answering `entries`: the one-entry page the prefix probe
/// reads.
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

/// The captured batch POSTs, in wire order.
fn batches(captures: &[CapturedRequest]) -> Vec<&CapturedRequest> {
    captures
        .iter()
        .filter(|capture| capture.method == "POST" && capture.path == BUCKET_BATCH)
        .collect()
}

fn paths_info_posts(captures: &[CapturedRequest]) -> usize {
    captures
        .iter()
        .filter(|capture| capture.method == "POST" && capture.path == BUCKET_PATHS_INFO)
        .count()
}

/// The lines of a captured batch, as JSON: the body is NDJSON and every
/// line, the last included, ends in a newline.
fn batch_lines(batch: &CapturedRequest) -> Vec<serde_json::Value> {
    assert_eq!(
        batch.header("content-type"),
        Some("application/x-ndjson"),
        "a batch is NDJSON"
    );
    assert!(
        batch.body.ends_with(b"\n"),
        "the last line is newline-terminated: {:?}",
        String::from_utf8_lossy(&batch.body)
    );
    ndjson_lines(batch)
}

/// The one line of a captured batch.
fn batch_line(batch: &CapturedRequest) -> serde_json::Value {
    let lines = batch_lines(batch);
    assert_eq!(lines.len(), 1, "one operation per batch: {lines:?}");
    lines.into_iter().next().unwrap()
}

/// The `copyFile` line binding [`DST`] to [`HASH`] in this bucket, with the
/// `mtime` the captured line carried: the six keys the Hub's own client
/// sends, and no source path.
fn copy_file_line(mtime: u64) -> serde_json::Value {
    json!({
        "type": "copyFile",
        "path": DST,
        "xetHash": HASH,
        "mtime": mtime,
        "sourceRepoType": "bucket",
        "sourceRepoId": "acme/demo",
    })
}

/// Assert `batch` is exactly the [`copy_file_line`] and return its `mtime`.
fn assert_copy_file_batch(batch: &CapturedRequest) -> u64 {
    let line = batch_line(batch);
    let mtime = line["mtime"]
        .as_u64()
        .unwrap_or_else(|| panic!("mtime is an integer of milliseconds: {line}"));
    assert_eq!(line, copy_file_line(mtime), "exactly the six copyFile keys");
    mtime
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

fn metadata<'a>(info: &'a ObjectInfo, key: &str) -> Option<&'a str> {
    info.system_metadata
        .as_ref()
        .and_then(|metadata| metadata.get(key))
        .map(String::as_str)
}

/// Assert `info` is the copied object as the copy's own facts describe it,
/// with nothing the bucket's entry would add: the destination address, the
/// copied hash as a strong etag and under `hf.xet-hash`, the source's size,
/// the time the batch line carried, and no version.
fn assert_committed_facts(info: &ObjectInfo, mtime_ms: u64, what: &str) {
    assert_eq!(info.address, bucket_address(DST), "{what}");
    assert_eq!(info.kind, ObjectKind::File, "{what}");
    assert_eq!(info.etag.as_deref(), Some(HASH), "{what}");
    assert_eq!(info.etag_strength, EtagStrength::Strong, "{what}");
    assert_eq!(metadata(info, "hf.xet-hash"), Some(HASH), "{what}");
    assert_eq!(info.size, Some(SIZE), "{what}: the source's size");
    assert_eq!(
        info.mtime,
        Some(UNIX_EPOCH + Duration::from_millis(mtime_ms)),
        "{what}: the time the copyFile line carried"
    );
    assert_eq!(
        metadata(info, "hf.uploaded-at"),
        None,
        "{what}: nothing is taken from an entry that is not the copy"
    );
    assert_eq!(info.version, None, "{what}: a bucket keeps no history");
    assert_eq!(info.versioned_address, None, "{what}");
}

// === The copy ===

/// A copy is the source's paths-info lookup, one `copyFile` batch line and
/// the destination's read-back, and nothing else: no Xet write token is
/// fetched and neither the Xet store nor the off-origin store is reached.
/// The line is NDJSON, newline-terminated, and carries exactly the six keys
/// the Hub's own client sends: the destination path, the xet hash the
/// lookup read, an integer millisecond `mtime` from the copy's own clock,
/// and this bucket as the repository that holds the content. The result is
/// a completed step describing the destination as the read-back shows it.
#[tokio::test]
async fn a_copy_is_one_lookup_one_copy_file_line_and_a_read_back() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        lookups(vec![
            found(source_entry(SRC, SIZE, HASH)),
            found(bucket_file_entry(DST, SIZE, HASH)),
        ]),
        batch_answers(vec![accepted()]),
        // Served if asked for, so a copy that uploaded would reach the store.
        write_token_route(cas.url(), far_future_exp(), "cas-token"),
    ]);

    let before = now_ms();
    let result = copy_lands(&layer).await;
    let after = now_ms();

    let captures = hub.hub_captures();
    assert_eq!(
        wire(&captures),
        [
            "POST /api/buckets/acme/demo/paths-info",
            "POST /api/buckets/acme/demo/batch",
            "POST /api/buckets/acme/demo/paths-info",
        ],
        "the lookup, one batch, the read-back; no write token"
    );
    assert_eq!(json_body(&captures[0]), json!({ "paths": [SRC] }));
    let mtime = assert_copy_file_batch(&captures[1]);
    assert!(
        (before..=after).contains(&mtime),
        "mtime {mtime} is the copy's own clock, within {before}..={after}"
    );
    assert_eq!(json_body(&captures[2]), json!({ "paths": [DST] }));
    assert!(
        captures
            .iter()
            .all(|capture| capture.path != BUCKET_WRITE_TOKEN),
        "a copy fetches no Xet write token"
    );

    let info = &result.info;
    assert_eq!(info.address, bucket_address(DST));
    assert_eq!(info.kind, ObjectKind::File);
    assert_eq!(info.etag.as_deref(), Some(HASH));
    assert_eq!(info.etag_strength, EtagStrength::Strong);
    assert_eq!(info.size, Some(SIZE));
    assert_eq!(
        info.mtime,
        Some(timestamp(BUCKET_ENTRY_MTIME)),
        "the read-back entry's own time, not the line's"
    );
    assert_eq!(metadata(info, "hf.xet-hash"), Some(HASH));
    assert_eq!(
        metadata(info, "hf.uploaded-at"),
        Some(BUCKET_ENTRY_UPLOADED_AT)
    );
    assert_eq!(
        metadata(info, "hf.content-type"),
        Some("application/octet-stream")
    );
    assert_eq!(info.version, None, "a bucket keeps no history");
    assert_eq!(info.versioned_address, None);

    assert_hub_bearer_everywhere(&hub, BEARER);
    assert_eq!(cas.hits(), 0, "a copy uploads nothing");
}

/// A batch whose answer counts the line as applied has landed by the time
/// the destination is read back, so a read-back that shows nothing, shows
/// another writer's content, or is refused does not fail the copy: the
/// result is the destination with the copied hash, the source's size and
/// the time the line carried, and takes nothing from an entry that is not
/// the copy.
#[tokio::test]
async fn a_copy_whose_read_back_is_empty_reports_the_committed_facts() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let read_backs = read_backs_without_the_copied_hash();
    for (what, read_back) in read_backs {
        hub.script_hub(vec![
            lookups(vec![found(source_entry(SRC, SIZE, HASH)), read_back]),
            batch_answers(vec![accepted()]),
        ]);

        let result = copy_lands(&layer).await;

        let captures = hub.hub_captures();
        assert_eq!(
            wire(&captures),
            [
                "POST /api/buckets/acme/demo/paths-info",
                "POST /api/buckets/acme/demo/batch",
                "POST /api/buckets/acme/demo/paths-info",
            ],
            "{what}"
        );
        let mtime = assert_copy_file_batch(&captures[1]);
        assert_committed_facts(&result.info, mtime, what);
    }
}

/// An accepted batch answer that counts no line as applied (nothing
/// processed, processed and not succeeded, no counts at all) does not say
/// the destination is bound, so the copy is not reported as done on the
/// answer alone: when the read-back shows nothing at the destination, shows
/// other content there, or is refused, the copy is `Internal`, the code a
/// rename's unconfirmed copy carries, with a fixed message and a next
/// action saying the source is untouched and the destination's state is
/// unknown. The error names no hash a caller could take for the
/// destination's etag and never echoes the Hub's text. The code is neither
/// retryable nor a credential failure, so the copy is not replayed: one
/// lookup, one batch and one read-back reach the Hub.
#[tokio::test]
async fn a_copy_not_reported_applied_and_not_shown_by_the_read_back_is_internal() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let read_backs = read_backs_without_the_copied_hash();
    for (answered, answer) in accepted_without_an_applied_line() {
        for (read, read_back) in &read_backs {
            let what = format!("{answered}, {read}");
            hub.script_hub(vec![
                lookups(vec![
                    found(source_entry(SRC, SIZE, HASH)),
                    read_back.clone(),
                ]),
                batch_answers(vec![answer.clone()]),
            ]);

            let err = copy(
                &layer,
                bucket_address(SRC),
                bucket_address(DST),
                CopyOptions::default(),
                None,
            )
            .await
            .expect_err(&what);
            assert_eq!(err.code(), ErrorCode::Internal, "{what}: {err}");
            assert!(
                !err.code().retryable(),
                "{what}: a retry layer does not repeat an unconfirmed copy"
            );
            assert_eq!(err.message(), COPY_UNCONFIRMED_MESSAGE, "{what}");
            assert_eq!(
                err.next_action(),
                Some(COPY_UNCONFIRMED_NEXT_ACTION),
                "{what}"
            );
            let shown = format!("{err:?}");
            assert!(
                !shown.contains(SECRET_TEXT),
                "{what}: the Hub's text is never echoed: {shown}"
            );
            assert!(
                !shown.contains(HASH) && !shown.contains(OTHER_HASH),
                "{what}: no hash is offered as the destination's: {shown}"
            );
            let captures = hub.hub_captures();
            assert_eq!(
                wire(&captures),
                [
                    "POST /api/buckets/acme/demo/paths-info",
                    "POST /api/buckets/acme/demo/batch",
                    "POST /api/buckets/acme/demo/paths-info",
                ],
                "{what}: the lookup, one batch, one read-back; no replay"
            );
            assert_copy_file_batch(&captures[1]);
            assert_eq!(
                json_body(&captures[2]),
                json!({ "paths": [DST] }),
                "{what}: the read-back asks for the destination"
            );
        }
    }
}

/// The same answers are settled by the bucket itself: when the read-back
/// shows the destination carrying the copied hash, the copy completes and
/// its result is that entry, with the Hub's own timestamps and content
/// type, exactly as a copy whose line is counted as applied reports it.
#[tokio::test]
async fn a_copy_not_reported_applied_is_confirmed_by_a_read_back_showing_the_copied_hash() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    for (what, answer) in accepted_without_an_applied_line() {
        hub.script_hub(vec![
            lookups(vec![
                found(source_entry(SRC, SIZE, HASH)),
                found(bucket_file_entry(DST, SIZE, HASH)),
            ]),
            batch_answers(vec![answer]),
        ]);

        let result = copy_lands(&layer).await;

        let captures = hub.hub_captures();
        assert_eq!(
            wire(&captures),
            [
                "POST /api/buckets/acme/demo/paths-info",
                "POST /api/buckets/acme/demo/batch",
                "POST /api/buckets/acme/demo/paths-info",
            ],
            "{what}"
        );
        assert_copy_file_batch(&captures[1]);
        assert_eq!(json_body(&captures[2]), json!({ "paths": [DST] }), "{what}");
        let info = &result.info;
        assert_eq!(info.address, bucket_address(DST), "{what}");
        assert_eq!(info.kind, ObjectKind::File, "{what}");
        assert_eq!(info.etag.as_deref(), Some(HASH), "{what}");
        assert_eq!(info.etag_strength, EtagStrength::Strong, "{what}");
        assert_eq!(info.size, Some(SIZE), "{what}");
        assert_eq!(
            info.mtime,
            Some(timestamp(BUCKET_ENTRY_MTIME)),
            "{what}: the read-back entry's own time, not the line's"
        );
        assert_eq!(metadata(info, "hf.xet-hash"), Some(HASH), "{what}");
        assert_eq!(
            metadata(info, "hf.uploaded-at"),
            Some(BUCKET_ENTRY_UPLOADED_AT),
            "{what}: the result is the bucket's entry, not the copy's own facts"
        );
        assert_eq!(info.version, None, "{what}: a bucket keeps no history");
    }
}

/// `if_source` is compared with the xet hash the source's lookup reports,
/// the etag a bucket file carries. A matching etag lands the copy by that
/// hash; a stale one is `PreconditionFailed` carrying the source's current
/// identity, after the lookup alone and with no batch. An empty `if_source`
/// is no precondition: the copy lands as an unconditional one does.
#[tokio::test]
async fn a_copy_honours_if_source_against_the_sources_xet_hash() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let with_if_source = |etag: &str| CopyOptions {
        if_source: Some(etag.to_string()),
        ..CopyOptions::default()
    };

    hub.script_hub(vec![
        lookups(vec![found(source_entry(SRC, SIZE, HASH)), nothing()]),
        batch_answers(vec![accepted()]),
    ]);
    let landed = done(
        copy(
            &layer,
            bucket_address(SRC),
            bucket_address(DST),
            with_if_source(HASH),
            None,
        )
        .await
        .expect("a matching if_source lands the copy"),
    );
    assert_eq!(landed.info.etag.as_deref(), Some(HASH));
    let captures = hub.hub_captures();
    assert_eq!(batches(&captures).len(), 1, "{:?}", wire(&captures));
    assert_copy_file_batch(batches(&captures)[0]);

    hub.script_hub(vec![source_present(), batch_answers(vec![accepted()])]);
    let err = copy(
        &layer,
        bucket_address(SRC),
        bucket_address(DST),
        with_if_source(OTHER_HASH),
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::PreconditionFailed, "{err}");
    assert_eq!(err.message(), "Hugging Face object etag changed");
    assert_eq!(
        err.context(),
        Some(&ErrorContext::Identity {
            new_etag: Some(HASH.to_string()),
        }),
        "the refusal carries the source's current identity"
    );
    assert_eq!(
        wire(&hub.hub_captures()),
        ["POST /api/buckets/acme/demo/paths-info"],
        "the lookup alone; a stale if_source posts no batch"
    );

    hub.script_hub(vec![
        lookups(vec![found(source_entry(SRC, SIZE, HASH)), nothing()]),
        batch_answers(vec![accepted()]),
    ]);
    let unguarded = done(
        copy(
            &layer,
            bucket_address(SRC),
            bucket_address(DST),
            with_if_source(""),
            None,
        )
        .await
        .expect("an empty if_source is no precondition"),
    );
    assert_eq!(unguarded.info.etag.as_deref(), Some(HASH));
    let captures = hub.hub_captures();
    assert_eq!(batches(&captures).len(), 1, "{:?}", wire(&captures));
    assert_copy_file_batch(batches(&captures)[0]);
}

/// A source paths-info does not show and the prefix probe finds nothing
/// under is `NotFound`: the lookup, one bounded probe, and no batch.
#[tokio::test]
async fn a_copy_of_a_missing_source_is_not_found() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        lookups(vec![nothing()]),
        probe(json!([])),
        batch_answers(vec![accepted()]),
    ]);

    let err = Op::Copy
        .plain(&layer, bucket_address(SRC), bucket_address(DST))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::NotFound, "{err}");
    assert_eq!(err.message(), "Hugging Face path not found");

    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        2,
        "paths-info, then one probe: {:?}",
        wire(&captures)
    );
    assert_eq!(captures[0].method, "POST");
    assert_eq!(captures[0].path, BUCKET_PATHS_INFO);
    assert_eq!(json_body(&captures[0]), json!({ "paths": [SRC] }));
    assert_prefix_probe(&captures[1], SRC);
    assert_hub_bearer_everywhere(&hub, BEARER);
}

/// A source that is a directory is `InvalidArgument` with no batch, whether
/// the Hub shows it as a populated key prefix (paths-info names files only,
/// so the answer is empty and the probe finds an object under the prefix)
/// or names it as a `directory` entry, which needs no probe.
#[tokio::test]
async fn a_copy_of_a_directory_is_invalid_argument() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;

    hub.script_hub(vec![
        lookups(vec![nothing()]),
        probe(json!([bucket_file_entry(SRC, SIZE, HASH)])),
        batch_answers(vec![accepted()]),
    ]);
    let err = Op::Copy
        .plain(&layer, bucket_address("data"), bucket_address(DST))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument, "{err}");
    assert_eq!(err.message(), "copy source is a directory");
    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        2,
        "paths-info, then one probe: {:?}",
        wire(&captures)
    );
    assert_eq!(json_body(&captures[0]), json!({ "paths": ["data"] }));
    assert_prefix_probe(&captures[1], "data");

    hub.script_hub(vec![
        lookups(vec![found(json!({
            "type": "directory",
            "path": "data",
            "uploadedAt": BUCKET_ENTRY_UPLOADED_AT,
        }))]),
        probe(json!([bucket_file_entry(SRC, SIZE, HASH)])),
        batch_answers(vec![accepted()]),
    ]);
    let err = Op::Copy
        .plain(&layer, bucket_address("data"), bucket_address(DST))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument, "{err}");
    assert_eq!(err.message(), "copy source is a directory");
    assert_eq!(
        wire(&hub.hub_captures()),
        ["POST /api/buckets/acme/demo/paths-info"],
        "a directory entry is refused without a probe or a batch"
    );
}

/// A copy whose two addresses name one object is `Conflict` before any
/// request, whatever else it asks for: with a destination precondition it
/// is still `Conflict`, not the precondition's `Unsupported`. The addresses
/// are compared as the bucket paths they name, so two spellings of one key
/// are the same object.
#[tokio::test]
async fn a_copy_onto_itself_is_a_conflict_before_any_request() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![source_present(), batch_answers(vec![accepted()])]);

    // Parsed as a bare URL, so the escape survives into the address.
    let escaped = Url::parse("hf://buckets/acme/demo/data/%61.bin").expect("the address parses");
    assert_ne!(
        escaped,
        bucket_address(SRC),
        "the escaped address is another spelling"
    );
    let cases = [
        (bucket_address(SRC), IfDestExists::Overwrite),
        (bucket_address(SRC), IfDestExists::Fail),
        (escaped, IfDestExists::Overwrite),
    ];
    for (destination, if_dest) in cases {
        let what = format!("{destination} with {if_dest:?}");
        let err = Op::Copy
            .run(&layer, bucket_address(SRC), destination, if_dest, None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Conflict, "{what}: {err}");
        assert_eq!(
            err.message(),
            "copy source and destination are the same object",
            "{what}"
        );
    }
    assert_eq!(hub.hub_hits(), 0, "the refusal precedes any request");
}

/// A copy the batch endpoint cannot carry out as asked is refused before
/// any request: a destination precondition is `Unsupported`, since the
/// batch judges none; an address naming the bucket root or a directory, a
/// pinned destination and any other modifier on a bucket address are
/// `InvalidArgument`; a copy cancelled before it starts is `Cancelled`.
#[tokio::test]
async fn copy_refusals_send_nothing() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![source_present(), batch_answers(vec![accepted()])]);

    for if_dest in [
        IfDestExists::Fail,
        IfDestExists::MatchEtag(HASH.to_string()),
    ] {
        let what = format!("{if_dest:?}");
        let err = Op::Copy
            .run(
                &layer,
                bucket_address(SRC),
                bucket_address(DST),
                if_dest,
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unsupported, "{what}: {err}");
        assert_eq!(
            err.message(),
            "Hugging Face Storage Buckets take no copy precondition on the destination",
            "{what}"
        );
    }

    let shapes = [
        (
            bucket_address(SRC),
            bucket_address(""),
            "copy destination is a directory",
        ),
        (
            bucket_address(SRC),
            bucket_address("copies/"),
            "copy destination is a directory",
        ),
        (
            bucket_address("data/"),
            bucket_address(DST),
            "copy source is a directory",
        ),
        (
            bucket_address(""),
            bucket_address(DST),
            "copy source is a directory",
        ),
    ];
    for (source, destination, message) in shapes {
        let what = format!("{source} -> {destination}");
        let err = Op::Copy
            .plain(&layer, source, destination)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{what}: {err}");
        assert_eq!(err.message(), message, "{what}");
    }

    let err = Op::Copy
        .plain(
            &layer,
            bucket_address(SRC),
            bucket_address("copies/b.bin?revision=main"),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument, "{err}");
    assert!(
        err.message().starts_with("copy(dst): "),
        "a pinned destination is refused as one: {}",
        err.message()
    );
    let err = Op::Copy
        .plain(
            &layer,
            bucket_address("data/a.bin?x=1"),
            bucket_address(DST),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument, "{err}");
    assert_eq!(
        err.message(),
        "huggingface bucket address carries a modifier; Storage Buckets have no revisions"
    );

    let cancel = CancellationToken::new();
    cancel.cancel();
    let err = Op::Copy
        .run(
            &layer,
            bucket_address(SRC),
            bucket_address(DST),
            IfDestExists::Overwrite,
            Some(cancel),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Cancelled, "{err}");

    assert_eq!(hub.hub_hits(), 0, "every refusal precedes any request");
    assert_eq!(hub.store_hits(), 0);
}

/// Both ends of a copy are served by one connection or the copy is
/// `Unsupported` before any request, the answer a host emulating a copy
/// reads: another bucket connection on the layer and a repository
/// connection on it are refused alike, in both directions. An address no
/// connection serves is `NoRoute`.
#[tokio::test]
async fn a_copy_between_connections_is_unsupported_before_any_request() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    add_bucket_connection(&layer, &hub, OTHER_BUCKET, Some(TOKEN)).await;
    add_connection(
        &layer,
        connection_request(&hub, REPO_CONFIG, token_bundle(TOKEN)),
    )
    .await
    .expect("a repository connection adds beside the buckets");
    hub.script_hub(vec![source_present(), batch_answers(vec![accepted()])]);

    let here = bucket_address(SRC);
    let pairs = [
        (here.clone(), bucket_address_in(OTHER_BUCKET, DST)),
        (bucket_address_in(OTHER_BUCKET, SRC), bucket_address(DST)),
        (here.clone(), repo_address("copies/b.bin")),
        (repo_address("data/a.bin"), bucket_address(DST)),
    ];
    for (source, destination) in pairs {
        let what = format!("{source} -> {destination}");
        let err = Op::Copy
            .plain(&layer, source, destination)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unsupported, "{what}: {err}");
        assert_eq!(
            err.message(),
            "huggingface does not support cross-connection copy",
            "{what}"
        );
    }

    let unserved = bucket_address_in("nobody/nothing", DST);
    for (source, destination) in [(here.clone(), unserved.clone()), (unserved, here)] {
        let what = format!("{source} -> {destination}");
        let err = Op::Copy
            .plain(&layer, source, destination)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::NoRoute, "{what}: {err}");
    }

    assert_eq!(hub.hub_hits(), 0, "the refusals precede any request");
    assert_eq!(hub.store_hits(), 0);
}

/// A `copyFile` line the Hub lists as failed with a text the plugin does
/// not recognise is `Internal` with a fixed
/// sentence that never carries the Hub's error text: under `422`, the
/// status of a batch whose only line failed, and under `200` alike. A batch
/// that reports failure without naming the destination fails closed as
/// `Internal` too. None of them is replayed or read back.
#[tokio::test]
async fn a_copy_line_the_hub_lists_as_failed_is_internal_without_its_text() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let cases = [
        (
            "422 listing the destination",
            refused(422, DST),
            "Hugging Face reported the Storage Bucket copy of this path as failed",
        ),
        (
            "200 listing the destination",
            refused(200, DST),
            "Hugging Face reported the Storage Bucket copy of this path as failed",
        ),
        (
            "200 reporting failure without the path",
            json_response(200, &batch_result_json(false, 1, 0, &[])),
            "Hugging Face reported the Storage Bucket batch as failed without naming this path",
        ),
    ];
    for (what, answer, message) in cases {
        hub.script_hub(vec![source_present(), batch_answers(vec![answer])]);

        let err = Op::Copy
            .plain(&layer, bucket_address(SRC), bucket_address(DST))
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal, "{what}: {err}");
        assert_eq!(err.message(), message, "{what}");
        assert!(
            !format!("{err:?}").contains(SECRET_TEXT),
            "{what}: the Hub's text is never echoed: {err:?}"
        );
        assert_eq!(
            wire(&hub.hub_captures()),
            [
                "POST /api/buckets/acme/demo/paths-info",
                "POST /api/buckets/acme/demo/batch",
            ],
            "{what}: one batch, no replay, no read-back"
        );
    }
}

/// The `error` the Hub sends for a `copyFile` line naming content it does
/// not find in the bucket the line names as its source.
const NOT_IN_SOURCE: &str =
    "Failed to duplicate file from source repository: file not found in source repo";

/// The message of a copy or rename whose `copyFile` line the Hub refused
/// with [`NOT_IN_SOURCE`] while the source is still listed. It says what
/// the Hub reported, that the destination was not bound, and names no
/// cause.
const CONTENT_NOT_IN_BUCKET: &str = "Hugging Face did not find the content to copy in the \
                                     Storage Bucket and did not bind the destination; repeating \
                                     the operation looks the source up again";

/// Where a redirected lookup is sent: a repository the Hub renamed or moved.
const MOVED: &str = "/api/buckets/acme/moved";

/// The `422` batch answer that lists `path` as failed with `error`.
fn refused_as(path: &str, error: &str) -> ScriptedResponse {
    json_response(422, &batch_result_json(false, 1, 0, &[(path, error)]))
}

/// A `copyFile` line the Hub refuses because it does not find the content
/// in the bucket, for a source the first lookup showed, is settled by a
/// second lookup of the source. When that lookup and its prefix probe find
/// nothing, the source was deleted in between, and a copy and a rename are
/// `NotFound` with the sentence a missing source answers: the lookup, the
/// one copy batch, the second lookup and its probe reach the Hub, and a
/// rename sends no delete. The Hub's text is never echoed.
#[tokio::test]
async fn a_copy_line_refused_for_content_the_bucket_lost_is_not_found_once_the_source_is_gone() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    for op in Op::BOTH {
        // The delete would be accepted, were it posted.
        hub.script_hub(vec![
            lookups(vec![found(source_entry(SRC, SIZE, HASH)), nothing()]),
            probe(json!([])),
            batch_answers(vec![refused_as(DST, NOT_IN_SOURCE), accepted()]),
        ]);

        let err = op
            .plain(&layer, bucket_address(SRC), bucket_address(DST))
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotFound, "{op:?}: {err}");
        assert_eq!(err.message(), "Hugging Face path not found", "{op:?}");
        assert!(
            !format!("{err:?}").contains("duplicate"),
            "{op:?}: the Hub's text is never echoed: {err:?}"
        );
        let captures = hub.hub_captures();
        assert_eq!(
            wire(&captures)[..3],
            [
                "POST /api/buckets/acme/demo/paths-info",
                "POST /api/buckets/acme/demo/batch",
                "POST /api/buckets/acme/demo/paths-info",
            ],
            "{op:?}"
        );
        assert_eq!(captures.len(), 4, "{op:?}: {:?}", wire(&captures));
        assert_eq!(batch_line(&captures[1])["type"], "copyFile", "{op:?}");
        assert_eq!(
            json_body(&captures[2]),
            json!({ "paths": [SRC] }),
            "{op:?}: the second lookup names the source"
        );
        assert_prefix_probe(&captures[3], SRC);
    }
}

/// The same refusal for a source the second lookup does not show gone is
/// `Transient`, in a fixed sentence that names no cause and carries none
/// of the Hub's text: a source still listed with the copied hash, one
/// listed with other content, one that is now a directory prefix, and a
/// second lookup that fails. A redirect of either of its requests is such
/// a failure although the status mapper reports it as `NotFound`: it does
/// not show the source gone. Nothing is repeated here, the destination is
/// not read back, and a rename sends no delete.
#[tokio::test]
async fn a_copy_line_refused_for_content_the_bucket_lost_is_transient_while_the_source_is_listed() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let cases = [
        (
            "listed with the copied hash",
            found(source_entry(SRC, SIZE, HASH)),
            nothing(),
            3,
        ),
        (
            "listed with other content",
            found(source_entry(SRC, SIZE, OTHER_HASH)),
            nothing(),
            3,
        ),
        (
            "now a directory prefix",
            nothing(),
            found(bucket_file_entry("data/a.bin/x", SIZE, HASH)),
            4,
        ),
        (
            "a second lookup the Hub refuses",
            json_response(500, &json!({ "error": SECRET_TEXT })),
            nothing(),
            3,
        ),
        (
            "a second lookup the Hub redirects",
            redirect_response(MOVED, &[]),
            nothing(),
            3,
        ),
        (
            "a prefix probe the Hub redirects",
            nothing(),
            redirect_response(MOVED, &[]),
            4,
        ),
    ];
    for op in Op::BOTH {
        for (what, second_lookup, under_source, requests) in &cases {
            let what = format!("{op:?}, {what}");
            hub.script_hub(vec![
                lookups(vec![
                    found(source_entry(SRC, SIZE, HASH)),
                    second_lookup.clone(),
                ]),
                Route::new("GET", BUCKET_TREE, under_source.clone()),
                batch_answers(vec![refused_as(DST, NOT_IN_SOURCE), accepted()]),
            ]);

            let err = op
                .plain(&layer, bucket_address(SRC), bucket_address(DST))
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::Transient, "{what}: {err}");
            assert!(err.code().retryable(), "{what}");
            assert_eq!(err.message(), CONTENT_NOT_IN_BUCKET, "{what}");
            let rendered = format!("{err:?}");
            assert!(
                !rendered.contains("duplicate") && !rendered.contains(SECRET_TEXT),
                "{what}: the Hub's text is never echoed: {rendered}"
            );
            let captures = hub.hub_captures();
            assert_eq!(captures.len(), *requests, "{what}: {:?}", wire(&captures));
            assert_eq!(
                wire(&captures)[..3],
                [
                    "POST /api/buckets/acme/demo/paths-info",
                    "POST /api/buckets/acme/demo/batch",
                    "POST /api/buckets/acme/demo/paths-info",
                ],
                "{what}: one batch, the second lookup, no read-back"
            );
            assert_eq!(batches(&captures).len(), 1, "{what}");
        }
    }
}

/// Only that exact `error` on a `copyFile` line is read this way. The text
/// the Hub sends for an `addFile` line whose content its Xet store does not
/// hold, and a longer text that begins as [`NOT_IN_SOURCE`] does, stay
/// `Internal` for a copy and a rename, with no second lookup.
#[tokio::test]
async fn a_copy_line_refused_with_any_other_text_stays_internal_with_no_second_lookup() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let texts = [
        "File not found in Xet storage".to_string(),
        format!("{NOT_IN_SOURCE} acme/demo"),
    ];
    for op in Op::BOTH {
        for text in &texts {
            hub.script_hub(vec![
                source_present(),
                batch_answers(vec![refused_as(DST, text), accepted()]),
            ]);

            let err = op
                .plain(&layer, bucket_address(SRC), bucket_address(DST))
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::Internal, "{op:?}, {text}: {err}");
            assert_eq!(
                err.message(),
                "Hugging Face reported the Storage Bucket copy of this path as failed",
                "{op:?}, {text}"
            );
            assert_eq!(
                wire(&hub.hub_captures()),
                [
                    "POST /api/buckets/acme/demo/paths-info",
                    "POST /api/buckets/acme/demo/batch",
                ],
                "{op:?}, {text}: one batch, no second lookup"
            );
        }
    }
}

/// Under the host's retry layer, a copy and a rename whose `copyFile` line
/// the Hub refuses for content the bucket does not hold, with the source
/// still listed, are repeated from the source lookup and land on the
/// second answer. The source is replaced between the attempts: the first
/// lookup and the one after the refusal show [`HASH`], the repeat's lookup
/// [`OTHER_HASH`]. The second batch follows a lookup of its own and binds
/// the same destination to the hash that lookup read, not the first
/// line's, and a rename's delete follows only the accepted copy.
#[tokio::test]
async fn a_retry_layer_repeats_a_copy_or_rename_refused_for_content_the_bucket_lost() {
    let hub = MockHub::start();
    let layer = under_retry(bucket_layer(&hub, Some(TOKEN)).await, 3).await;
    for op in Op::BOTH {
        hub.script_hub(vec![
            lookups(vec![
                found(source_entry(SRC, SIZE, HASH)),
                found(source_entry(SRC, SIZE, HASH)),
                found(source_entry(SRC, SIZE, OTHER_HASH)),
            ]),
            batch_answers(vec![refused_as(DST, NOT_IN_SOURCE), accepted()]),
        ]);

        op.plain(&layer, bucket_address(SRC), bucket_address(DST))
            .await
            .unwrap_or_else(|err| panic!("{op:?}: the repeat lands: {err}"));

        let captures = hub.hub_captures();
        assert_eq!(
            wire(&captures)[..5],
            [
                "POST /api/buckets/acme/demo/paths-info",
                "POST /api/buckets/acme/demo/batch",
                "POST /api/buckets/acme/demo/paths-info",
                "POST /api/buckets/acme/demo/paths-info",
                "POST /api/buckets/acme/demo/batch",
            ],
            "{op:?}: the repeat's own lookup precedes the second batch"
        );
        for lookup in [0, 2, 3] {
            assert_eq!(
                json_body(&captures[lookup]),
                json!({ "paths": [SRC] }),
                "{op:?}: request {lookup} looks the source up"
            );
        }
        let posted = batches(&captures);
        let lines: Vec<_> = posted.iter().map(|batch| batch_line(batch)).collect();
        let kinds: Vec<_> = lines
            .iter()
            .map(|line| line["type"].as_str().unwrap_or_default())
            .collect();
        match op {
            Op::Copy => assert_eq!(kinds, ["copyFile", "copyFile"], "{:?}", wire(&captures)),
            Op::Rename => assert_eq!(
                kinds,
                ["copyFile", "copyFile", "deleteFile"],
                "{:?}",
                wire(&captures)
            ),
        }
        for key in ["path", "sourceRepoId"] {
            assert_eq!(lines[0][key], lines[1][key], "{op:?}: {key}");
        }
        assert_eq!(lines[0]["xetHash"], HASH, "{op:?}");
        assert_eq!(
            lines[1]["xetHash"], OTHER_HASH,
            "{op:?}: the repeat binds what its own lookup read"
        );
    }
}

/// Under the host's retry layer, the same refusal for a source the second
/// lookup shows gone is `NotFound` and is not repeated: the lookup, the one
/// batch, the second lookup and its probe are all that reach the Hub. A
/// repeat would begin with a third lookup.
#[tokio::test]
async fn a_retry_layer_does_not_repeat_a_copy_or_rename_whose_source_is_gone() {
    let hub = MockHub::start();
    let layer = under_retry(bucket_layer(&hub, Some(TOKEN)).await, 3).await;
    for op in Op::BOTH {
        hub.script_hub(vec![
            lookups(vec![found(source_entry(SRC, SIZE, HASH)), nothing()]),
            probe(json!([])),
            batch_answers(vec![refused_as(DST, NOT_IN_SOURCE), accepted()]),
        ]);

        let err = op
            .plain(&layer, bucket_address(SRC), bucket_address(DST))
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotFound, "{op:?}: {err}");
        let captures = hub.hub_captures();
        assert_eq!(
            wire(&captures)[..3],
            [
                "POST /api/buckets/acme/demo/paths-info",
                "POST /api/buckets/acme/demo/batch",
                "POST /api/buckets/acme/demo/paths-info",
            ],
            "{op:?}"
        );
        assert_eq!(
            captures.len(),
            4,
            "{op:?}: one attempt: {:?}",
            wire(&captures)
        );
        assert_prefix_probe(&captures[3], SRC);
    }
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

/// A refused `copyFile` line is logged with what the Hub said of it, at
/// the level its class gives the operation: `debug` for content the bucket
/// does not hold, whether the second lookup makes the operation `NotFound`
/// or leaves it `Transient`, both the caller's to act on, and `warn` for a
/// refusal that makes it `Internal`.
#[tokio::test]
async fn a_refused_copy_line_is_logged_at_debug_for_content_the_bucket_lost_else_at_warn() {
    const GONE_DST: &str = "logged/copy-source-gone.bin";
    const LISTED_DST: &str = "logged/copy-source-listed.bin";
    const OTHER_DST: &str = "logged/copy-unclassified.bin";
    const REQUEST_ID: &str = "Root=1-6b008dc5-1e36bba96986e24e16ae36c0";
    let capture = ProcessLogs::start();
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;

    hub.script_hub(vec![
        lookups(vec![found(source_entry(SRC, SIZE, HASH)), nothing()]),
        probe(json!([])),
        batch_answers(vec![with_header(
            refused_as(GONE_DST, NOT_IN_SOURCE),
            "x-request-id",
            REQUEST_ID,
        )]),
    ]);
    let err = Op::Copy
        .plain(&layer, bucket_address(SRC), bucket_address(GONE_DST))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::NotFound, "{err}");
    let event = failed_line_event(&capture, GONE_DST);
    assert_eq!(event.level(), tracing::Level::DEBUG);
    assert_eq!(event.target(), "ovstorage.huggingface.backend");
    assert_eq!(event.field_text("batch.op"), Some("copy"));
    assert_eq!(event.field_text("batch.status"), Some("422"));
    assert_eq!(event.field_text("batch.request_id"), Some(REQUEST_ID));
    assert_eq!(
        event.field_text("batch.failure.class"),
        Some("ContentNotInSource")
    );
    assert_eq!(
        event.field_text("batch.failure.reason"),
        Some(NOT_IN_SOURCE)
    );

    hub.script_hub(vec![
        source_present(),
        batch_answers(vec![refused_as(LISTED_DST, NOT_IN_SOURCE)]),
    ]);
    let err = Op::Rename
        .plain(&layer, bucket_address(SRC), bucket_address(LISTED_DST))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Transient, "{err}");
    let event = failed_line_event(&capture, LISTED_DST);
    assert_eq!(
        event.level(),
        tracing::Level::DEBUG,
        "a retryable refusal is per-call detail"
    );
    assert_eq!(
        event.field_text("batch.op"),
        Some("copy"),
        "a rename's copy batch"
    );
    assert_eq!(
        event.field_text("batch.failure.class"),
        Some("ContentNotInSource")
    );

    hub.script_hub(vec![
        source_present(),
        batch_answers(vec![refused_as(OTHER_DST, "File not found in Xet storage")]),
    ]);
    let err = Op::Copy
        .plain(&layer, bucket_address(SRC), bucket_address(OTHER_DST))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Internal, "{err}");
    let event = failed_line_event(&capture, OTHER_DST);
    assert_eq!(event.level(), tracing::Level::WARN);
    assert_eq!(
        event.field_text("batch.failure.class"),
        Some("ContentNotInStore")
    );
}

/// A source lookup the Hub answers with something other than the file that
/// was asked for fails closed as `Internal` with no batch: an entry for
/// another path, a file entry without a xet hash, and an entry of a type
/// the plugin does not know.
#[tokio::test]
async fn a_lookup_the_hub_answers_wrongly_fails_closed() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let mut hashless = source_entry(SRC, SIZE, HASH);
    hashless
        .as_object_mut()
        .expect("an entry is an object")
        .remove("xetHash");
    let cases = [
        (
            source_entry("data/other.bin", SIZE, HASH),
            "Hugging Face paths-info answered for a different path than the one asked",
        ),
        (
            hashless,
            "Hugging Face paths-info named the copy source without a Xet hash",
        ),
        (
            json!({ "type": "symlink", "path": SRC, "uploadedAt": BUCKET_ENTRY_UPLOADED_AT }),
            "copy source has an entry type this plugin does not recognise",
        ),
    ];
    for (entry, message) in cases {
        hub.script_hub(vec![
            lookups(vec![found(entry.clone())]),
            probe(json!([])),
            batch_answers(vec![accepted()]),
        ]);

        let err = Op::Copy
            .plain(&layer, bucket_address(SRC), bucket_address(DST))
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal, "{entry}: {err}");
        assert_eq!(err.message(), message, "{entry}");
        assert_eq!(
            wire(&hub.hub_captures()),
            ["POST /api/buckets/acme/demo/paths-info"],
            "{entry}: no probe, no batch"
        );
    }
}

/// A bucket batch has no annotation slot, so a copy's `message` goes
/// nowhere: the line still carries exactly its six keys and the request
/// carries the text in no other place.
#[tokio::test]
async fn a_copy_drops_its_message() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        lookups(vec![found(source_entry(SRC, SIZE, HASH)), nothing()]),
        batch_answers(vec![accepted()]),
    ]);

    copy(
        &layer,
        bucket_address(SRC),
        bucket_address(DST),
        CopyOptions {
            message: Some("an annotation nobody stores".into()),
            ..CopyOptions::default()
        },
        None,
    )
    .await
    .expect("a copy with a message lands");

    let captures = hub.hub_captures();
    let posted = batches(&captures);
    assert_eq!(posted.len(), 1, "{:?}", wire(&captures));
    assert_copy_file_batch(posted[0]);
    for capture in &captures {
        let request = format!("{capture:?}{}", String::from_utf8_lossy(&capture.body));
        assert!(
            !request.contains("annotation"),
            "the message travels nowhere: {request}"
        );
    }
}

/// A batch answer that ends before its declared length is a lost answer:
/// the plain transport error, `Transient`, never `CommitAmbiguous`, since
/// the one `copyFile` line is idempotent. The copy is not replayed and the
/// destination is not read back.
#[tokio::test]
async fn a_lost_copy_answer_is_the_transport_error() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        source_present(),
        batch_answers(vec![cut_short(accepted(), 64)]),
    ]);

    let err = Op::Copy
        .plain(&layer, bucket_address(SRC), bucket_address(DST))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Transient, "{err:?}");
    assert_eq!(
        wire(&hub.hub_captures()),
        [
            "POST /api/buckets/acme/demo/paths-info",
            "POST /api/buckets/acme/demo/batch",
        ],
        "the batch reached the Hub in full; no replay, no read-back"
    );
}

/// A copy cancelled while its source lookup is unanswered returns
/// `Cancelled` without waiting for the Hub, and posts no batch then or
/// once the Hub does answer.
#[tokio::test]
async fn a_copy_cancelled_during_the_lookup_posts_no_batch() {
    assert_cancel_during_the_lookup_posts_no_batch(Op::Copy).await;
}

/// The cancellation both operations honour through their preparation: with
/// the paths-info answer held, the operation is cancelled once its lookup
/// has reached the Hub, must return `Cancelled` while the answer is still
/// held, and has posted no batch after the answer is released.
async fn assert_cancel_during_the_lookup_posts_no_batch(op: Op) {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let gate = ResponseGate::new();
    hub.script_hub(vec![
        Route::held(
            "POST",
            BUCKET_PATHS_INFO,
            found(source_entry(SRC, SIZE, HASH)),
            &gate,
        ),
        batch_answers(vec![accepted()]),
    ]);
    let cancel = CancellationToken::new();

    let running = tokio::spawn({
        let layer = layer.clone();
        let cancel = cancel.clone();
        async move {
            op.run(
                &layer,
                bucket_address(SRC),
                bucket_address(DST),
                IfDestExists::Overwrite,
                Some(cancel),
            )
            .await
        }
    });
    held_request_arrived(&gate).await;
    cancel.cancel();
    let err = tokio::time::timeout(RETURN_BACKSTOP, running)
        .await
        .unwrap_or_else(|_| panic!("a cancelled {} returns without the Hub", op.name()))
        .expect("the operation did not panic")
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Cancelled, "{op:?}: {err}");

    gate.release();
    assert_eq!(
        wire(&hub.hub_captures()),
        ["POST /api/buckets/acme/demo/paths-info"],
        "{op:?}: the lookup alone; no batch"
    );
}

// === The rename ===

/// A rename whose two batch answers each count their line as applied is
/// the source's paths-info lookup and two batches, in that order, with no
/// read-back between them and nothing after: one `copyFile` line binding
/// the destination to the hash the lookup read, then one `deleteFile` line
/// for the source. It fetches no Xet write token and reaches no store.
#[tokio::test]
async fn a_rename_is_a_copy_batch_then_a_delete_batch() {
    let hub = MockHub::start();
    let cas = MockCas::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        source_present(),
        batch_answers(vec![accepted()]),
        // Served if asked for, so a rename that uploaded would reach the store.
        write_token_route(cas.url(), far_future_exp(), "cas-token"),
    ]);

    let before = now_ms();
    rename(
        &layer,
        bucket_address(SRC),
        bucket_address(DST),
        RenameOptions::default(),
        None,
    )
    .await
    .expect("the rename lands");
    let after = now_ms();

    let captures = hub.hub_captures();
    assert_eq!(
        wire(&captures),
        [
            "POST /api/buckets/acme/demo/paths-info",
            "POST /api/buckets/acme/demo/batch",
            "POST /api/buckets/acme/demo/batch",
        ],
        "the lookup, the copy batch, the delete batch; nothing after"
    );
    assert_eq!(json_body(&captures[0]), json!({ "paths": [SRC] }));
    let mtime = assert_copy_file_batch(&captures[1]);
    assert!(
        (before..=after).contains(&mtime),
        "mtime {mtime} is the rename's own clock, within {before}..={after}"
    );
    assert_eq!(
        batch_line(&captures[2]),
        json!({ "type": "deleteFile", "path": SRC })
    );
    assert_hub_bearer_everywhere(&hub, BEARER);
    assert_eq!(cas.hits(), 0, "a rename uploads nothing");
}

/// The delete is posted only once the Hub has accepted the copy: a copy
/// batch that lists the destination as failed, under `422` (the status of
/// a batch whose only line failed) or under `200`, is `Internal` with the
/// copy's fixed sentence, and exactly one batch reached the Hub.
#[tokio::test]
async fn a_rename_whose_copy_is_refused_deletes_nothing() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    for status in [422, 200] {
        // The delete would be accepted, were it posted.
        hub.script_hub(vec![
            source_present(),
            batch_answers(vec![refused(status, DST), accepted()]),
        ]);

        let err = Op::Rename
            .plain(&layer, bucket_address(SRC), bucket_address(DST))
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal, "{status}: {err}");
        assert_eq!(
            err.message(),
            "Hugging Face reported the Storage Bucket copy of this path as failed",
            "{status}"
        );
        assert!(
            !format!("{err:?}").contains(SECRET_TEXT),
            "{status}: the Hub's text is never echoed: {err:?}"
        );
        let captures = hub.hub_captures();
        assert_eq!(
            wire(&captures),
            [
                "POST /api/buckets/acme/demo/paths-info",
                "POST /api/buckets/acme/demo/batch",
            ],
            "{status}: the copy batch alone"
        );
        assert_eq!(batch_line(&captures[1])["type"], "copyFile", "{status}");
    }
}

/// The delete is posted only once the destination is confirmed bound. An
/// answer that reports success and lists no failure, yet counts no
/// operation as succeeded or carries no count at all, does not say so, and
/// the rename reads the destination back as a copy does. When that
/// read-back shows nothing there, shows other content, or is refused, the
/// rename is `Internal`, with the source untouched, never
/// `CommitAmbiguous`: the lookup, the copy batch and the read-back reach
/// the Hub, and no delete. The error names no hash a caller could take for
/// the destination's etag and never echoes the Hub's text.
#[tokio::test]
async fn a_rename_whose_copy_is_not_reported_applied_deletes_nothing() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let read_backs = read_backs_without_the_copied_hash();
    for (answered, answer) in accepted_without_an_applied_line() {
        for (read, read_back) in &read_backs {
            let what = format!("{answered}, {read}");
            // The delete would be accepted, were it posted.
            hub.script_hub(vec![
                lookups(vec![
                    found(source_entry(SRC, SIZE, HASH)),
                    read_back.clone(),
                ]),
                batch_answers(vec![answer.clone(), accepted()]),
            ]);

            let err = Op::Rename
                .plain(&layer, bucket_address(SRC), bucket_address(DST))
                .await
                .expect_err(&what);
            assert_eq!(err.code(), ErrorCode::Internal, "{what}: {err}");
            assert!(
                !err.code().retryable(),
                "{what}: a retry layer does not repeat it"
            );
            assert_eq!(err.message(), RENAME_COPY_UNCONFIRMED_MESSAGE, "{what}");
            assert_eq!(
                err.next_action(),
                Some(RENAME_COPY_UNCONFIRMED_NEXT_ACTION),
                "{what}"
            );
            let shown = format!("{err:?}");
            assert!(
                !shown.contains(SECRET_TEXT),
                "{what}: the Hub's text is never echoed: {shown}"
            );
            assert!(
                !shown.contains(HASH) && !shown.contains(OTHER_HASH),
                "{what}: no hash is offered as the destination's: {shown}"
            );
            let captures = hub.hub_captures();
            assert_eq!(
                wire(&captures),
                [
                    "POST /api/buckets/acme/demo/paths-info",
                    "POST /api/buckets/acme/demo/batch",
                    "POST /api/buckets/acme/demo/paths-info",
                ],
                "{what}: the lookup, the copy batch, the read-back, and no delete"
            );
            assert_copy_file_batch(&captures[1]);
            assert_eq!(
                json_body(&captures[2]),
                json!({ "paths": [DST] }),
                "{what}: the read-back asks for the destination"
            );
        }
    }
}

/// The same answers are settled by the bucket itself: when the read-back
/// shows the destination carrying the copied hash, the copy is confirmed,
/// the delete is posted, and the rename succeeds. The read-back sits
/// between the two batches and asks for the destination.
#[tokio::test]
async fn a_rename_whose_copy_is_not_reported_applied_deletes_once_the_read_back_shows_the_copy() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    for (what, answer) in accepted_without_an_applied_line() {
        hub.script_hub(vec![
            lookups(vec![
                found(source_entry(SRC, SIZE, HASH)),
                found(bucket_file_entry(DST, SIZE, HASH)),
            ]),
            batch_answers(vec![answer, accepted()]),
        ]);

        Op::Rename
            .plain(&layer, bucket_address(SRC), bucket_address(DST))
            .await
            .unwrap_or_else(|err| panic!("{what}: the rename lands: {err:?}"));

        let captures = hub.hub_captures();
        assert_eq!(
            wire(&captures),
            [
                "POST /api/buckets/acme/demo/paths-info",
                "POST /api/buckets/acme/demo/batch",
                "POST /api/buckets/acme/demo/paths-info",
                "POST /api/buckets/acme/demo/batch",
            ],
            "{what}: the lookup, the copy batch, the read-back, the delete batch"
        );
        assert_eq!(json_body(&captures[0]), json!({ "paths": [SRC] }), "{what}");
        assert_copy_file_batch(&captures[1]);
        assert_eq!(
            json_body(&captures[2]),
            json!({ "paths": [DST] }),
            "{what}: the read-back asks for the destination"
        );
        assert_eq!(
            batch_line(&captures[3]),
            json!({ "type": "deleteFile", "path": SRC }),
            "{what}"
        );
    }
}

/// A copy batch whose answer is lost leaves the source untouched, so the
/// rename reports the plain transport error, `Transient`, and posts no
/// delete: the destination may or may not be bound, and repeating the
/// rename converges.
#[tokio::test]
async fn a_rename_whose_copy_answer_is_lost_deletes_nothing() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    // The delete would be accepted, were it posted.
    hub.script_hub(vec![
        source_present(),
        batch_answers(vec![cut_short(accepted(), 64), accepted()]),
    ]);

    let err = Op::Rename
        .plain(&layer, bucket_address(SRC), bucket_address(DST))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Transient, "{err:?}");
    let captures = hub.hub_captures();
    assert_eq!(
        wire(&captures),
        [
            "POST /api/buckets/acme/demo/paths-info",
            "POST /api/buckets/acme/demo/batch",
        ],
        "the copy batch alone"
    );
    assert_eq!(batch_line(&captures[1])["type"], "copyFile");
}

/// Once the copy is confirmed, every failure of the delete batch is
/// `CommitAmbiguous`: a line the Hub lists as failed (under `422` or
/// `200`), a batch reported as failed without naming the source, a server
/// error, a rejected bearer, and an answer lost on the wire, after which
/// the delete may well have been applied. The message names both paths,
/// says the delete was not confirmed and quotes the plugin's own sentence
/// for the delete's failure, never the Hub's text; the next action says
/// the destination is committed with the copied hash and that the source's
/// state is unknown, and tells the caller to inspect both addresses, never
/// to delete the source. Nothing is replayed and the source is not looked
/// up again: one lookup and two batches reach the Hub. The code is not
/// retryable, so a retry layer does not repeat the rename either.
#[tokio::test]
async fn a_rename_whose_delete_fails_is_commit_ambiguous() {
    let listed_as_failed =
        Some("Hugging Face reported the Storage Bucket delete of this path as failed");
    let cases = [
        (
            "422 listing the source",
            refused(422, SRC),
            listed_as_failed,
        ),
        (
            "200 listing the source",
            refused(200, SRC),
            listed_as_failed,
        ),
        (
            "200 reporting failure without the path",
            json_response(200, &batch_result_json(false, 1, 0, &[])),
            Some(
                "Hugging Face reported the Storage Bucket batch as failed without naming this \
                 path",
            ),
        ),
        (
            "a server error",
            json_response(500, &json!({ "error": SECRET_TEXT })),
            None,
        ),
        (
            "a rejected bearer",
            json_response(401, &json!({ "error": SECRET_TEXT })),
            None,
        ),
        ("a lost answer", cut_short(accepted(), 64), None),
    ];
    for (what, delete_answer, quoted) in cases {
        // A fresh connection per case: a rejected bearer is evidence against it.
        let hub = MockHub::start();
        let layer = bucket_layer(&hub, Some(TOKEN)).await;
        hub.script_hub(vec![
            source_present(),
            batch_answers(vec![accepted(), delete_answer]),
        ]);

        let err = Op::Rename
            .plain(&layer, bucket_address(SRC), bucket_address(DST))
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::CommitAmbiguous, "{what}: {err:?}");
        assert!(
            !err.code().retryable(),
            "{what}: no retry layer repeats a half-done rename"
        );
        let delete_failure = half_done_reason(&err, what);
        if let Some(quoted) = quoted {
            assert_eq!(delete_failure, quoted, "{what}");
        }
        assert_half_done_next_action(&err, what);
        assert!(
            !format!("{err:?}").contains(SECRET_TEXT),
            "{what}: the Hub's text is never echoed: {err:?}"
        );

        let captures = hub.hub_captures();
        assert_eq!(
            wire(&captures),
            [
                "POST /api/buckets/acme/demo/paths-info",
                "POST /api/buckets/acme/demo/batch",
                "POST /api/buckets/acme/demo/batch",
            ],
            "{what}: one lookup and two batches; nothing replayed"
        );
        assert_eq!(paths_info_posts(&captures), 1, "{what}");
        assert_copy_file_batch(&captures[1]);
        assert_eq!(
            batch_line(&captures[2]),
            json!({ "type": "deleteFile", "path": SRC }),
            "{what}"
        );
    }
}

/// The sentence a half-done rename's message quotes for what left the
/// delete unconfirmed: the message of `err` between [`HALF_DONE_PREFIX`]
/// and its closing parenthesis, which is never empty and never says the
/// source is still there.
fn half_done_reason<'a>(err: &'a ovstorage_plugin::Error, what: &str) -> &'a str {
    let reason = err
        .message()
        .strip_prefix(HALF_DONE_PREFIX)
        .and_then(|rest| rest.strip_suffix(')'))
        .unwrap_or_else(|| panic!("{what}: unexpected message: {}", err.message()));
    assert!(
        !reason.is_empty(),
        "{what}: what left the delete unconfirmed is quoted"
    );
    assert!(
        !err.message().contains("still"),
        "{what}: nothing says the source is still there: {}",
        err.message()
    );
    reason
}

/// The next action of `err` is the half-done rename's, word for word: it
/// names the copied hash twice (the destination's etag, and the etag the
/// source must carry to be the renamed object), says the source's state is
/// unknown and tells the caller to inspect both addresses.
fn assert_half_done_next_action(err: &ovstorage_plugin::Error, what: &str) {
    let next_action = err
        .next_action()
        .unwrap_or_else(|| panic!("{what}: the error says what to do"));
    assert_eq!(next_action, HALF_DONE_NEXT_ACTION, "{what}");
    assert_eq!(
        next_action.matches(HASH).count(),
        2,
        "{what}: the destination's etag, and the etag the source must still have"
    );
    assert!(next_action.contains("unknown"), "{what}");
    assert!(next_action.contains("Inspect both addresses"), "{what}");
}

/// A delete batch the Hub accepts without counting its line as applied
/// (nothing processed, processed and not succeeded, no counts at all) does
/// not say the source's name is gone, so the rename looks the source up
/// once more. An empty paths-info answer says no file is there: the rename
/// succeeds. The lookup follows the delete batch and asks for the source.
#[tokio::test]
async fn a_rename_delete_not_reported_applied_succeeds_when_the_source_is_gone() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    for (what, delete_answer) in accepted_without_an_applied_line() {
        hub.script_hub(vec![
            lookups(vec![found(source_entry(SRC, SIZE, HASH)), nothing()]),
            batch_answers(vec![accepted(), delete_answer]),
        ]);

        Op::Rename
            .plain(&layer, bucket_address(SRC), bucket_address(DST))
            .await
            .unwrap_or_else(|err| panic!("{what}: the rename lands: {err:?}"));

        let captures = hub.hub_captures();
        assert_eq!(
            wire(&captures),
            [
                "POST /api/buckets/acme/demo/paths-info",
                "POST /api/buckets/acme/demo/batch",
                "POST /api/buckets/acme/demo/batch",
                "POST /api/buckets/acme/demo/paths-info",
            ],
            "{what}: the lookup, the copy batch, the delete batch, the source's lookup"
        );
        assert_copy_file_batch(&captures[1]);
        assert_eq!(
            batch_line(&captures[2]),
            json!({ "type": "deleteFile", "path": SRC }),
            "{what}"
        );
        assert_eq!(
            json_body(&captures[3]),
            json!({ "paths": [SRC] }),
            "{what}: the lookup after the delete asks for the source"
        );
    }
}

/// The same delete answers leave the rename half done when the source's
/// lookup does not show the source gone: `CommitAmbiguous`, as for a delete
/// batch that failed. The lookup lists the source (with the copied hash, or
/// with another writer's content), names some other path, is refused, or
/// is lost on the wire. The message quotes the plugin's own sentence for
/// what the lookup showed and never the Hub's text; the next action is the
/// half-done rename's. Nothing is replayed: the lookup, two batches and one
/// more lookup reach the Hub.
#[tokio::test]
async fn a_rename_delete_not_reported_applied_is_commit_ambiguous_unless_the_source_is_gone() {
    let listed = "Hugging Face answered the Storage Bucket delete batch without reporting its \
                  line as applied, and paths-info lists the source path";
    let failed = "Hugging Face answered the Storage Bucket delete batch without reporting its \
                  line as applied, and the lookup of the source failed";
    let source_lookups = [
        (
            "the source listed with the copied hash",
            found(source_entry(SRC, SIZE, HASH)),
            listed,
        ),
        (
            "the source listed with other content",
            found(source_entry(SRC, 3, OTHER_HASH)),
            listed,
        ),
        (
            "a lookup answering for another path",
            found(source_entry("data/other.bin", SIZE, HASH)),
            "Hugging Face answered the Storage Bucket delete batch without reporting its line as \
             applied, and paths-info answered for a different path than the source",
        ),
        (
            "a refused lookup",
            json_response(500, &json!({ "error": SECRET_TEXT })),
            failed,
        ),
        ("a lost lookup answer", cut_short(nothing(), 64), failed),
    ];
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    for (answered, delete_answer) in accepted_without_an_applied_line() {
        for (looked_up, source_lookup, quoted) in &source_lookups {
            let what = format!("{answered}, {looked_up}");
            hub.script_hub(vec![
                lookups(vec![
                    found(source_entry(SRC, SIZE, HASH)),
                    source_lookup.clone(),
                ]),
                batch_answers(vec![accepted(), delete_answer.clone()]),
            ]);

            let err = Op::Rename
                .plain(&layer, bucket_address(SRC), bucket_address(DST))
                .await
                .expect_err(&what);
            assert_eq!(err.code(), ErrorCode::CommitAmbiguous, "{what}: {err:?}");
            assert!(
                !err.code().retryable(),
                "{what}: no retry layer repeats a half-done rename"
            );
            assert_eq!(half_done_reason(&err, &what), *quoted, "{what}");
            assert_half_done_next_action(&err, &what);
            assert!(
                !format!("{err:?}").contains(SECRET_TEXT),
                "{what}: the Hub's text is never echoed: {err:?}"
            );

            let captures = hub.hub_captures();
            assert_eq!(
                wire(&captures),
                [
                    "POST /api/buckets/acme/demo/paths-info",
                    "POST /api/buckets/acme/demo/batch",
                    "POST /api/buckets/acme/demo/batch",
                    "POST /api/buckets/acme/demo/paths-info",
                ],
                "{what}: the lookup, two batches, the source's lookup; nothing replayed"
            );
            assert_copy_file_batch(&captures[1]);
            assert_eq!(
                batch_line(&captures[2]),
                json!({ "type": "deleteFile", "path": SRC }),
                "{what}"
            );
            assert_eq!(
                json_body(&captures[3]),
                json!({ "paths": [SRC] }),
                "{what}: the lookup after the delete asks for the source"
            );
        }
    }
}

/// A rename neither of whose batch answers counts its line as applied is
/// settled by the bucket at both steps: the destination's read-back shows
/// the copied hash, so the delete is posted, and the source's lookup shows
/// nothing, so the rename succeeds. Five requests reach the Hub, in order.
#[tokio::test]
async fn a_rename_with_no_line_reported_applied_is_settled_by_both_lookups() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    for (what, answer) in accepted_without_an_applied_line() {
        hub.script_hub(vec![
            lookups(vec![
                found(source_entry(SRC, SIZE, HASH)),
                found(bucket_file_entry(DST, SIZE, HASH)),
                nothing(),
            ]),
            batch_answers(vec![answer]),
        ]);

        Op::Rename
            .plain(&layer, bucket_address(SRC), bucket_address(DST))
            .await
            .unwrap_or_else(|err| panic!("{what}: the rename lands: {err:?}"));

        let captures = hub.hub_captures();
        assert_eq!(
            wire(&captures),
            [
                "POST /api/buckets/acme/demo/paths-info",
                "POST /api/buckets/acme/demo/batch",
                "POST /api/buckets/acme/demo/paths-info",
                "POST /api/buckets/acme/demo/batch",
                "POST /api/buckets/acme/demo/paths-info",
            ],
            "{what}"
        );
        assert_eq!(json_body(&captures[0]), json!({ "paths": [SRC] }), "{what}");
        assert_copy_file_batch(&captures[1]);
        assert_eq!(json_body(&captures[2]), json!({ "paths": [DST] }), "{what}");
        assert_eq!(
            batch_line(&captures[3]),
            json!({ "type": "deleteFile", "path": SRC }),
            "{what}"
        );
        assert_eq!(json_body(&captures[4]), json!({ "paths": [SRC] }), "{what}");
    }
}

/// A rename whose copy batch is in flight has bound, or is about to bind,
/// the destination, so a cancellation that arrives then does not stop it:
/// stopping would leave both names. With the copy batch's answer held and
/// the rename cancelled, the release is followed by the delete batch and
/// the rename succeeds.
#[tokio::test]
async fn a_rename_cancelled_after_its_copy_batch_was_sent_still_deletes_the_source() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    let gate = ResponseGate::new();
    hub.script_hub(vec![
        source_present(),
        Route::held("POST", BUCKET_BATCH, accepted(), &gate),
    ]);
    let cancel = CancellationToken::new();

    let running = tokio::spawn({
        let layer = layer.clone();
        let cancel = cancel.clone();
        async move {
            rename(
                &layer,
                bucket_address(SRC),
                bucket_address(DST),
                RenameOptions::default(),
                Some(cancel),
            )
            .await
        }
    });
    held_request_arrived(&gate).await;
    assert_eq!(
        batches(&hub.hub_captures()).len(),
        1,
        "the copy batch is in flight and the delete is not posted beside it"
    );
    cancel.cancel();
    gate.release();
    tokio::time::timeout(RETURN_BACKSTOP, running)
        .await
        .expect("the rename returns once the copy batch is answered")
        .expect("the rename did not panic")
        .expect("a rename past its copy batch completes");

    let captures = hub.hub_captures();
    assert_eq!(
        wire(&captures),
        [
            "POST /api/buckets/acme/demo/paths-info",
            "POST /api/buckets/acme/demo/batch",
            "POST /api/buckets/acme/demo/batch",
        ]
    );
    assert_copy_file_batch(&captures[1]);
    assert_eq!(
        batch_line(&captures[2]),
        json!({ "type": "deleteFile", "path": SRC })
    );
}

/// A rename whose two addresses name one object is `Conflict` before any
/// request: copying and then deleting one path would remove it. It stays
/// `Conflict` when the rename also carries a source precondition, which
/// alone would be `Unsupported`.
#[tokio::test]
async fn a_rename_onto_itself_is_a_conflict_before_any_request() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![source_present(), batch_answers(vec![accepted()])]);

    for if_source in [None, Some(HASH.to_string())] {
        let what = format!("if_source {if_source:?}");
        let err = rename(
            &layer,
            bucket_address(SRC),
            bucket_address(SRC),
            RenameOptions {
                if_source,
                ..RenameOptions::default()
            },
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Conflict, "{what}: {err}");
        assert_eq!(
            err.message(),
            "rename source and destination are the same object",
            "{what}"
        );
    }
    assert_eq!(hub.hub_hits(), 0, "the refusal precedes any request");
}

/// A rename the two batches cannot carry out as asked is refused before
/// any request: a source precondition is `Unsupported`, since the delete
/// of the source is unguarded, even when the etag is the source's own or
/// empty; a destination precondition is `Unsupported`; an address naming
/// the bucket root or a directory, a pinned source or destination and any
/// other modifier are `InvalidArgument`; ends on two connections are
/// `Unsupported`; a rename cancelled before it starts is `Cancelled`.
#[tokio::test]
async fn rename_refusals_send_nothing() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;
    add_bucket_connection(&layer, &hub, OTHER_BUCKET, Some(TOKEN)).await;
    hub.script_hub(vec![source_present(), batch_answers(vec![accepted()])]);

    for if_source in [HASH, OTHER_HASH, ""] {
        let err = rename(
            &layer,
            bucket_address(SRC),
            bucket_address(DST),
            RenameOptions {
                if_source: Some(if_source.to_string()),
                ..RenameOptions::default()
            },
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unsupported, "{if_source:?}: {err}");
        assert_eq!(
            err.message(),
            "a Hugging Face Storage Bucket rename takes no source precondition; its delete of \
             the source is unguarded",
            "{if_source:?}"
        );
    }

    for if_dest in [
        IfDestExists::Fail,
        IfDestExists::MatchEtag(HASH.to_string()),
    ] {
        let what = format!("{if_dest:?}");
        let err = Op::Rename
            .run(
                &layer,
                bucket_address(SRC),
                bucket_address(DST),
                if_dest,
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unsupported, "{what}: {err}");
        assert_eq!(
            err.message(),
            "Hugging Face Storage Buckets take no rename precondition on the destination",
            "{what}"
        );
    }

    let shapes = [
        (
            bucket_address(SRC),
            bucket_address(""),
            "rename destination is a directory",
        ),
        (
            bucket_address(SRC),
            bucket_address("copies/"),
            "rename destination is a directory",
        ),
        (
            bucket_address("data/"),
            bucket_address(DST),
            "rename source is a directory",
        ),
        (
            bucket_address(""),
            bucket_address(DST),
            "rename source is a directory",
        ),
    ];
    for (source, destination, message) in shapes {
        let what = format!("{source} -> {destination}");
        let err = Op::Rename
            .plain(&layer, source, destination)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{what}: {err}");
        assert_eq!(err.message(), message, "{what}");
    }

    let pins = [
        (
            bucket_address("data/a.bin?revision=main"),
            bucket_address(DST),
            "rename(src): ",
        ),
        (
            bucket_address(SRC),
            bucket_address("copies/b.bin?revision=main"),
            "rename(dst): ",
        ),
    ];
    for (source, destination, prefix) in pins {
        let what = format!("{source} -> {destination}");
        let err = Op::Rename
            .plain(&layer, source, destination)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{what}: {err}");
        assert!(
            err.message().starts_with(prefix),
            "{what}: a pinned address is refused as one: {}",
            err.message()
        );
    }
    let modifiers = [
        (bucket_address("data/a.bin?x=1"), bucket_address(DST)),
        (bucket_address(SRC), bucket_address("copies/b.bin?x=1")),
    ];
    for (source, destination) in modifiers {
        let what = format!("{source} -> {destination}");
        let err = Op::Rename
            .plain(&layer, source, destination)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{what}: {err}");
        assert_eq!(
            err.message(),
            "huggingface bucket address carries a modifier; Storage Buckets have no revisions",
            "{what}"
        );
    }

    let crossings = [
        (bucket_address(SRC), bucket_address_in(OTHER_BUCKET, DST)),
        (bucket_address_in(OTHER_BUCKET, SRC), bucket_address(DST)),
    ];
    for (source, destination) in crossings {
        let what = format!("{source} -> {destination}");
        let err = Op::Rename
            .plain(&layer, source, destination)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unsupported, "{what}: {err}");
        assert_eq!(
            err.message(),
            "huggingface does not support cross-connection rename",
            "{what}"
        );
    }

    let cancel = CancellationToken::new();
    cancel.cancel();
    let err = Op::Rename
        .run(
            &layer,
            bucket_address(SRC),
            bucket_address(DST),
            IfDestExists::Overwrite,
            Some(cancel),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Cancelled, "{err}");

    assert_eq!(hub.hub_hits(), 0, "every refusal precedes any request");
    assert_eq!(hub.store_hits(), 0);
}

/// A rename of a source the bucket does not hold is `NotFound`, and one of
/// a directory is `InvalidArgument`; neither posts a batch.
#[tokio::test]
async fn a_rename_of_a_missing_source_or_a_directory_posts_no_batch() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some(TOKEN)).await;

    hub.script_hub(vec![
        lookups(vec![nothing()]),
        probe(json!([])),
        batch_answers(vec![accepted()]),
    ]);
    let err = Op::Rename
        .plain(&layer, bucket_address(SRC), bucket_address(DST))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::NotFound, "{err}");
    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        2,
        "paths-info, then one probe: {:?}",
        wire(&captures)
    );
    assert_eq!(json_body(&captures[0]), json!({ "paths": [SRC] }));
    assert_prefix_probe(&captures[1], SRC);

    hub.script_hub(vec![
        lookups(vec![nothing()]),
        probe(json!([bucket_file_entry(SRC, SIZE, HASH)])),
        batch_answers(vec![accepted()]),
    ]);
    let err = Op::Rename
        .plain(&layer, bucket_address("data"), bucket_address(DST))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument, "{err}");
    assert_eq!(err.message(), "rename source is a directory");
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

/// A rename cancelled while its source lookup is unanswered returns
/// `Cancelled` without waiting for the Hub, and posts no batch then or
/// once the Hub does answer.
#[tokio::test]
async fn a_rename_cancelled_during_the_lookup_posts_no_batch() {
    assert_cancel_during_the_lookup_posts_no_batch(Op::Rename).await;
}

// === Connections that advertise neither slot ===

/// The malformed requests a connection that advertises neither slot still
/// answers `Unsupported`: a well-formed pair first, then a directory-shaped
/// destination, a pinned destination, and one object at both ends, each of
/// which a writable bucket would answer with another code.
fn requests_on(address: fn(&str) -> Url) -> [(Url, Url); 4] {
    [
        (address(SRC), address(DST)),
        (address(SRC), address("copies/")),
        (address(SRC), address("copies/b.bin?revision=main")),
        (address(SRC), address(SRC)),
    ]
}

/// A bucket connection added without a token, and one configured
/// `read_only`, advertise neither slot and answer both `Unsupported` before
/// any request and whatever the request carries: the first with the
/// missing-token guidance, the second with the next action that lifts the
/// flag.
#[tokio::test]
async fn copy_and_rename_are_unsupported_on_anonymous_and_read_only_buckets_before_any_request() {
    let hub = MockHub::start();

    let anonymous = bucket_layer(&hub, None).await;
    hub.script_hub(Vec::new());
    let caps = root_capabilities(&anonymous, &bucket_address("")).await;
    assert!(!caps.supports_copy && !caps.supports_server_side_copy && !caps.supports_rename);
    for op in Op::BOTH {
        for (source, destination) in requests_on(bucket_address) {
            let what = format!("anonymous {op:?} {source} -> {destination}");
            let err = op.plain(&anonymous, source, destination).await.unwrap_err();
            assert_eq!(err.code(), ErrorCode::Unsupported, "{what}: {err}");
            assert_eq!(
                err.message(),
                format!(
                    "this huggingface connection was added without a token, so it cannot {}",
                    op.name()
                ),
                "{what}"
            );
            assert_eq!(
                err.next_action(),
                Some("add the connection with a write-scoped token to modify the Storage Bucket"),
                "{what}"
            );
        }
    }
    assert_eq!(
        hub.hub_hits(),
        0,
        "an anonymous refusal precedes any request"
    );

    let read_only = bucket_layer_with(
        &hub,
        Some(TOKEN),
        vec![("read_only", ConfigValue::Bool(true))],
    )
    .await;
    hub.script_hub(Vec::new());
    let caps = root_capabilities(&read_only, &bucket_address("")).await;
    assert!(!caps.supports_copy && !caps.supports_server_side_copy && !caps.supports_rename);
    for op in Op::BOTH {
        for (source, destination) in requests_on(bucket_address) {
            let what = format!("read_only {op:?} {source} -> {destination}");
            let err = op.plain(&read_only, source, destination).await.unwrap_err();
            assert_eq!(err.code(), ErrorCode::Unsupported, "{what}: {err}");
            assert_eq!(
                err.message(),
                "this huggingface connection is configured read_only",
                "{what}"
            );
            assert_eq!(
                err.next_action(),
                Some("remove read_only from the connection config to write with its token"),
                "{what}"
            );
        }
    }
    assert_eq!(
        hub.hub_hits(),
        0,
        "a read_only refusal precedes any request"
    );
    assert_eq!(hub.store_hits(), 0);
}

/// A tokened bucket connection whose token the Hub rejected at add time is
/// parked with no live token, so nothing can authorise a mutation on it:
/// `copy`, `rename`, `write` and `delete` answer `AuthRequired`, and none
/// sends a request.
#[tokio::test]
async fn a_copy_or_rename_on_a_parked_bucket_connection_is_auth_required() {
    let hub = MockHub::start();
    hub.script_hub(vec![route_status("GET", "/api/whoami-v2", 401)]);
    let layer = empty_layer().await;
    let connection = add_connection(
        &layer,
        connection_request(&hub, BUCKET_CONFIG, token_bundle("hf_expired")),
    )
    .await
    .expect("a rejected token parks the connection rather than failing the add");
    assert!(
        matches!(
            connection.auth_state,
            ConnectionAuthState::AwaitingAuth { .. }
        ),
        "a rejected token parks the connection: {:?}",
        connection.auth_state
    );
    hub.script_hub(vec![source_present(), batch_answers(vec![accepted()])]);

    for op in Op::BOTH {
        let err = op
            .plain(&layer, bucket_address(SRC), bucket_address(DST))
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::AuthRequired, "{op:?}: {err}");
    }
    let err = layer
        .write(
            Request::new(WriteRequest {
                address: bucket_address(DST),
                body: Body::Bytes(b"bytes nobody uploads".to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::AuthRequired, "write: {err}");
    let err = layer
        .delete(
            Request::new(DeleteRequest {
                address: bucket_address(SRC),
                options: DeleteOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::AuthRequired, "delete: {err}");

    assert_eq!(
        hub.hub_hits(),
        0,
        "a parked connection sends nothing: {:?}",
        wire(&hub.hub_captures())
    );
    assert_eq!(hub.store_hits(), 0);
}
