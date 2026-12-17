// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Repository `write` of a file the Hub classifies as `lfs`, driven against
//! a mock Hub and an off-origin store: the LFS batch, the upload the answer
//! calls for (none, one `PUT`, or the parts and their completion), the
//! verify, the `lfsFile` commit line and the read-back at the commit; the
//! targets refused before any byte leaves; the two passes over a local
//! file; how a failure anywhere on the upload side ends the write without a
//! commit; and the same upload standing in, once, for an inline commit the
//! Hub refuses as binary content. A stream that ends within the read-ahead
//! is the bytes it yielded: its wire through the batch, the store and the
//! commit is the bytes write's, and once it was pulled no answer of the
//! plugin's own on that wire is `Unsupported`.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::Engine as _;
use ovstorage_plugin::{
    Body, BodyStream, CancellationToken, ChecksumAlgorithm, ConfigValue, Error, ErrorCode,
    ErrorContext, EtagStrength, IfDestExists, LayerHandle, ObjectInfo, ObjectKind, Request, Result,
    WrapperFactory, WriteOptions, WriteRequest, WriteResult,
};
use ovstorage_plugin_test::{CapturedRequest, ResponseGate, Route, ScriptedResponse};
use ovstorage_test_log::{CapturedEvent, ProcessLogs};
use serde_json::json;
use sha2::Digest as _;

mod support;
use support::mock_hub::{
    MockHub, Scratch, json_body, json_response, lfs_file_entry, ndjson_lines, repo_address,
    repo_layer, request_path, request_query, route_json, route_redirect, route_status,
    status_response, timestamp, with_header, with_last_commit,
};

const TOKEN: &str = "hf_tok";
const BEARER: &str = "Bearer hf_tok";
/// The `Accept` and `Content-Type` of every batch, completion and verify.
const LFS_JSON: &str = "application/vnd.git-lfs+json";

const API: &str = "/api/models/acme/demo";
const PREUPLOAD: &str = "/api/models/acme/demo/preupload/main";
const COMMIT: &str = "/api/models/acme/demo/commit/main";
const REVISION: &str = "/api/models/acme/demo/revision/main";
/// The repository's LFS batch endpoint: under its `.git` path, with the
/// same (for a model, empty) prefix the content `resolve` URL uses.
const BATCH: &str = "/acme/demo.git/info/lfs/objects/batch";
/// Where these tests put the Hub's verify endpoint.
const VERIFY: &str = "/acme/demo.git/info/lfs/objects/verify";
/// Where these tests put the Hub's multipart completion endpoint.
const COMPLETE: &str = "/api/complete_multipart";

const FILE_PATH: &str = "weights/model.safetensors";
/// Ten bytes the multipart tests slice by four: `0123`, `4567`, `89`.
const TEN: &[u8] = b"0123456789";
/// The git blob id the Hub reports for an LFS entry is the pointer file's,
/// which the plugin never computes, so any stable value serves.
const POINTER_OID: &str = "9999999999999999999999999999999999999999";

const HEAD_1: &str = "1111111111111111111111111111111111111111";
const HEAD_2: &str = "2222222222222222222222222222222222222222";
const HEAD_3: &str = "3333333333333333333333333333333333333333";
const COMMIT_OID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// The date the Hub reports for the commit a write lands as.
const COMMIT_DATE: &str = "2026-11-13T00:30:32.000Z";

const MIB: usize = 1024 * 1024;

/// The entry every basic action's header map carries, which no request
/// may forward.
const TRAP_HEADER: &str = "x-amz-meta-trap";

// === Oracles ===

/// The sha256 hex of `content`: the oid the LFS store names an object by.
fn sha256_hex(content: &[u8]) -> String {
    sha2::Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The sha256 decoded from its hex: what the checksum set carries.
fn sha256_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("hex digit pair"))
        .collect()
}

/// `len` bytes repeating every 251, so no two slices of a file are alike.
fn patterned(len: usize) -> Vec<u8> {
    (0..len).map(|at| (at % 251) as u8).collect()
}

// === Hub answers ===

fn paths_info_at(revision: &str) -> String {
    format!("{API}/paths-info/{revision}")
}

/// The preupload answer classifying `path`; `oid` is the object already at
/// the path, when the Hub reports one.
fn preupload_answer(
    path: &str,
    upload_mode: &str,
    should_ignore: bool,
    oid: Option<&str>,
) -> serde_json::Value {
    let mut file =
        json!({ "path": path, "uploadMode": upload_mode, "shouldIgnore": should_ignore });
    if let Some(oid) = oid {
        file["oid"] = json!(oid);
    }
    json!({ "files": [file] })
}

/// `POST preupload/main` classing `path` as an LFS upload of a new object.
fn lfs_preupload(path: &str) -> Route {
    route_json(
        "POST",
        PREUPLOAD,
        200,
        &preupload_answer(path, "lfs", false, None),
    )
}

fn committed(oid: &str) -> serde_json::Value {
    json!({
        "commitUrl": format!("https://huggingface.co/acme/demo/commit/{oid}"),
        "commitOid": oid,
        "pullRequestUrl": null,
    })
}

/// `POST commit/main` answering a landed commit `oid`.
fn commit_route(oid: &str) -> Route {
    route_json("POST", COMMIT, 200, &committed(oid))
}

/// `GET revision/main` answering head `sha`.
fn head(sha: &str) -> Route {
    route_json("GET", REVISION, 200, &json!({ "sha": sha }))
}

/// `GET revision/main` whose answers walk through `shas`, one per read, the
/// last repeating.
fn moving_head(shas: &[&str]) -> Route {
    Route::sequence(
        "GET",
        REVISION,
        shas.iter()
            .map(|sha| json_response(200, &json!({ "sha": sha })))
            .collect(),
    )
}

/// `POST paths-info/{revision}` answering `path` as an LFS entry whose
/// content sha256 is `sha256`.
fn lfs_entry_at(revision: &str, path: &str, sha256: &str, size: u64) -> Route {
    route_json(
        "POST",
        &paths_info_at(revision),
        200,
        &json!([lfs_file_entry(path, POINTER_OID, sha256, size)]),
    )
}

/// `POST paths-info/{revision}` answering `path` as the LFS entry the
/// commit `revision` wrote, the way the Hub answers `expand: true`: the
/// entry plus that commit as its `lastCommit`, under the summary a write
/// without a message gives its commit and dated [`COMMIT_DATE`].
fn committed_lfs_entry_at(revision: &str, path: &str, sha256: &str, size: u64) -> Route {
    route_json(
        "POST",
        &paths_info_at(revision),
        200,
        &json!([with_last_commit(
            lfs_file_entry(path, POINTER_OID, sha256, size),
            revision,
            &format!("Upload {path} with ovstorage"),
            COMMIT_DATE,
        )]),
    )
}

/// A batch answer carrying one object under the `transfer` the Hub chose.
fn batch_answer(transfer: &str, object: serde_json::Value) -> serde_json::Value {
    json!({ "transfer": transfer, "objects": [object] })
}

/// `POST` the batch endpoint answering one object. The answer names the
/// `multipart` transfer when the object's upload action spells a multipart
/// plan and `basic` otherwise, as the Hub does.
fn batch_route(object: serde_json::Value) -> Route {
    let transfer = if object["actions"]["upload"]["header"]["chunk_size"].is_string() {
        "multipart"
    } else {
        "basic"
    };
    route_json("POST", BATCH, 200, &batch_answer(transfer, object))
}

/// One batch object with an upload action and, when given, a verify action.
fn upload_object(
    oid: &str,
    size: u64,
    upload: serde_json::Value,
    verify_href: Option<&str>,
) -> serde_json::Value {
    let mut actions = json!({ "upload": upload });
    if let Some(href) = verify_href {
        actions["verify"] = json!({ "href": href });
    }
    json!({ "oid": oid, "size": size, "actions": actions })
}

/// An upload action for one whole-object `PUT` to `href`, whose header map
/// carries an entry no `PUT` may be seen forwarding.
fn basic_action(href: &str) -> serde_json::Value {
    json!({ "href": href, "header": { TRAP_HEADER: "1" }, "expires_in": 900 })
}

/// An upload action spelling a multipart plan: `chunk_size` as the string
/// the Hub sends, the part URLs under the five-digit zero-padded part
/// numbers the Hub sends, and `href` as the completion endpoint.
fn multipart_action(complete_href: &str, chunk_size: u64, parts: &[String]) -> serde_json::Value {
    let mut header = serde_json::Map::new();
    header.insert("chunk_size".into(), json!(chunk_size.to_string()));
    for (url, number) in parts.iter().zip(1usize..) {
        header.insert(format!("{number:05}"), json!(url));
    }
    json!({ "href": complete_href, "expires_in": 36000, "header": header })
}

/// An upload action whose header map is exactly `entries`, for a plan the
/// test spells by hand.
fn action_with_header(href: &str, entries: &[(&str, &str)]) -> serde_json::Value {
    let header: serde_json::Map<String, serde_json::Value> = entries
        .iter()
        .map(|(key, value)| (key.to_string(), json!(value)))
        .collect();
    json!({ "href": href, "header": header })
}

/// A `PUT` answer carrying `etag` as the store spells it.
fn part_answer(etag: &str) -> ScriptedResponse {
    with_header(status_response(200), "etag", etag)
}

/// The store answering the part `PUT`s under `prefix` with `etags` in
/// order: the responder serves a sequence in capture order.
fn parts_route(prefix: &str, etags: &[&str]) -> Route {
    Route::sequence(
        "PUT",
        prefix,
        etags.iter().map(|etag| part_answer(etag)).collect(),
    )
}

/// `n` part URLs on the store under `/lfs/part`, numbered in the query as
/// a presigned multipart URL is.
fn part_urls(hub: &MockHub, n: usize) -> Vec<String> {
    (1..=n)
        .map(|part| hub.store_url(&format!("/lfs/part?partNumber={part}&uploadId=u-1")))
        .collect()
}

// === Layer calls ===

async fn write(
    layer: &LayerHandle,
    path: &str,
    body: Body,
    options: WriteOptions,
) -> Result<WriteResult> {
    layer
        .write(
            Request::new(WriteRequest {
                address: repo_address(path),
                body,
                options,
            }),
            None,
        )
        .await
}

/// The write of `body` to [`FILE_PATH`], spawned so the test can act while
/// the Hub holds an answer.
fn spawn_write(layer: &LayerHandle, body: Body) -> tokio::task::JoinHandle<Result<WriteResult>> {
    spawn_write_with(layer, body, WriteOptions::default())
}

/// [`spawn_write`] under `options`.
fn spawn_write_with(
    layer: &LayerHandle,
    body: Body,
    options: WriteOptions,
) -> tokio::task::JoinHandle<Result<WriteResult>> {
    let layer = layer.clone();
    tokio::spawn(async move { write(&layer, FILE_PATH, body, options).await })
}

/// Wait, off the runtime, until the held request has been captured.
async fn wait_for(gate: &ResponseGate) {
    let gate = gate.clone();
    tokio::task::spawn_blocking(move || gate.wait_requested())
        .await
        .expect("the wait completes");
}

fn bytes(content: &[u8]) -> Body {
    Body::Bytes(content.to_vec())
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

// === Capture queries ===

fn requests<'a>(
    captures: &'a [CapturedRequest],
    method: &str,
    path: &str,
) -> Vec<&'a CapturedRequest> {
    captures
        .iter()
        .filter(|capture| capture.method == method && capture.path == path)
        .collect()
}

/// The value under `key` in an info's system metadata.
fn system_metadata<'a>(info: &'a ObjectInfo, key: &str) -> Option<&'a str> {
    info.system_metadata
        .as_ref()
        .and_then(|metadata| metadata.get(key))
        .map(String::as_str)
}

fn commits(captures: &[CapturedRequest]) -> Vec<&CapturedRequest> {
    requests(captures, "POST", COMMIT)
}

fn batches(captures: &[CapturedRequest]) -> Vec<&CapturedRequest> {
    requests(captures, "POST", BATCH)
}

/// The batch request as the plugin spells it for `oid` and `size`: the LFS
/// content type both ways, the bearer, and a body naming the `upload`
/// operation, exactly the `basic` and `multipart` transfers, the one
/// object, the `sha256` hash algorithm and the branch as the ref.
fn assert_batch(capture: &CapturedRequest, oid: &str, size: u64) {
    assert_eq!(capture.method, "POST");
    assert_eq!(capture.path, BATCH);
    assert_eq!(capture.header("accept"), Some(LFS_JSON));
    assert_eq!(capture.header("content-type"), Some(LFS_JSON));
    assert_eq!(capture.header("authorization"), Some(BEARER));
    assert_eq!(
        json_body(capture),
        json!({
            "operation": "upload",
            "transfers": ["basic", "multipart"],
            "objects": [{ "oid": oid, "size": size }],
            "hash_algo": "sha256",
            "ref": { "name": "main" },
        })
    );
}

/// A `PUT` on the store: `body` framed by an explicit `Content-Length`, and
/// no `Authorization` header of any kind, neither the bearer nor a Basic
/// one a target's userinfo would compose.
fn assert_store_put(capture: &CapturedRequest, body: &[u8]) {
    assert_eq!(capture.method, "PUT");
    assert_eq!(
        capture.header("content-length"),
        Some(body.len().to_string()).as_deref()
    );
    assert!(
        capture.body == body,
        "the PUT body ({} bytes) is not the expected {} bytes",
        capture.body.len(),
        body.len()
    );
    assert_eq!(
        capture.header("authorization"),
        None,
        "no Authorization header of any kind leaves for the store"
    );
}

/// The commit for [`FILE_PATH`]: one `header` line (naming `parent` when
/// the write was guarded) and one `lfsFile` line naming the object by
/// sha256 and size, with no `file` line carrying bytes.
fn assert_lfs_commit(commit: &CapturedRequest, oid: &str, size: u64, parent: Option<&str>) {
    assert_eq!(commit.method, "POST");
    assert_eq!(commit.path, COMMIT);
    assert_eq!(commit.header("content-type"), Some("application/x-ndjson"));
    assert_eq!(commit.header("authorization"), Some(BEARER));
    let mut header = json!({ "summary": format!("Upload {FILE_PATH} with ovstorage") });
    if let Some(parent) = parent {
        header["parentCommit"] = json!(parent);
    }
    assert_eq!(
        ndjson_lines(commit),
        vec![
            json!({ "key": "header", "value": header }),
            json!({ "key": "lfsFile", "value": {
                "path": FILE_PATH, "algo": "sha256", "oid": oid, "size": size
            } }),
        ],
        "a header line and one lfsFile line, no file line"
    );
}

// === The upload flows ===

/// The basic flow for a file the Hub classes as `lfs`: `preupload`, then
/// the batch (the LFS content type both ways, the bearer, operation
/// `upload`, exactly the `basic` and `multipart` transfers, the one object
/// by sha256 and size, `hash_algo` sha256, the branch as `ref`), then one
/// `PUT` of the bytes to the store with an explicit `Content-Length`, no
/// credential and none of the action's header map, then a commit of exactly
/// one `lfsFile` line naming the object and no `file` line, then the
/// read-back at the commit, which asks for the entry's commit facts. The
/// result is the LFS entry: the sha256 as its strong etag and its checksum,
/// the commit as its version, its date and its `hf.last-commit.id`, the
/// pointer file's size, no versioned address.
#[tokio::test]
async fn a_basic_lfs_write_batches_puts_once_to_the_store_and_commits_an_lfs_file_line() {
    let content = b"tensor bytes, more than a few";
    let oid = sha256_hex(content);
    let size = content.len() as u64;
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        batch_route(upload_object(
            &oid,
            size,
            basic_action(&hub.store_url("/lfs/basic?sig=signed")),
            None,
        )),
        commit_route(COMMIT_OID),
        committed_lfs_entry_at(COMMIT_OID, FILE_PATH, &oid, size),
    ]);
    hub.script_store(vec![Route::new("PUT", "/lfs/basic", status_response(200))]);

    let info = write(&layer, FILE_PATH, bytes(content), WriteOptions::default())
        .await
        .unwrap()
        .info;
    assert_eq!(info.address, repo_address(FILE_PATH));
    assert_eq!(info.kind, ObjectKind::File);
    assert_eq!(info.etag.as_deref(), Some(oid.as_str()));
    assert_eq!(info.etag_strength, EtagStrength::Strong);
    assert_eq!(info.size, Some(size));
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));
    assert_eq!(info.versioned_address, None);
    assert_eq!(
        info.checksums
            .get(&ChecksumAlgorithm::sha256())
            .map(|sha256| sha256.to_vec()),
        Some(sha256_bytes(&oid))
    );
    assert_eq!(
        info.mtime,
        Some(timestamp(COMMIT_DATE)),
        "the result is dated by the commit"
    );
    assert_eq!(system_metadata(&info, "hf.oid"), Some(POINTER_OID));
    assert_eq!(system_metadata(&info, "hf.lfs.pointer-size"), Some("134"));
    assert_eq!(
        system_metadata(&info, "hf.last-commit.id"),
        Some(COMMIT_OID)
    );

    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        4,
        "preupload, batch, commit, paths-info: {captures:?}"
    );
    assert_eq!(captures[0].path, PREUPLOAD);
    assert_batch(&captures[1], &oid, size);
    assert_lfs_commit(&captures[2], &oid, size, None);
    assert_eq!(captures[3].path, paths_info_at(COMMIT_OID));
    assert_eq!(
        json_body(&captures[3]),
        json!({ "paths": [FILE_PATH], "expand": true }),
        "the read-back asks for the entry's commit facts"
    );
    for capture in &captures {
        assert_eq!(
            capture.header("authorization"),
            Some(BEARER),
            "{} {}",
            capture.method,
            capture.path
        );
    }

    let store = hub.store_captures();
    assert_eq!(store.len(), 1, "one whole-object PUT: {store:?}");
    assert_eq!(request_path(&store[0]), "/lfs/basic");
    assert_eq!(
        request_query(&store[0]),
        vec![("sig".to_string(), "signed".to_string())],
        "the presigned query travels as the batch spelled it"
    );
    assert_store_put(&store[0], content);
    assert_eq!(
        store[0].header(TRAP_HEADER),
        None,
        "the action's header map is never forwarded"
    );
}

/// A `chunk_size` in the upload action's header map is a multipart plan:
/// one `PUT` per slice, in part order, to the numbered URLs (here four
/// bytes each over ten: `0123`, `4567`, `89`, each framed by its own
/// `Content-Length` and carrying no credential), then a completion `POST`
/// to the upload `href` on the Hub, which is same-origin and so carries the
/// bearer, typed LFS, with each part's `ETag` verbatim, quotes included,
/// then one `lfsFile` commit. The header map's entries are read for the
/// plan and never forwarded as headers.
///
/// The verify action beside the plan is a defensive case: the Hub was
/// observed to offer verify on basic answers and not on multipart ones. The
/// plugin honours a verify whichever transfer the answer offers it beside,
/// so one scripted here takes its `POST` of `{oid, size}` after the
/// completion and before the commit.
#[tokio::test]
async fn a_multipart_plan_puts_each_slice_then_completes_and_honours_an_offered_verify() {
    let oid = sha256_hex(TEN);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    let complete = hub.hub_url(&format!("{COMPLETE}?uploadId=u-1"));
    let parts = part_urls(&hub, 3);
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        batch_route(upload_object(
            &oid,
            10,
            multipart_action(&complete, 4, &parts),
            Some(&hub.hub_url(VERIFY)),
        )),
        route_json("POST", COMPLETE, 200, &json!({ "success": true })),
        route_json("POST", VERIFY, 200, &json!({})),
        commit_route(COMMIT_OID),
        committed_lfs_entry_at(COMMIT_OID, FILE_PATH, &oid, 10),
    ]);
    hub.script_store(vec![parts_route(
        "/lfs/part",
        &["\"e1\"", "\"e2\"", "\"e3\""],
    )]);

    let info = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap()
        .info;
    assert_eq!(info.etag.as_deref(), Some(oid.as_str()));
    assert_eq!(info.size, Some(10));
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));

    let store = hub.store_captures();
    assert_eq!(store.len(), 3, "one PUT per part: {store:?}");
    let slices = [(1, &TEN[..4]), (2, &TEN[4..8]), (3, &TEN[8..])];
    for (capture, (number, slice)) in store.iter().zip(slices) {
        assert_eq!(request_path(capture), "/lfs/part");
        assert_eq!(
            request_query(capture),
            vec![
                ("partNumber".to_string(), number.to_string()),
                ("uploadId".to_string(), "u-1".to_string()),
            ],
            "the parts go out in part order, each to its own URL"
        );
        assert_store_put(capture, slice);
        assert_eq!(
            capture.header("chunk_size"),
            None,
            "the header map is read for the plan, never forwarded"
        );
        assert_eq!(
            capture.header(&format!("{number:05}")),
            None,
            "the numbered part keys are not forwarded either"
        );
    }

    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        6,
        "preupload, batch, completion, verify, commit, paths-info: {captures:?}"
    );
    assert_batch(&captures[1], &oid, 10);
    let completion = &captures[2];
    assert_eq!(completion.method, "POST");
    assert_eq!(request_path(completion), COMPLETE);
    assert_eq!(
        request_query(completion),
        vec![("uploadId".to_string(), "u-1".to_string())]
    );
    assert_eq!(
        completion.header("authorization"),
        Some(BEARER),
        "the Hub's completion endpoint is on the connection's origin"
    );
    assert_eq!(completion.header("content-type"), Some(LFS_JSON));
    assert_eq!(completion.header("accept"), Some(LFS_JSON));
    assert_eq!(
        json_body(completion),
        json!({ "oid": oid, "parts": [
            { "partNumber": 1, "etag": "\"e1\"" },
            { "partNumber": 2, "etag": "\"e2\"" },
            { "partNumber": 3, "etag": "\"e3\"" },
        ] })
    );
    let verify = &captures[3];
    assert_eq!(verify.method, "POST");
    assert_eq!(verify.path, VERIFY);
    assert_eq!(verify.header("authorization"), Some(BEARER));
    assert_eq!(verify.header("content-type"), Some(LFS_JSON));
    assert_eq!(verify.header("accept"), Some(LFS_JSON));
    assert_eq!(json_body(verify), json!({ "oid": oid, "size": 10 }));
    assert_lfs_commit(&captures[4], &oid, 10, None);
    assert_eq!(captures[5].path, paths_info_at(COMMIT_OID));
}

/// The multipart answer as the Hub sends it: the `multipart` transfer, a
/// string `chunk_size`, the part URLs under five-digit zero-padded part
/// numbers, and no verify action. Ten parts of one byte each leave in part
/// order, part ten after part nine, each to the URL its number names; the
/// completion, which the Hub answers `{"success": true}`, numbers the parts
/// 1 to 10 as integers beside each `ETag` verbatim; no verify is sent, and
/// no part key travels as a header.
#[tokio::test]
async fn a_multipart_plan_under_zero_padded_keys_is_followed_in_part_order() {
    let oid = sha256_hex(TEN);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    let complete = hub.hub_url(&format!("{COMPLETE}?uploadId=u-1"));
    let action = multipart_action(&complete, 1, &part_urls(&hub, 10));
    let header = action["header"].as_object().unwrap();
    assert!(
        header.contains_key("00001") && header.contains_key("00010") && !header.contains_key("1"),
        "the plan is spelled under the Hub's keys: {header:?}"
    );
    let answer = batch_answer("multipart", upload_object(&oid, 10, action, None));
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        route_json("POST", BATCH, 200, &answer),
        route_json("POST", COMPLETE, 200, &json!({ "success": true })),
        commit_route(COMMIT_OID),
        committed_lfs_entry_at(COMMIT_OID, FILE_PATH, &oid, 10),
    ]);
    let etags: Vec<String> = (1..=10).map(|part| format!("\"etag-{part}\"")).collect();
    hub.script_store(vec![parts_route(
        "/lfs/part",
        &etags.iter().map(String::as_str).collect::<Vec<_>>(),
    )]);

    let info = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap()
        .info;
    assert_eq!(info.etag.as_deref(), Some(oid.as_str()));
    assert_eq!(info.size, Some(10));
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));

    let store = hub.store_captures();
    assert_eq!(store.len(), 10, "one PUT per part: {store:?}");
    for (capture, number) in store.iter().zip(1usize..) {
        assert_eq!(request_path(capture), "/lfs/part");
        assert_eq!(
            request_query(capture)[0],
            ("partNumber".to_string(), number.to_string()),
            "the parts go out in part order, each to the URL its number names"
        );
        assert_store_put(capture, &TEN[number - 1..number]);
        assert_eq!(capture.header("chunk_size"), None);
        assert_eq!(
            capture.header(&format!("{number:05}")),
            None,
            "no part key is forwarded as a header"
        );
        assert_eq!(capture.header("00001"), None);
    }

    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        5,
        "preupload, batch, completion, commit, paths-info: {captures:?}"
    );
    assert_eq!(captures[0].path, PREUPLOAD);
    assert_batch(&captures[1], &oid, 10);
    assert_eq!(request_path(&captures[2]), COMPLETE);
    let parts: Vec<serde_json::Value> = etags
        .iter()
        .zip(1u32..)
        .map(|(etag, number)| json!({ "partNumber": number, "etag": etag }))
        .collect();
    assert_eq!(
        json_body(&captures[2]),
        json!({ "oid": oid, "parts": parts })
    );
    assert_lfs_commit(&captures[3], &oid, 10, None);
    assert_eq!(captures[4].path, paths_info_at(COMMIT_OID));
}

/// A completion or verify `href` the batch answer puts on the store is
/// off-origin: each `POST` goes there typed LFS with the body the Hub's own
/// endpoint would get, and with no `Authorization` header, since the bearer
/// travels only to the connection's origin. The commit still follows.
#[tokio::test]
async fn an_off_origin_completion_and_verify_carry_the_lfs_type_and_no_bearer() {
    let oid = sha256_hex(TEN);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    let complete = hub.store_url("/lfs/complete?uploadId=u-1");
    let verify_href = hub.store_url("/lfs/verify");
    let parts = part_urls(&hub, 3);
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        batch_route(upload_object(
            &oid,
            10,
            multipart_action(&complete, 4, &parts),
            Some(&verify_href),
        )),
        commit_route(COMMIT_OID),
        committed_lfs_entry_at(COMMIT_OID, FILE_PATH, &oid, 10),
    ]);
    hub.script_store(vec![
        parts_route("/lfs/part", &["\"e1\"", "\"e2\"", "\"e3\""]),
        Route::new("POST", "/lfs/complete", status_response(200)),
        Route::new("POST", "/lfs/verify", status_response(200)),
    ]);

    let info = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap()
        .info;
    assert_eq!(info.etag.as_deref(), Some(oid.as_str()));
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));

    let store = hub.store_captures();
    assert_eq!(
        store.len(),
        5,
        "three parts, the completion, the verify: {store:?}"
    );
    let completion = &store[3];
    assert_eq!(completion.method, "POST");
    assert_eq!(request_path(completion), "/lfs/complete");
    assert_eq!(
        request_query(completion),
        vec![("uploadId".to_string(), "u-1".to_string())]
    );
    assert_eq!(
        completion.header("authorization"),
        None,
        "the bearer never leaves the Hub origin"
    );
    assert_eq!(completion.header("content-type"), Some(LFS_JSON));
    assert_eq!(completion.header("accept"), Some(LFS_JSON));
    assert_eq!(
        json_body(completion),
        json!({ "oid": oid, "parts": [
            { "partNumber": 1, "etag": "\"e1\"" },
            { "partNumber": 2, "etag": "\"e2\"" },
            { "partNumber": 3, "etag": "\"e3\"" },
        ] })
    );
    let verify = &store[4];
    assert_eq!(verify.method, "POST");
    assert_eq!(request_path(verify), "/lfs/verify");
    assert_eq!(
        verify.header("authorization"),
        None,
        "the bearer never leaves the Hub origin"
    );
    assert_eq!(verify.header("content-type"), Some(LFS_JSON));
    assert_eq!(verify.header("accept"), Some(LFS_JSON));
    assert_eq!(json_body(verify), json!({ "oid": oid, "size": 10 }));

    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        4,
        "preupload, batch, commit, paths-info: {captures:?}"
    );
    assert_batch(&captures[1], &oid, 10);
    assert_lfs_commit(&captures[2], &oid, 10, None);
}

/// A batch answer whose object carries no `actions` means the store holds
/// the bytes: nothing is `PUT`, nothing is verified, and the commit still
/// names the object. The result is the entry at the commit.
#[tokio::test]
async fn an_object_the_store_already_holds_is_committed_without_an_upload() {
    let oid = sha256_hex(TEN);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        batch_route(json!({ "oid": oid, "size": 10 })),
        commit_route(COMMIT_OID),
        committed_lfs_entry_at(COMMIT_OID, FILE_PATH, &oid, 10),
    ]);
    hub.script_store(Vec::new());

    let info = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap()
        .info;
    assert_eq!(info.etag.as_deref(), Some(oid.as_str()));
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));

    assert_eq!(hub.store_hits(), 0, "no byte goes to the store");
    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        4,
        "preupload, batch, commit, paths-info: {captures:?}"
    );
    assert_batch(&captures[1], &oid, 10);
    assert_lfs_commit(&captures[2], &oid, 10, None);
}

/// A 48 MiB local file under a 16 MiB `chunk_size` leaves as exactly three
/// `PUT`s whose bodies, in part order, are the file, each framed by its own
/// `Content-Length` and the three `ETag`s then spelled into the completion.
/// The wire is all the test can see of the two passes, so it pins the
/// slices and their count.
#[tokio::test]
async fn a_48_mib_local_file_is_uploaded_in_exactly_three_parts_whose_bodies_are_the_file() {
    let content = patterned(48 * MIB);
    let oid = sha256_hex(&content);
    let size = content.len() as u64;
    let scratch = Scratch::new("lfs-48mib");
    let file = scratch.file("model.safetensors", &content);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    let complete = hub.hub_url(COMPLETE);
    let parts = part_urls(&hub, 3);
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        batch_route(upload_object(
            &oid,
            size,
            multipart_action(&complete, (16 * MIB) as u64, &parts),
            None,
        )),
        route_json("POST", COMPLETE, 200, &json!({})),
        commit_route(COMMIT_OID),
        committed_lfs_entry_at(COMMIT_OID, FILE_PATH, &oid, size),
    ]);
    hub.script_store(vec![parts_route(
        "/lfs/part",
        &["\"p1\"", "\"p2\"", "\"p3\""],
    )]);

    let info = write(
        &layer,
        FILE_PATH,
        Body::LocalFile(file),
        WriteOptions::default(),
    )
    .await
    .unwrap()
    .info;
    assert_eq!(info.etag.as_deref(), Some(oid.as_str()));
    assert_eq!(info.size, Some(size));
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));

    // One snapshot: every call clones every captured body.
    let store = hub.store_captures();
    assert_eq!(store.len(), 3, "exactly three parts");
    for (capture, number) in store.iter().zip(1usize..) {
        let slice = &content[(number - 1) * 16 * MIB..number * 16 * MIB];
        assert_eq!(
            request_query(capture)[0],
            ("partNumber".to_string(), number.to_string())
        );
        assert_store_put(capture, slice);
    }

    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        5,
        "preupload, batch, completion, commit, paths-info: {captures:?}"
    );
    assert_batch(&captures[1], &oid, size);
    assert_eq!(
        json_body(&captures[2]),
        json!({ "oid": oid, "parts": [
            { "partNumber": 1, "etag": "\"p1\"" },
            { "partNumber": 2, "etag": "\"p2\"" },
            { "partNumber": 3, "etag": "\"p3\"" },
        ] })
    );
    assert_lfs_commit(&captures[3], &oid, size, None);
}

/// `preupload` reports the sha256 as the `oid` of a path that already holds
/// the object. When the entry at a head of record still carries it, the
/// write is done with no batch, no `PUT` and no commit, reporting that head
/// as the version; when the entry there differs, the hint is not trusted
/// and the write goes on to the batch, the upload and a commit.
#[tokio::test]
async fn an_lfs_object_already_at_the_path_is_elided_only_when_the_head_still_holds_it() {
    let oid = sha256_hex(TEN);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    let already_there = || {
        route_json(
            "POST",
            PREUPLOAD,
            200,
            &preupload_answer(FILE_PATH, "lfs", false, Some(&oid)),
        )
    };
    let basic = || {
        batch_route(upload_object(
            &oid,
            10,
            basic_action(&hub.store_url("/lfs/basic")),
            None,
        ))
    };

    // Still there at the head.
    hub.script_hub(vec![
        already_there(),
        head(HEAD_1),
        lfs_entry_at(HEAD_1, FILE_PATH, &oid, 10),
        basic(),
        commit_route(COMMIT_OID),
    ]);
    hub.script_store(vec![Route::new("PUT", "/lfs/basic", status_response(200))]);
    let info = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap()
        .info;
    assert_eq!(info.etag.as_deref(), Some(oid.as_str()));
    assert_eq!(info.version.as_deref(), Some(HEAD_1));
    assert_eq!(info.versioned_address, None);
    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        3,
        "preupload, head, paths-info: {captures:?}"
    );
    assert_eq!(captures[1].path, REVISION);
    assert_eq!(captures[2].path, paths_info_at(HEAD_1));
    assert!(batches(&captures).is_empty());
    assert!(commits(&captures).is_empty());
    assert_eq!(hub.store_hits(), 0);

    // Replaced since preupload answered.
    let other = sha256_hex(b"someone else's tensor");
    hub.script_hub(vec![
        already_there(),
        head(HEAD_1),
        lfs_entry_at(HEAD_1, FILE_PATH, &other, 21),
        basic(),
        commit_route(COMMIT_OID),
        committed_lfs_entry_at(COMMIT_OID, FILE_PATH, &oid, 10),
    ]);
    hub.script_store(vec![Route::new("PUT", "/lfs/basic", status_response(200))]);
    let info = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap()
        .info;
    assert_eq!(info.etag.as_deref(), Some(oid.as_str()));
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));
    let captures = hub.hub_captures();
    assert_eq!(batches(&captures).len(), 1, "{captures:?}");
    assert_eq!(hub.store_hits(), 1);
    let commits = commits(&captures);
    assert_eq!(commits.len(), 1, "{captures:?}");
    assert_lfs_commit(commits[0], &oid, 10, None);
}

/// A `412` on `parentCommit` re-arms the commit alone: the head is re-read,
/// the precondition judged there again, and the `lfsFile` commit sent again
/// naming the new head, while the batch and the upload happened once.
#[tokio::test]
async fn a_stale_parent_commit_recommits_the_lfs_file_without_a_second_upload() {
    let current = sha256_hex(b"older tensor bytes");
    let oid = sha256_hex(TEN);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        moving_head(&[HEAD_1, HEAD_2]),
        lfs_entry_at(HEAD_1, FILE_PATH, &current, 18),
        lfs_entry_at(HEAD_2, FILE_PATH, &current, 18),
        batch_route(upload_object(
            &oid,
            10,
            basic_action(&hub.store_url("/lfs/basic")),
            None,
        )),
        Route::sequence(
            "POST",
            COMMIT,
            vec![
                status_response(412),
                json_response(200, &committed(COMMIT_OID)),
            ],
        ),
        committed_lfs_entry_at(COMMIT_OID, FILE_PATH, &oid, 10),
    ]);
    hub.script_store(vec![Route::new("PUT", "/lfs/basic", status_response(200))]);

    let info = write(&layer, FILE_PATH, bytes(TEN), match_etag(&current))
        .await
        .unwrap()
        .info;
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));
    assert_eq!(info.etag.as_deref(), Some(oid.as_str()));

    let captures = hub.hub_captures();
    assert_eq!(
        requests(&captures, "GET", REVISION).len(),
        2,
        "the head is re-read after the 412"
    );
    assert_eq!(requests(&captures, "POST", &paths_info_at(HEAD_2)).len(), 1);
    assert_eq!(batches(&captures).len(), 1, "one batch: {captures:?}");
    assert_eq!(hub.store_hits(), 1, "one upload");
    let commits = commits(&captures);
    assert_eq!(commits.len(), 2);
    assert_lfs_commit(commits[0], &oid, 10, Some(HEAD_1));
    assert_lfs_commit(commits[1], &oid, 10, Some(HEAD_2));
}

/// Once an LFS commit has landed, a read-back the Hub refuses cannot fail
/// the write: the result is built from what the plugin knows of the object
/// it committed, the sha256 as a strong etag and as the sha256 checksum,
/// the size, the commit as the version, with no versioned address and no
/// system metadata, since the pointer blob's id is the Hub's to report. The
/// commit is never replayed.
#[tokio::test]
async fn a_failed_read_back_after_an_lfs_commit_reports_the_sha256_as_etag_and_checksum() {
    let oid = sha256_hex(TEN);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        batch_route(upload_object(
            &oid,
            10,
            basic_action(&hub.store_url("/lfs/basic")),
            None,
        )),
        commit_route(COMMIT_OID),
        route_status("POST", &paths_info_at(COMMIT_OID), 503),
    ]);
    hub.script_store(vec![Route::new("PUT", "/lfs/basic", status_response(200))]);

    let info = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap()
        .info;
    assert_eq!(info.address, repo_address(FILE_PATH));
    assert_eq!(info.kind, ObjectKind::File);
    assert_eq!(info.etag.as_deref(), Some(oid.as_str()));
    assert_eq!(info.etag_strength, EtagStrength::Strong);
    assert_eq!(info.size, Some(10));
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));
    assert_eq!(info.versioned_address, None);
    assert_eq!(
        info.checksums
            .get(&ChecksumAlgorithm::sha256())
            .map(|sha256| sha256.to_vec()),
        Some(sha256_bytes(&oid))
    );
    assert_eq!(
        info.system_metadata, None,
        "the pointer blob's id is not invented"
    );
    assert_eq!(info.mtime, None, "the commit's date is the Hub's to report");

    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "{captures:?}");
    assert_eq!(
        captures.len(),
        4,
        "preupload, batch, commit, one read-back: {captures:?}"
    );
}

// === Refusals before any byte leaves ===

/// A guarded LFS write judges its precondition at the branch head before
/// any batch and any `PUT`: `Fail` on a present path is `AlreadyExists`,
/// and a `MatchEtag` that misses is `PreconditionFailed` carrying the
/// entry's sha256, each after `preupload`, the head read and one
/// `paths-info`, with no batch, no `PUT` and no commit. The precondition is
/// judged before the digest pass too: a local file truncated while
/// `preupload` is held is refused as `AlreadyExists`, not `ObjectModified`,
/// which a digest pass that ran first would have answered on finding the
/// shorter file.
#[tokio::test]
async fn write_with_if_dest_fail_checks_the_destination_before_uploading_lfs_bytes() {
    let current = sha256_hex(b"older tensor bytes");
    let oid = sha256_hex(TEN);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    for (what, options, code, current_etag) in [
        ("Fail", fail_if_exists(), ErrorCode::AlreadyExists, None),
        (
            "MatchEtag",
            match_etag("stale-etag"),
            ErrorCode::PreconditionFailed,
            Some(current.clone()),
        ),
    ] {
        hub.script_hub(vec![
            lfs_preupload(FILE_PATH),
            head(HEAD_1),
            lfs_entry_at(HEAD_1, FILE_PATH, &current, 18),
            batch_route(upload_object(
                &oid,
                10,
                basic_action(&hub.store_url("/lfs/basic")),
                None,
            )),
            commit_route(COMMIT_OID),
        ]);
        hub.script_store(vec![Route::new("PUT", "/lfs/basic", status_response(200))]);

        let err = write(&layer, FILE_PATH, bytes(TEN), options)
            .await
            .unwrap_err();
        assert_eq!(err.code(), code, "{what}: {err:?}");
        if let Some(new_etag) = current_etag {
            assert_eq!(
                err.context(),
                Some(&ErrorContext::Identity {
                    new_etag: Some(new_etag),
                }),
                "{what}: the refusal carries the entry's sha256"
            );
        }
        let captures = hub.hub_captures();
        assert_eq!(
            captures.len(),
            3,
            "{what}: preupload, head, paths-info: {captures:?}"
        );
        assert_eq!(captures[1].path, REVISION, "{what}");
        assert_eq!(captures[2].path, paths_info_at(HEAD_1), "{what}");
        assert!(batches(&captures).is_empty(), "{what}");
        assert!(commits(&captures).is_empty(), "{what}");
        assert_eq!(hub.store_hits(), 0, "{what}: no byte leaves");
    }

    // A local file, truncated while `preupload` is held, before either pass
    // can have read it: a digest pass run first would find 900 bytes and
    // answer `ObjectModified`; the precondition is judged first and answers
    // `AlreadyExists`.
    let content = patterned(1000);
    let scratch = Scratch::new("lfs-guarded-local-file");
    let file = scratch.file("guarded.bin", &content);
    let gate = ResponseGate::new();
    hub.script_hub(vec![
        Route::held(
            "POST",
            PREUPLOAD,
            json_response(200, &preupload_answer(FILE_PATH, "lfs", false, None)),
            &gate,
        ),
        head(HEAD_1),
        lfs_entry_at(HEAD_1, FILE_PATH, &current, 18),
        batch_route(upload_object(
            &sha256_hex(&content),
            1000,
            basic_action(&hub.store_url("/lfs/basic")),
            None,
        )),
        commit_route(COMMIT_OID),
    ]);
    hub.script_store(vec![Route::new("PUT", "/lfs/basic", status_response(200))]);
    let in_flight = spawn_write_with(&layer, Body::LocalFile(file.clone()), fail_if_exists());
    wait_for(&gate).await;
    std::fs::write(&file, &content[..900]).expect("the file is truncated");
    gate.release();
    let err = in_flight.await.unwrap().unwrap_err();
    assert_eq!(
        err.code(),
        ErrorCode::AlreadyExists,
        "the precondition, not the digest pass, refuses the write: {err:?}"
    );
    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        3,
        "preupload, head, paths-info: {captures:?}"
    );
    assert!(batches(&captures).is_empty());
    assert!(commits(&captures).is_empty());
    assert_eq!(hub.store_hits(), 0, "no byte leaves");
}

/// Every target a batch answer names is admitted before any request to any
/// of them, by the rule `read` applies to a redirect: cleartext to a host
/// that is not loopback, a `file` URL, a part URL of either kind beside
/// parts that name the store, and a verify URL of either kind are each
/// `PermissionDenied` naming only the scheme, with no `PUT`, no completion
/// and no commit.
#[tokio::test]
async fn an_upload_target_the_scheme_rule_refuses_is_permission_denied_before_any_put() {
    let oid = sha256_hex(TEN);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    let complete = hub.hub_url(COMPLETE);
    let mut parts = part_urls(&hub, 3);
    parts[1] = "http://169.254.169.254/lfs/part/2".into();
    for (what, upload, verify) in [
        (
            "a cleartext non-loopback upload target",
            basic_action("http://169.254.169.254/latest/meta-data"),
            None,
        ),
        (
            "a file upload target",
            basic_action("file:///tmp/lfs/object"),
            None,
        ),
        (
            "a cleartext non-loopback part beside store parts",
            multipart_action(&complete, 4, &parts),
            None,
        ),
        (
            "a file verify target",
            basic_action(&hub.store_url("/lfs/basic")),
            Some("file:///tmp/lfs/verify"),
        ),
    ] {
        hub.script_hub(vec![
            lfs_preupload(FILE_PATH),
            batch_route(upload_object(&oid, 10, upload, verify)),
            route_json("POST", COMPLETE, 200, &json!({})),
            commit_route(COMMIT_OID),
        ]);
        hub.script_store(vec![parts_route("/lfs/", &["\"e\""])]);

        let err = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::PermissionDenied, "{what}: {err:?}");
        assert!(
            !err.message().contains("169.254") && !err.message().contains("/tmp/"),
            "{what}: the refusal names the scheme, not the target: {}",
            err.message()
        );
        assert_eq!(hub.store_hits(), 0, "{what}: no byte reaches any target");
        let captures = hub.hub_captures();
        assert_eq!(
            captures.len(),
            2,
            "{what}: preupload and batch only: {captures:?}"
        );
        assert!(commits(&captures).is_empty(), "{what}");
    }
}

/// A target carrying credentials in its userinfo is refused before any
/// request to it, whatever its origin: the transport would compose a Basic
/// `Authorization` from them, and no off-origin request carries one of any
/// kind. The refusal is `Internal`, names neither the credentials nor the
/// target, and sends no `PUT` and no commit.
#[tokio::test]
async fn an_upload_target_carrying_credentials_is_internal_before_any_put() {
    let oid = sha256_hex(TEN);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    let with_userinfo =
        |url: String, userinfo: &str| url.replacen("http://", &format!("http://{userinfo}@"), 1);
    let cases: [(&str, serde_json::Value, Option<String>); 3] = [
        (
            "a user and password on the upload target",
            basic_action(&with_userinfo(hub.store_url("/lfs/basic"), "user:secret")),
            None,
        ),
        (
            "a user alone on the upload target",
            basic_action(&with_userinfo(hub.store_url("/lfs/basic"), "user")),
            None,
        ),
        (
            "credentials on a same-origin verify target",
            basic_action(&hub.store_url("/lfs/basic")),
            Some(with_userinfo(hub.hub_url(VERIFY), "user:secret")),
        ),
    ];
    for (what, upload, verify) in cases {
        hub.script_hub(vec![
            lfs_preupload(FILE_PATH),
            batch_route(upload_object(&oid, 10, upload, verify.as_deref())),
            route_json("POST", VERIFY, 200, &json!({})),
            commit_route(COMMIT_OID),
        ]);
        hub.script_store(vec![Route::new("PUT", "/lfs/basic", status_response(200))]);

        let err = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal, "{what}: {err:?}");
        assert_eq!(
            err.message(),
            "Hugging Face LFS batch answered an upload target carrying credentials",
            "{what}"
        );
        assert_eq!(hub.store_hits(), 0, "{what}: no byte reaches any target");
        let captures = hub.hub_captures();
        assert_eq!(
            captures.len(),
            2,
            "{what}: preupload and batch only: {captures:?}"
        );
        assert!(commits(&captures).is_empty(), "{what}");
    }
}

/// A multipart plan is followed only whole: too few parts for the size, a
/// gap in the numbering, a zero `chunk_size`, and, under the zero-padded
/// keys the Hub sends, one part spelled twice, a gap and a zero part are
/// each `Internal` before any `PUT`, with no completion and no commit.
#[tokio::test]
async fn a_multipart_plan_this_plugin_cannot_follow_is_internal_before_any_put() {
    let oid = sha256_hex(TEN);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    let complete = hub.hub_url(COMPLETE);
    let parts = part_urls(&hub, 3);
    let plans: [(&str, Vec<(&str, &str)>); 6] = [
        (
            "too few parts",
            vec![
                ("chunk_size", "4"),
                ("1", parts[0].as_str()),
                ("2", parts[1].as_str()),
            ],
        ),
        (
            "a gap",
            vec![
                ("chunk_size", "4"),
                ("1", parts[0].as_str()),
                ("3", parts[2].as_str()),
            ],
        ),
        (
            "a zero chunk size",
            vec![("chunk_size", "0"), ("1", parts[0].as_str())],
        ),
        (
            "one part spelled twice",
            vec![
                ("chunk_size", "4"),
                ("00001", parts[0].as_str()),
                ("1", parts[1].as_str()),
                ("00003", parts[2].as_str()),
            ],
        ),
        (
            "a padded gap",
            vec![
                ("chunk_size", "4"),
                ("00001", parts[0].as_str()),
                ("00003", parts[2].as_str()),
            ],
        ),
        (
            "a zero part",
            vec![
                ("chunk_size", "4"),
                ("00000", parts[0].as_str()),
                ("00001", parts[1].as_str()),
                ("00002", parts[2].as_str()),
            ],
        ),
    ];
    for (what, entries) in plans {
        hub.script_hub(vec![
            lfs_preupload(FILE_PATH),
            batch_route(upload_object(
                &oid,
                10,
                action_with_header(&complete, &entries),
                None,
            )),
            route_json("POST", COMPLETE, 200, &json!({})),
            commit_route(COMMIT_OID),
        ]);
        hub.script_store(vec![parts_route("/lfs/part", &["\"e\""])]);

        let err = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal, "{what}: {err:?}");
        assert_eq!(
            err.message(),
            "Hugging Face LFS batch answered a multipart plan this plugin cannot follow",
            "{what}"
        );
        assert_eq!(hub.store_hits(), 0, "{what}: no PUT");
        let captures = hub.hub_captures();
        assert_eq!(
            captures.len(),
            2,
            "{what}: preupload and batch only: {captures:?}"
        );
        assert!(commits(&captures).is_empty(), "{what}");
    }
}

/// A batch answer whose object carries an `error` is the store refusing the
/// object: `InvalidArgument` naming the error's code and never its message,
/// with no `PUT` and no commit.
#[tokio::test]
async fn a_batch_object_error_is_invalid_argument_without_the_stores_words() {
    let oid = sha256_hex(TEN);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        batch_route(json!({
            "oid": oid, "size": 10, "error": { "code": 422, "message": "SECRET TEXT" }
        })),
        commit_route(COMMIT_OID),
    ]);
    hub.script_store(Vec::new());

    let err = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument, "{err:?}");
    assert!(err.message().contains("422"), "{}", err.message());
    assert!(
        !err.message().contains("SECRET"),
        "the store's words are not echoed: {}",
        err.message()
    );
    assert_eq!(hub.store_hits(), 0);
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 2, "preupload and batch: {captures:?}");
    assert!(commits(&captures).is_empty());
}

/// A batch answer that names no object for the upload, one for another
/// sha256 or no objects at all, is not read as permission: the write is
/// `Internal` with no `PUT` and no commit.
#[tokio::test]
async fn a_batch_answer_naming_no_object_for_the_upload_is_internal_before_any_put() {
    let oid = sha256_hex(TEN);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    let answers = [
        (
            "an object with another oid",
            batch_answer(
                "basic",
                upload_object(
                    &sha256_hex(b"other"),
                    10,
                    basic_action(&hub.store_url("/lfs/basic")),
                    None,
                ),
            ),
        ),
        ("no objects", json!({ "transfer": "basic", "objects": [] })),
    ];
    for (what, answer) in answers {
        hub.script_hub(vec![
            lfs_preupload(FILE_PATH),
            route_json("POST", BATCH, 200, &answer),
            commit_route(COMMIT_OID),
        ]);
        hub.script_store(vec![Route::new("PUT", "/lfs/basic", status_response(200))]);

        let err = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal, "{what}: {err:?}");
        assert_eq!(hub.store_hits(), 0, "{what}: no PUT");
        let captures = hub.hub_captures();
        assert_eq!(
            captures.len(),
            2,
            "{what}: preupload and batch only: {captures:?}"
        );
        assert_batch(&captures[1], &oid, 10);
        assert!(commits(&captures).is_empty(), "{what}");
    }
}

// === Failures on the upload side ===

/// A failure anywhere on the upload side ends the write by the Hub status
/// table and sends no commit: a `500` on the second part is `Transient`
/// with the third part never sent and no completion; a `403` completion is
/// `PermissionDenied` with no verify; a `503` verify is
/// `ResourceExhausted`. No message echoes the answering body.
#[tokio::test]
async fn a_failed_part_completion_or_verify_is_mapped_without_a_commit() {
    let oid = sha256_hex(TEN);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    let complete = hub.hub_url(COMPLETE);
    let parts = part_urls(&hub, 3);
    let refusal = |status: u16| json_response(status, &json!({ "error": "secret-text" }));

    // A failed part.
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        batch_route(upload_object(
            &oid,
            10,
            multipart_action(&complete, 4, &parts),
            None,
        )),
        route_json("POST", COMPLETE, 200, &json!({})),
        commit_route(COMMIT_OID),
    ]);
    hub.script_store(vec![Route::sequence(
        "PUT",
        "/lfs/part",
        vec![part_answer("\"e1\""), refusal(500)],
    )]);
    let err = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Transient, "{err:?}");
    assert!(
        err.message().contains("500") && !err.message().contains("secret-text"),
        "{}",
        err.message()
    );
    assert_eq!(hub.store_hits(), 2, "the third part is never sent");
    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        2,
        "preupload and batch; no completion, no commit: {captures:?}"
    );

    // A refused completion.
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        batch_route(upload_object(
            &oid,
            10,
            multipart_action(&complete, 4, &parts),
            Some(&hub.hub_url(VERIFY)),
        )),
        Route::new("POST", COMPLETE, refusal(403)),
        route_json("POST", VERIFY, 200, &json!({})),
        commit_route(COMMIT_OID),
    ]);
    hub.script_store(vec![parts_route(
        "/lfs/part",
        &["\"e1\"", "\"e2\"", "\"e3\""],
    )]);
    let err = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::PermissionDenied, "{err:?}");
    assert!(
        err.message().contains("403") && !err.message().contains("secret-text"),
        "{}",
        err.message()
    );
    assert_eq!(hub.store_hits(), 3);
    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        3,
        "preupload, batch, completion; no verify, no commit: {captures:?}"
    );
    assert_eq!(request_path(&captures[2]), COMPLETE);

    // A refused verify.
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        batch_route(upload_object(
            &oid,
            10,
            basic_action(&hub.store_url("/lfs/basic")),
            Some(&hub.hub_url(VERIFY)),
        )),
        Route::new("POST", VERIFY, refusal(503)),
        commit_route(COMMIT_OID),
    ]);
    hub.script_store(vec![Route::new("PUT", "/lfs/basic", status_response(200))]);
    let err = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ResourceExhausted, "{err:?}");
    assert!(
        err.message().contains("503") && !err.message().contains("secret-text"),
        "{}",
        err.message()
    );
    assert_eq!(hub.store_hits(), 1);
    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        3,
        "preupload, batch, verify; no commit: {captures:?}"
    );
    assert_eq!(captures[2].path, VERIFY);
}

/// A refusal from the off-origin store is judged by its status alone: its
/// headers carry no Hub meaning, so a `401` with an `x-error-code` of
/// `GatedRepo` is `PermissionDenied` naming the status, with no auth
/// context to drive a re-authentication for a bearer the store was never
/// sent, and no gated hint. Nothing is committed.
#[tokio::test]
async fn a_store_refusal_is_judged_by_status_alone_and_never_asks_for_auth() {
    let oid = sha256_hex(TEN);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        batch_route(upload_object(
            &oid,
            10,
            basic_action(&hub.store_url("/lfs/basic")),
            None,
        )),
        commit_route(COMMIT_OID),
    ]);
    hub.script_store(vec![Route::new(
        "PUT",
        "/lfs/basic",
        with_header(status_response(401), "x-error-code", "GatedRepo"),
    )]);

    let err = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::PermissionDenied, "{err:?}");
    assert_eq!(
        err.message(),
        "Hugging Face upload target refused the request (HTTP 401)"
    );
    assert!(
        !matches!(err.context(), Some(ErrorContext::Auth { .. })),
        "a store's 401 is not a call to re-authenticate: {:?}",
        err.context()
    );
    assert_eq!(hub.store_hits(), 1);
    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        2,
        "preupload and batch; no commit: {captures:?}"
    );
}

/// A multipart part answered without an `ETag` cannot be completed: the
/// write is `Internal` at that part, the remaining parts and the completion
/// are never sent, and nothing is committed.
#[tokio::test]
async fn a_part_answered_without_an_etag_is_internal_without_a_commit() {
    let oid = sha256_hex(TEN);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    let complete = hub.hub_url(COMPLETE);
    let parts = part_urls(&hub, 3);
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        batch_route(upload_object(
            &oid,
            10,
            multipart_action(&complete, 4, &parts),
            None,
        )),
        route_json("POST", COMPLETE, 200, &json!({})),
        commit_route(COMMIT_OID),
    ]);
    hub.script_store(vec![Route::new("PUT", "/lfs/part", status_response(200))]);

    let err = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Internal, "{err:?}");
    assert!(err.message().contains("ETag"), "{}", err.message());
    assert_eq!(hub.store_hits(), 1, "the write stops at the first part");
    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        2,
        "preupload and batch; no completion, no commit: {captures:?}"
    );
}

/// A redirect is never followed on the write side. From the batch endpoint
/// it is the status table's `NotFound` (a moved repository) with no `PUT`;
/// from an upload target it is `Internal`, since the bytes would go where
/// no batch answer pointed. Neither commits.
#[tokio::test]
async fn a_redirect_from_the_batch_or_an_upload_target_is_refused_without_a_commit() {
    let oid = sha256_hex(TEN);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;

    // From the batch endpoint.
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        route_redirect("POST", BATCH, &hub.store_url("/elsewhere/batch"), &[]),
        commit_route(COMMIT_OID),
    ]);
    hub.script_store(Vec::new());
    let err = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::NotFound, "{err:?}");
    assert!(err.message().contains("redirect"), "{}", err.message());
    assert_eq!(hub.store_hits(), 0, "the redirect is not followed");
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 2, "preupload and batch: {captures:?}");
    assert!(commits(&captures).is_empty());

    // From the upload target.
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        batch_route(upload_object(
            &oid,
            10,
            basic_action(&hub.store_url("/lfs/basic")),
            None,
        )),
        commit_route(COMMIT_OID),
    ]);
    hub.script_store(vec![route_redirect(
        "PUT",
        "/lfs/basic",
        &hub.store_url("/elsewhere/object"),
        &[],
    )]);
    let err = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Internal, "{err:?}");
    assert!(err.message().contains("redirect"), "{}", err.message());
    let store = hub.store_captures();
    assert_eq!(
        store.len(),
        1,
        "the PUT, and nothing at the target it named"
    );
    assert_eq!(request_path(&store[0]), "/lfs/basic");
    assert!(commits(&hub.hub_captures()).is_empty());
}

/// An upload answer the plugin cannot read is the plain transport error it
/// looks like: the batch and the uploads are idempotent on the sha256, so a
/// lost `PUT` answer is `Transient`, and nothing is committed.
#[tokio::test]
async fn a_lost_upload_answer_is_transient_without_a_commit() {
    let oid = sha256_hex(TEN);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        batch_route(upload_object(
            &oid,
            10,
            basic_action(&hub.store_url("/lfs/basic")),
            None,
        )),
        commit_route(COMMIT_OID),
    ]);
    // A status line no HTTP client reads as an answer.
    hub.script_store(vec![Route::new(
        "PUT",
        "/lfs/basic",
        ScriptedResponse {
            status: 1000,
            headers: Vec::new(),
            body: Vec::new(),
        },
    )]);

    let err = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Transient, "{err:?}");
    assert_eq!(hub.store_hits(), 1, "the PUT reached the store in full");
    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        2,
        "preupload and batch; no commit: {captures:?}"
    );
}

/// A store may answer a part before it has read the whole body: a presigned
/// URL that expired on a late part, a throttle, a size limit. Such an answer
/// is the store's verdict on the request and maps by status like any other
/// (`403` is `PermissionDenied`, `503` is `ResourceExhausted`), for a local
/// file as for the caller's bytes, and none of them commits. A local file's
/// parts are counted as they leave, so a success that arrives before one
/// has left in full is `Internal`: the store cannot have judged bytes it
/// never read. The caller's bytes leave as one buffer the plugin cannot
/// watch, so their early success is a success, and the write commits.
#[tokio::test]
async fn a_store_that_answers_before_the_part_has_left_is_judged_by_its_status() {
    let content = patterned(32 * MIB);
    let oid = sha256_hex(&content);
    let size = content.len() as u64;
    let scratch = Scratch::new("lfs-early-answer");
    let file = scratch.file("model.safetensors", &content);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    for (status, code, body) in [
        (
            403,
            Some(ErrorCode::PermissionDenied),
            Body::LocalFile(file.clone()),
        ),
        (
            503,
            Some(ErrorCode::ResourceExhausted),
            Body::LocalFile(file.clone()),
        ),
        (
            403,
            Some(ErrorCode::PermissionDenied),
            Body::Bytes(content.clone()),
        ),
        (
            200,
            Some(ErrorCode::Internal),
            Body::LocalFile(file.clone()),
        ),
        (200, None, Body::Bytes(content.clone())),
    ] {
        hub.script_hub(vec![
            lfs_preupload(FILE_PATH),
            batch_route(upload_object(
                &oid,
                size,
                basic_action(&hub.store_url("/lfs/basic")),
                None,
            )),
            commit_route(COMMIT_OID),
            committed_lfs_entry_at(COMMIT_OID, FILE_PATH, &oid, size),
        ]);
        let drain = ResponseGate::new();
        hub.script_store(vec![Route::answering_before_body_with_drain_gate(
            "PUT",
            "/lfs/basic",
            status_response(status),
            &drain,
        )]);

        let outcome = write(&layer, FILE_PATH, body, WriteOptions::default()).await;
        // The response is complete while the unread upload remains blocked.
        // Only drain it after the client has classified that response.
        drain.release();
        assert_eq!(hub.store_hits(), 1, "status {status}");
        let captures = hub.hub_captures();
        match code {
            Some(code) => {
                let err = outcome.unwrap_err();
                assert_eq!(err.code(), code, "status {status}: {err:?}");
                if status == 200 {
                    assert_eq!(
                        err.message(),
                        "Hugging Face upload target answered before the part left in full"
                    );
                }
                assert_eq!(
                    captures.len(),
                    2,
                    "status {status}: preupload and batch; no commit: {captures:?}"
                );
            }
            None => {
                let info = outcome.unwrap().info;
                assert_eq!(info.etag.as_deref(), Some(oid.as_str()));
                assert_eq!(commits(&captures).len(), 1, "{captures:?}");
            }
        }
    }
}

/// The upload pass reads the local file part by part and holds every part
/// to the file `preupload` classified. A file that shrinks under a later
/// part is `ObjectModified`, and one that can no longer be read (replaced by
/// a directory) is the local file's error, never the transport's; in both
/// cases the completion and the commit are never sent.
#[tokio::test]
async fn a_local_file_that_shrinks_or_becomes_unreadable_between_parts_is_the_files_fault() {
    fn shrink(file: &std::path::Path) {
        std::fs::OpenOptions::new()
            .write(true)
            .open(file)
            .unwrap()
            .set_len(1500)
            .unwrap();
    }
    fn replace_with_directory(file: &std::path::Path) {
        std::fs::remove_file(file).unwrap();
        std::fs::create_dir(file).unwrap();
    }
    let content = patterned(3000);
    let oid = sha256_hex(&content);
    let scratch = Scratch::new("lfs-parts-fault");
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    let complete = hub.hub_url(COMPLETE);
    let parts = part_urls(&hub, 3);
    for (what, change, code, message) in [
        (
            "shrunk",
            shrink as fn(&std::path::Path),
            ErrorCode::ObjectModified,
            "the local file changed while it was being uploaded",
        ),
        (
            "unreadable",
            replace_with_directory as fn(&std::path::Path),
            ErrorCode::InvalidArgument,
            "the local file for the write cannot be read",
        ),
    ] {
        let file = scratch.file(&format!("{what}.bin"), &content);
        let gate = ResponseGate::new();
        hub.script_hub(vec![
            lfs_preupload(FILE_PATH),
            batch_route(upload_object(
                &oid,
                3000,
                multipart_action(&complete, 1000, &parts),
                None,
            )),
            route_json("POST", COMPLETE, 200, &json!({})),
            commit_route(COMMIT_OID),
        ]);
        hub.script_store(vec![
            Route::held(
                "PUT",
                "/lfs/part?partNumber=1",
                part_answer("\"p1\""),
                &gate,
            ),
            parts_route("/lfs/part", &["\"p2\"", "\"p3\""]),
        ]);
        let in_flight = spawn_write(&layer, Body::LocalFile(file.clone()));
        wait_for(&gate).await;
        change(&file);
        gate.release();
        let err = in_flight.await.unwrap().unwrap_err();
        assert_eq!(err.code(), code, "{what}: {err:?}");
        assert!(
            err.message().starts_with(message),
            "{what}: {}",
            err.message()
        );
        let captures = hub.hub_captures();
        assert_eq!(
            captures.len(),
            2,
            "{what}: preupload and batch; no completion, no commit: {captures:?}"
        );
        assert!(commits(&captures).is_empty(), "{what}");
    }
}

// === The two passes over a local file ===

/// A local file is read twice, and the upload pass holds it to the digest
/// pass. Held at the batch, a file rewritten with other bytes of the same
/// length is `ObjectModified` once the last part has left, whatever the
/// store answered; one truncated is `ObjectModified` before any byte
/// leaves; and one that shrinks before the digest pass, held at
/// `preupload`, is `ObjectModified` before any batch. None of them commits.
#[tokio::test]
async fn a_local_file_that_changes_between_the_passes_is_object_modified_without_a_commit() {
    let content = patterned(1000);
    let oid = sha256_hex(&content);
    let scratch = Scratch::new("lfs-changing-file");
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    let basic = || {
        json_response(
            200,
            &batch_answer(
                "basic",
                upload_object(&oid, 1000, basic_action(&hub.store_url("/lfs/basic")), None),
            ),
        )
    };
    let store_accepts = || vec![Route::new("PUT", "/lfs/basic", status_response(200))];

    // Rewritten with other bytes of the same length while the batch is held.
    let file = scratch.file("rewritten.bin", &content);
    let gate = ResponseGate::new();
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        Route::held("POST", BATCH, basic(), &gate),
        commit_route(COMMIT_OID),
        committed_lfs_entry_at(COMMIT_OID, FILE_PATH, &oid, 1000),
    ]);
    hub.script_store(store_accepts());
    let in_flight = spawn_write(&layer, Body::LocalFile(file.clone()));
    wait_for(&gate).await;
    let changed: Vec<u8> = content.iter().map(|byte| byte.wrapping_add(1)).collect();
    std::fs::write(&file, &changed).expect("the file is rewritten");
    gate.release();
    let err = in_flight.await.unwrap().unwrap_err();
    assert_eq!(err.code(), ErrorCode::ObjectModified, "{err:?}");
    assert_eq!(
        err.message(),
        "the local file changed while it was being uploaded"
    );
    assert_eq!(
        hub.store_hits(),
        1,
        "the changed bytes left and were answered; the file is still the cause"
    );
    assert!(commits(&hub.hub_captures()).is_empty());

    // Truncated while the batch is held.
    let file = scratch.file("truncated.bin", &content);
    let gate = ResponseGate::new();
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        Route::held("POST", BATCH, basic(), &gate),
        commit_route(COMMIT_OID),
    ]);
    hub.script_store(store_accepts());
    let in_flight = spawn_write(&layer, Body::LocalFile(file.clone()));
    wait_for(&gate).await;
    std::fs::write(&file, &content[..900]).expect("the file is truncated");
    gate.release();
    let err = in_flight.await.unwrap().unwrap_err();
    assert_eq!(err.code(), ErrorCode::ObjectModified, "{err:?}");
    assert_eq!(
        err.message(),
        "the local file changed while it was being written"
    );
    assert_eq!(hub.store_hits(), 0, "no byte leaves");
    assert!(commits(&hub.hub_captures()).is_empty());

    // Shrunk while preupload is held: the digest pass finds fewer bytes.
    let file = scratch.file("shrunk.bin", &content);
    let gate = ResponseGate::new();
    hub.script_hub(vec![
        Route::held(
            "POST",
            PREUPLOAD,
            json_response(200, &preupload_answer(FILE_PATH, "lfs", false, None)),
            &gate,
        ),
        Route::new("POST", BATCH, basic()),
        commit_route(COMMIT_OID),
    ]);
    hub.script_store(store_accepts());
    let in_flight = spawn_write(&layer, Body::LocalFile(file.clone()));
    wait_for(&gate).await;
    std::fs::write(&file, &content[..900]).expect("the file is truncated");
    gate.release();
    let err = in_flight.await.unwrap().unwrap_err();
    assert_eq!(err.code(), ErrorCode::ObjectModified, "{err:?}");
    assert_eq!(
        err.message(),
        "the local file changed while it was being written"
    );
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 1, "only the preupload: {captures:?}");
    assert!(batches(&captures).is_empty());
    assert_eq!(hub.store_hits(), 0);
}

// === An inline commit the Hub refuses as binary content ===

/// The fixed words of the Hub's refusal of a commit whose inline `file`
/// line carries content it judges binary; the offending path follows them.
const BINARY_REFUSAL: &str = "Your push was rejected because it contains binary files. Please \
     use https://huggingface.co/docs/hub/xet to store binary files. See also: \
     https://huggingface.co/docs/hub/xet/using-xet-storage#git";
/// The plugin's own sentence for a `400` it does not recognise.
const MALFORMED: &str = "Hugging Face rejected the request as malformed (HTTP 400)";
/// The git blob id of the regular file a guarded test finds at the path.
const CURRENT_BLOB: &str = "5555555555555555555555555555555555555555";

/// A file whose first 512 bytes are text and whose remaining 100,001 are
/// not. The tests that write it script `preupload` classing it `regular`
/// and the commit refusing its inline `file` line as binary content, the
/// answers the Hub was observed to give a 154,112-byte file of that shape.
fn text_then_binary() -> Vec<u8> {
    let mut content: Vec<u8> = b"this file starts as plain text for its first 512 bytes.\n"
        .iter()
        .copied()
        .cycle()
        .take(512)
        .collect();
    content.extend(patterned(100_001));
    content
}

/// A `400` commit answer as the Hub spells one: a JSON body whose only key
/// is `error`, the same text with its whitespace collapsed in
/// `x-error-message`, and no `x-error-code`.
fn commit_refusal(header_text: &str, error_text: &str) -> ScriptedResponse {
    ScriptedResponse {
        status: 400,
        headers: vec![
            (
                "content-type".into(),
                "application/json; charset=utf-8".into(),
            ),
            ("x-error-message".into(), header_text.into()),
        ],
        body: serde_json::to_vec(&json!({ "error": error_text })).expect("JSON serializes"),
    }
}

/// The Hub's refusal of a commit whose `file` line at `path` it judges
/// binary, on `main`.
fn binary_refusal(path: &str) -> ScriptedResponse {
    commit_refusal(
        &format!("{BINARY_REFUSAL} Offending files: - {path} (ref: refs/heads/main)"),
        &format!("{BINARY_REFUSAL}  Offending files:   - {path} (ref: refs/heads/main)"),
    )
}

/// `POST commit/main` whose answers walk through `answers`, one per commit.
fn commit_sequence(answers: Vec<ScriptedResponse>) -> Route {
    Route::sequence("POST", COMMIT, answers)
}

/// `POST preupload/main` classing `path` as a regular blob.
fn regular_preupload(path: &str) -> Route {
    route_json(
        "POST",
        PREUPLOAD,
        200,
        &preupload_answer(path, "regular", false, None),
    )
}

/// `POST paths-info/{revision}` answering `path` as a regular file whose
/// blob id is `oid`.
fn regular_entry_at(revision: &str, path: &str, oid: &str, size: u64) -> Route {
    route_json(
        "POST",
        &paths_info_at(revision),
        200,
        &json!([{ "type": "file", "path": path, "oid": oid, "size": size }]),
    )
}

/// `POST paths-info/{revision}` answering an empty array: the path is absent.
fn absent_at(revision: &str) -> Route {
    route_json("POST", &paths_info_at(revision), 200, &json!([]))
}

/// The batch answering one whole-object `PUT` of `content` to the store.
fn basic_batch(hub: &MockHub, content: &[u8]) -> Route {
    batch_route(upload_object(
        &sha256_hex(content),
        content.len() as u64,
        basic_action(&hub.store_url("/lfs/basic")),
        None,
    ))
}

fn store_accepts() -> Vec<Route> {
    vec![Route::new("PUT", "/lfs/basic", status_response(200))]
}

/// The inline commit for [`FILE_PATH`]: one `header` line (naming `parent`
/// when the write was guarded) and one `file` line whose base64 decodes to
/// `content`.
fn assert_inline_commit(commit: &CapturedRequest, content: &[u8], parent: Option<&str>) {
    assert_eq!(commit.method, "POST");
    assert_eq!(commit.path, COMMIT);
    assert_eq!(commit.header("authorization"), Some(BEARER));
    let lines = ndjson_lines(commit);
    assert_eq!(lines.len(), 2, "a header line and one file line");
    let mut header = json!({ "summary": format!("Upload {FILE_PATH} with ovstorage") });
    if let Some(parent) = parent {
        header["parentCommit"] = json!(parent);
    }
    assert_eq!(lines[0], json!({ "key": "header", "value": header }));
    assert_eq!(lines[1]["key"], "file");
    assert_eq!(lines[1]["value"]["path"], FILE_PATH);
    assert_eq!(lines[1]["value"]["encoding"], "base64");
    let carried = base64::engine::general_purpose::STANDARD
        .decode(lines[1]["value"]["content"].as_str().expect("content"))
        .expect("standard base64");
    assert!(
        carried == content,
        "the file line carries {} bytes, not the {} written",
        carried.len(),
        content.len()
    );
}

/// The key of a commit's one operation line: `file` or `lfsFile`.
fn commit_line_key(commit: &CapturedRequest) -> String {
    ndjson_lines(commit)[1]["key"]
        .as_str()
        .expect("an operation line")
        .to_string()
}

/// A file `preupload` classes `regular` from its text sample is committed
/// inline, and the Hub refuses the commit as binary content: `400`, no
/// `x-error-code`, the fixed words opening `x-error-message` and the body's
/// `error`. The plugin answers once with the LFS path over the bytes it
/// holds: the batch, one `PUT` of the whole content to the store, the
/// verify a basic answer offers, then a second commit of one `lfsFile`
/// line, then the read-back. `preupload` is asked once, the first commit
/// carried the same bytes inline, and the result is the LFS entry: the
/// sha256 as its strong etag and checksum, the second commit as its
/// version and date.
#[tokio::test]
async fn an_inline_commit_refused_as_binary_is_uploaded_through_lfs_and_committed_as_an_lfs_file_line()
 {
    let content = text_then_binary();
    let oid = sha256_hex(&content);
    let size = content.len() as u64;
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        commit_sequence(vec![
            binary_refusal(FILE_PATH),
            json_response(200, &committed(COMMIT_OID)),
        ]),
        batch_route(upload_object(
            &oid,
            size,
            basic_action(&hub.store_url("/lfs/basic")),
            Some(&hub.hub_url(VERIFY)),
        )),
        Route::new(
            "POST",
            VERIFY,
            ScriptedResponse {
                status: 200,
                headers: vec![("content-type".into(), "text/plain".into())],
                body: b"OK".to_vec(),
            },
        ),
        committed_lfs_entry_at(COMMIT_OID, FILE_PATH, &oid, size),
    ]);
    hub.script_store(store_accepts());

    let info = write(&layer, FILE_PATH, bytes(&content), WriteOptions::default())
        .await
        .unwrap()
        .info;
    assert_eq!(info.address, repo_address(FILE_PATH));
    assert_eq!(info.kind, ObjectKind::File);
    assert_eq!(info.etag.as_deref(), Some(oid.as_str()));
    assert_eq!(info.etag_strength, EtagStrength::Strong);
    assert_eq!(info.size, Some(size));
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));
    assert_eq!(info.versioned_address, None);
    assert_eq!(info.mtime, Some(timestamp(COMMIT_DATE)));
    assert_eq!(
        info.checksums
            .get(&ChecksumAlgorithm::sha256())
            .map(|sha256| sha256.to_vec()),
        Some(sha256_bytes(&oid))
    );

    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        6,
        "preupload, inline commit, batch, verify, lfsFile commit, paths-info: {:?}",
        captures
            .iter()
            .map(|capture| capture.path.as_str())
            .collect::<Vec<_>>()
    );
    assert_eq!(captures[0].path, PREUPLOAD);
    assert_eq!(
        json_body(&captures[0])["files"][0]["size"],
        json!(size),
        "the classification was asked for the real size"
    );
    assert_inline_commit(&captures[1], &content, None);
    assert_batch(&captures[2], &oid, size);
    assert_eq!(captures[3].path, VERIFY);
    assert_eq!(json_body(&captures[3]), json!({ "oid": oid, "size": size }));
    assert_lfs_commit(&captures[4], &oid, size, None);
    assert_eq!(captures[5].path, paths_info_at(COMMIT_OID));
    assert_eq!(
        json_body(&captures[5]),
        json!({ "paths": [FILE_PATH], "expand": true }),
        "the read-back asks for the entry's commit facts"
    );
    for capture in &captures {
        assert_eq!(
            capture.header("authorization"),
            Some(BEARER),
            "{} {}",
            capture.method,
            capture.path
        );
    }

    let store = hub.store_captures();
    assert_eq!(store.len(), 1, "one whole-object PUT");
    assert_eq!(request_path(&store[0]), "/lfs/basic");
    assert_store_put(&store[0], &content);
}

/// A local file's bytes are loaded for the inline commit, and the LFS path
/// that answers the refusal uploads those bytes, not a second read of the
/// file: the file is removed while the batch is held, after the inline
/// commit was refused, and the `PUT` still carries every byte the inline
/// commit carried. `preupload` is asked once and two commits are sent.
#[tokio::test]
async fn a_local_file_refused_as_binary_is_uploaded_from_the_bytes_the_inline_commit_carried() {
    let content = text_then_binary();
    let oid = sha256_hex(&content);
    let size = content.len() as u64;
    let scratch = Scratch::new("lfs-binary-refusal-local-file");
    let file = scratch.file("text-then-binary.dat", &content);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    let gate = ResponseGate::new();
    let batch = batch_answer(
        "basic",
        upload_object(&oid, size, basic_action(&hub.store_url("/lfs/basic")), None),
    );
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        commit_sequence(vec![
            binary_refusal(FILE_PATH),
            json_response(200, &committed(COMMIT_OID)),
        ]),
        Route::held("POST", BATCH, json_response(200, &batch), &gate),
        committed_lfs_entry_at(COMMIT_OID, FILE_PATH, &oid, size),
    ]);
    hub.script_store(store_accepts());

    let in_flight = spawn_write(&layer, Body::LocalFile(file.clone()));
    wait_for(&gate).await;
    std::fs::remove_file(&file).expect("the file is removed");
    gate.release();
    let info = in_flight
        .await
        .unwrap()
        .expect("the upload needs no second read of the file")
        .info;
    assert_eq!(info.etag.as_deref(), Some(oid.as_str()));
    assert_eq!(info.size, Some(size));
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));

    let captures = hub.hub_captures();
    assert_eq!(requests(&captures, "POST", PREUPLOAD).len(), 1);
    let commits = commits(&captures);
    assert_eq!(
        commits.len(),
        2,
        "the inline commit, then the lfsFile commit"
    );
    assert_inline_commit(commits[0], &content, None);
    assert_lfs_commit(commits[1], &oid, size, None);
    assert_eq!(batches(&captures).len(), 1);
    let store = hub.store_captures();
    assert_eq!(store.len(), 1, "one whole-object PUT");
    assert_store_put(&store[0], &content);
}

/// A guarded write's precondition is judged again before the LFS upload,
/// at the branch head as it stands after the refusal, and that head is the
/// `parentCommit` of the second commit: the inline commit names the head
/// the first check read, the `lfsFile` commit the head the second check
/// read, and each head's `paths-info` was asked once.
#[tokio::test]
async fn a_guarded_write_refused_as_binary_is_judged_again_at_the_head_and_names_it_as_parent_commit()
 {
    let content = text_then_binary();
    let oid = sha256_hex(&content);
    let size = content.len() as u64;
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        moving_head(&[HEAD_1, HEAD_2]),
        absent_at(HEAD_1),
        absent_at(HEAD_2),
        commit_sequence(vec![
            binary_refusal(FILE_PATH),
            json_response(200, &committed(COMMIT_OID)),
        ]),
        basic_batch(&hub, &content),
        committed_lfs_entry_at(COMMIT_OID, FILE_PATH, &oid, size),
    ]);
    hub.script_store(store_accepts());

    let info = write(&layer, FILE_PATH, bytes(&content), fail_if_exists())
        .await
        .unwrap()
        .info;
    assert_eq!(info.etag.as_deref(), Some(oid.as_str()));
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));

    let captures = hub.hub_captures();
    assert_eq!(requests(&captures, "GET", REVISION).len(), 2);
    for head in [HEAD_1, HEAD_2] {
        let lookups = requests(&captures, "POST", &paths_info_at(head));
        assert_eq!(lookups.len(), 1, "{head}");
        assert_eq!(
            json_body(lookups[0]),
            json!({ "paths": [FILE_PATH], "expand": false }),
            "{head}"
        );
    }
    let commits = commits(&captures);
    assert_eq!(commits.len(), 2);
    assert_inline_commit(commits[0], &content, Some(HEAD_1));
    assert_lfs_commit(commits[1], &oid, size, Some(HEAD_2));
    assert_eq!(batches(&captures).len(), 1);
    assert_eq!(hub.store_hits(), 1);
    // The second check precedes the batch, and the batch the second commit.
    let order: Vec<&str> = captures
        .iter()
        .map(|capture| capture.path.as_str())
        .collect();
    let at = |path: &str| {
        order
            .iter()
            .rposition(|seen| *seen == path)
            .expect("requested")
    };
    assert!(at(&paths_info_at(HEAD_2)) < at(BATCH));
    assert!(at(BATCH) < at(COMMIT));
}

/// A precondition that stops holding between the refused inline commit and
/// the LFS upload is reported before any byte is uploaded: another writer
/// creates the path, the second check at the new head finds it, and
/// `IfDestExists::Fail` answers `AlreadyExists` with one commit sent, no
/// batch and no `PUT`.
#[tokio::test]
async fn a_precondition_that_stops_holding_after_a_binary_refusal_is_reported_before_any_upload() {
    let content = text_then_binary();
    let other = sha256_hex(b"someone else's tensor");
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        moving_head(&[HEAD_1, HEAD_2]),
        absent_at(HEAD_1),
        lfs_entry_at(HEAD_2, FILE_PATH, &other, 21),
        commit_sequence(vec![
            binary_refusal(FILE_PATH),
            json_response(200, &committed(COMMIT_OID)),
        ]),
        basic_batch(&hub, &content),
    ]);
    hub.script_store(store_accepts());

    let err = write(&layer, FILE_PATH, bytes(&content), fail_if_exists())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::AlreadyExists, "{err:?}");

    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        6,
        "preupload, head, paths-info, commit, head, paths-info: {:?}",
        captures
            .iter()
            .map(|capture| capture.path.as_str())
            .collect::<Vec<_>>()
    );
    let commits = commits(&captures);
    assert_eq!(commits.len(), 1, "only the refused inline commit");
    assert_inline_commit(commits[0], &content, Some(HEAD_1));
    assert_eq!(captures[5].path, paths_info_at(HEAD_2));
    assert!(batches(&captures).is_empty());
    assert_eq!(hub.store_hits(), 0, "no byte leaves");
}

/// The `lfsFile` commit that follows a refusal goes through the ordinary
/// compare-and-swap loop: a `412` on its `parentCommit` re-reads the head,
/// judges the precondition there again and sends the `lfsFile` line again
/// naming the newest head, while the batch and the upload happened once.
#[tokio::test]
async fn a_stale_parent_after_the_lfs_fallback_recommits_the_lfs_file_without_a_second_upload() {
    let content = text_then_binary();
    let oid = sha256_hex(&content);
    let size = content.len() as u64;
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        moving_head(&[HEAD_1, HEAD_2, HEAD_3]),
        regular_entry_at(HEAD_1, FILE_PATH, CURRENT_BLOB, 12),
        regular_entry_at(HEAD_2, FILE_PATH, CURRENT_BLOB, 12),
        regular_entry_at(HEAD_3, FILE_PATH, CURRENT_BLOB, 12),
        commit_sequence(vec![
            binary_refusal(FILE_PATH),
            status_response(412),
            json_response(200, &committed(COMMIT_OID)),
        ]),
        basic_batch(&hub, &content),
        committed_lfs_entry_at(COMMIT_OID, FILE_PATH, &oid, size),
    ]);
    hub.script_store(store_accepts());

    let info = write(&layer, FILE_PATH, bytes(&content), match_etag(CURRENT_BLOB))
        .await
        .unwrap()
        .info;
    assert_eq!(info.etag.as_deref(), Some(oid.as_str()));
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));

    let captures = hub.hub_captures();
    assert_eq!(
        requests(&captures, "GET", REVISION).len(),
        3,
        "the head is read for each check"
    );
    let commits = commits(&captures);
    assert_eq!(
        commits
            .iter()
            .map(|commit| commit_line_key(commit))
            .collect::<Vec<_>>(),
        ["file", "lfsFile", "lfsFile"]
    );
    assert_inline_commit(commits[0], &content, Some(HEAD_1));
    assert_lfs_commit(commits[1], &oid, size, Some(HEAD_2));
    assert_lfs_commit(commits[2], &oid, size, Some(HEAD_3));
    assert_eq!(batches(&captures).len(), 1, "one batch");
    assert_eq!(hub.store_hits(), 1, "one upload");
}

/// The refused inline commit applied nothing, so what follows it is
/// preparation and honours cancellation: a token that fires while the
/// refusal is still in flight ends the write `Cancelled` once the refusal
/// has been read, with one commit sent, no batch, no `PUT` and no second
/// commit. The Hub's answer is held until the token has fired, so the order
/// is deterministic.
#[tokio::test]
async fn a_cancel_while_the_refused_inline_commit_is_in_flight_sends_no_upload_and_no_second_commit()
 {
    let content = text_then_binary();
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    let gate = ResponseGate::new();
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        Route::held("POST", COMMIT, binary_refusal(FILE_PATH), &gate),
        basic_batch(&hub, &content),
    ]);
    hub.script_store(store_accepts());

    let cancel = CancellationToken::new();
    let in_flight = {
        let layer = layer.clone();
        let cancel = cancel.clone();
        let body = bytes(&content);
        tokio::spawn(async move {
            layer
                .write(
                    Request::new(WriteRequest {
                        address: repo_address(FILE_PATH),
                        body,
                        options: WriteOptions::default(),
                    }),
                    Some(cancel),
                )
                .await
        })
    };
    wait_for(&gate).await;
    cancel.cancel();
    gate.release();
    let err = in_flight.await.unwrap().unwrap_err();
    assert_eq!(err.code(), ErrorCode::Cancelled, "{err:?}");

    let captures = hub.hub_captures();
    assert_eq!(
        commits(&captures).len(),
        1,
        "only the refused inline commit"
    );
    assert!(batches(&captures).is_empty());
    assert_eq!(captures.len(), 2, "preupload and one commit");
    assert_eq!(hub.store_hits(), 0, "no byte leaves");
}

/// A failure on the upload that answers a refusal ends the write by the
/// usual table and sends no second commit: a store that answers the `PUT`
/// `403` is `PermissionDenied`, with the refused inline commit the only
/// commit sent.
#[tokio::test]
async fn a_failed_lfs_upload_after_a_binary_refusal_is_mapped_without_a_second_commit() {
    let content = text_then_binary();
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        commit_sequence(vec![
            binary_refusal(FILE_PATH),
            json_response(200, &committed(COMMIT_OID)),
        ]),
        basic_batch(&hub, &content),
    ]);
    hub.script_store(vec![Route::new("PUT", "/lfs/basic", status_response(403))]);

    let err = write(&layer, FILE_PATH, bytes(&content), WriteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::PermissionDenied, "{err:?}");
    assert!(err.message().contains("403"), "{}", err.message());

    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "no second commit");
    assert_eq!(batches(&captures).len(), 1);
    assert_eq!(hub.store_hits(), 1, "the one refused PUT");
}

/// The Hub's other `400` commit answers have the refusal's shape, a body of
/// one `error` key beside an `x-error-message` header and no
/// `x-error-code`, and other words. Each stays `InvalidArgument` in the
/// plugin's own sentence, echoing neither the header nor the body, and
/// starts no upload and no second commit.
#[tokio::test]
async fn other_commit_400s_stay_invalid_argument_and_start_no_upload() {
    let content = text_then_binary();
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    for (what, header_text, error_text) in [
        (
            "a header line without a summary",
            "* Invalid input: expected string, received undefined * at value.summary",
            "\u{2716} Invalid input: expected string, received undefined\n  \u{2192} at \
             value.summary",
        ),
        (
            "a file line without content",
            "`content` is required if `oldPath` is not set",
            "`content` is required if `oldPath` is not set",
        ),
    ] {
        hub.script_hub(vec![
            regular_preupload(FILE_PATH),
            Route::new("POST", COMMIT, commit_refusal(header_text, error_text)),
            basic_batch(&hub, &content),
        ]);
        hub.script_store(store_accepts());

        let err = write(&layer, FILE_PATH, bytes(&content), WriteOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{what}: {err:?}");
        assert_eq!(err.message(), MALFORMED, "{what}");
        let rendered = format!("{err:?}");
        for hub_text in ["Invalid input", "value.summary", "oldPath", "is required"] {
            assert!(!rendered.contains(hub_text), "{what}: {rendered}");
        }

        let captures = hub.hub_captures();
        assert_eq!(captures.len(), 2, "{what}: preupload and one commit");
        assert_eq!(commits(&captures).len(), 1, "{what}");
        assert!(batches(&captures).is_empty(), "{what}");
        assert_eq!(hub.store_hits(), 0, "{what}: no byte leaves");
    }
}

// === The event a commit refused for a missing LFS object records ===

/// The words the Hub's refusal of an `lfsFile` line opens with when its LFS
/// store does not hold the object.
const NO_OBJECT_OPENING: &str =
    "Your push was rejected because an LFS pointer pointed to a file that does not exist.";

/// The refusal's whole sentence for `path`, as the Hub's body spells it.
fn no_object_text(path: &str) -> String {
    format!(
        "{NO_OBJECT_OPENING} For instance, this can happen if you used git push --no-verify to \
         push your changes. Offending file: - {path}"
    )
}

/// The message of a write refused this way whose commit names no LFS
/// object.
const OBJECT_MISSING: &str = "Hugging Face refused the write: its LFS store does not hold the \
                              object the commit names (HTTP 400); nothing was committed";
/// The message of a write refused this way whose `lfsFile` line names the
/// object. It says what the Hub reported, that nothing was committed, and
/// names no cause.
const OBJECT_NOT_FOUND: &str = "Hugging Face did not find the object the commit names in its \
                                LFS store (HTTP 400) and committed nothing; repeating the write \
                                uploads it again";
const OBJECT_MISSING_NEXT_ACTION: &str = "repeat the write; if a streamed write is refused this \
                                          way again, write the content as bytes or from a local \
                                          file";

/// The events recorded for a commit refused for a missing LFS object whose
/// answer carried `request_id`. Tests running in parallel record into the
/// same capture, so a test reads the events of its own request id.
fn refused_commit_events(capture: &ProcessLogs, request_id: &str) -> Vec<CapturedEvent> {
    capture
        .recording()
        .events_with("lfs.source")
        .into_iter()
        .filter(|event| event.field_text("commit.request_id") == Some(request_id))
        .collect()
}

/// A write whose LFS batch offered no upload, and whose commit the Hub
/// then refuses because its store does not hold the object, is `Transient`
/// in a fixed sentence that names no cause. The plugin posts the commit
/// once and repeats nothing itself: the same commit is refused until the
/// object is uploaded again, so the repeat is the whole write and is left
/// to the caller or a retry layer. It records one `debug` event on the
/// backend's log target: the operation, the commit's status, the Hub's id
/// for the request, the path, the object's sha256 and size, `already held`
/// as how the object reached the store, and the Hub's text, which ends
/// where the 200-character bound falls.
#[tokio::test]
async fn a_commit_refused_for_an_object_the_batch_offered_no_upload_for_is_logged_as_already_held()
{
    const PATH: &str = "logged/held.safetensors";
    const REQUEST_ID: &str = "Root=1-6b0f41aa-held";
    let capture = ProcessLogs::start();
    let oid = sha256_hex(TEN);
    let text = no_object_text(PATH);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        lfs_preupload(PATH),
        batch_route(json!({ "oid": oid, "size": 10 })),
        commit_sequence(vec![with_header(
            commit_refusal(&text, &text),
            "x-request-id",
            REQUEST_ID,
        )]),
    ]);
    hub.script_store(Vec::new());

    let err = write(&layer, PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap_err();

    assert_eq!(err.code(), ErrorCode::Transient, "{err:?}");
    assert!(err.code().retryable());
    assert_eq!(err.message(), OBJECT_NOT_FOUND);
    assert!(
        !err.message().contains("no longer") && !err.message().contains("deleted"),
        "the Hub sends this text for an object that never reached its store as well, so the \
         message names no cause: {err}"
    );
    assert_eq!(err.next_action(), Some(OBJECT_MISSING_NEXT_ACTION));
    assert!(!format!("{err:?}").contains(NO_OBJECT_OPENING), "{err:?}");
    assert_eq!(hub.store_hits(), 0, "no byte goes to the store");
    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "{:?}", wire(&captures));
    assert_eq!(batches(&captures).len(), 1, "{:?}", wire(&captures));

    let events = refused_commit_events(&capture, REQUEST_ID);
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert_eq!(event.level(), tracing::Level::DEBUG);
    assert_eq!(event.target(), "ovstorage.huggingface.backend");
    assert_eq!(event.field_text("plugin"), Some("huggingface"));
    assert_eq!(event.field_text("commit.op"), Some("write"));
    assert_eq!(event.field_text("commit.status"), Some("400"));
    assert_eq!(event.field_text("lfs.path"), Some(PATH));
    assert_eq!(event.field_text("lfs.oid"), Some(oid.as_str()));
    assert_eq!(event.field_text("lfs.size"), Some("10"));
    assert_eq!(event.field_text("lfs.source"), Some("already held"));
    let logged: String = text.chars().take(200).collect();
    assert!(text.chars().count() > 200, "the text outruns the bound");
    assert_eq!(event.field_text("lfs.reason"), Some(logged.as_str()));
}

/// The same refusal after a write whose batch offered an upload and whose
/// bytes went to the store is the same `Transient` answer, logged as
/// `uploaded`. The Hub's words arrive
/// in the header alone here, and a URL in them is logged as `<url>`, a
/// query string, a token and the words after `Authorization` and `Bearer`
/// (the credential and the word of prose after it) as `<redacted>`; no
/// field of the event carries the bearer or a signature. The path and the
/// Hub's request id each hold U+202E, a format character that reorders the
/// text after it, and each is logged with that character as its escape.
/// Each also holds a `"`, logged as sent: a field recorded as `Debug`
/// writes the same escape for U+202E, and a backslash before the quote.
#[tokio::test]
async fn a_commit_refused_for_an_object_this_write_uploaded_is_logged_as_uploaded_and_redacted() {
    const PATH: &str = "logged/up\u{202e}lo\"aded.safetensors";
    const LOGGED_PATH: &str = "logged/up\\u{202e}lo\"aded.safetensors";
    // The responder writes the value's UTF-8 bytes into the header.
    const REQUEST_ID: &str = "Root=1-6b0f41ab\u{202e}-up\"loaded";
    const LOGGED_REQUEST_ID: &str = "Root=1-6b0f41ab\\u{202e}-up\"loaded";
    const SIGNATURE: &str = "sig-secret";
    const CREDENTIAL: &str = "abc123shorttoken";
    let capture = ProcessLogs::start();
    let oid = sha256_hex(TEN);
    let text = format!(
        "{NO_OBJECT_OPENING} See https://cas.example/lfs/{oid}?X-Amz-Signature={SIGNATURE} or \
         retry?sig={SIGNATURE} with Authorization: Bearer {CREDENTIAL} and {TOKEN}"
    );
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        lfs_preupload(PATH),
        basic_batch(&hub, TEN),
        commit_sequence(vec![with_header(
            commit_refusal(&text, "Bad request"),
            "x-request-id",
            REQUEST_ID,
        )]),
    ]);
    hub.script_store(store_accepts());

    let err = write(&layer, PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap_err();

    assert_eq!(err.code(), ErrorCode::Transient, "{err:?}");
    assert_eq!(err.message(), OBJECT_NOT_FOUND);
    assert_eq!(err.next_action(), Some(OBJECT_MISSING_NEXT_ACTION));
    assert_eq!(hub.store_hits(), 1, "the object was put to the store");

    let events = refused_commit_events(&capture, LOGGED_REQUEST_ID);
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert_eq!(event.level(), tracing::Level::DEBUG);
    assert_eq!(event.field_text("commit.op"), Some("write"));
    assert_eq!(event.field_text("commit.status"), Some("400"));
    assert_eq!(event.field_text("lfs.path"), Some(LOGGED_PATH));
    assert_eq!(event.field_text("lfs.oid"), Some(oid.as_str()));
    assert_eq!(event.field_text("lfs.size"), Some("10"));
    assert_eq!(event.field_text("lfs.source"), Some("uploaded"));
    assert_eq!(
        event.field_text("lfs.reason"),
        Some(
            format!(
                "{NO_OBJECT_OPENING} See <url> or <redacted> with Authorization: <redacted> \
                 <redacted> <redacted> <redacted>"
            )
            .as_str()
        )
    );
    for (name, value) in event.fields().iter().chain(event.span_fields()) {
        for secret in [TOKEN, SIGNATURE, CREDENTIAL, "cas.example", "Bad request"] {
            assert!(!value.contains(secret), "{name}={value}: {secret}");
        }
    }
}

/// An inline write the Hub refuses in the same words names no LFS object,
/// so a repeat has nothing to upload: the answer is `Internal`, and the
/// `warn` event carries `none` as the source, no object id and no size.
#[tokio::test]
async fn an_inline_commit_refused_for_a_missing_lfs_object_is_logged_without_an_object() {
    const PATH: &str = "logged/inline.txt";
    const REQUEST_ID: &str = "Root=1-6b0f41ae-inline";
    let capture = ProcessLogs::start();
    let text = no_object_text(PATH);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(PATH),
        commit_sequence(vec![with_header(
            commit_refusal(&text, &text),
            "x-request-id",
            REQUEST_ID,
        )]),
    ]);
    hub.script_store(Vec::new());

    let err = write(&layer, PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap_err();

    assert_eq!(err.code(), ErrorCode::Internal, "{err:?}");
    assert_eq!(err.message(), OBJECT_MISSING);
    assert!(batches(&hub.hub_captures()).is_empty());

    let events = refused_commit_events(&capture, REQUEST_ID);
    assert_eq!(events.len(), 1, "{events:?}");
    let event = &events[0];
    assert_eq!(event.level(), tracing::Level::WARN);
    assert_eq!(event.field_text("commit.op"), Some("write"));
    assert_eq!(event.field_text("lfs.path"), Some(PATH));
    assert_eq!(event.field_text("lfs.source"), Some("none"));
    assert_eq!(event.field_text("lfs.oid"), Some(""));
    assert_eq!(event.field_text("lfs.size"), None);
}

/// `layer` under the host's `retry` wrapper with `max_attempts` attempts and
/// no delay between them.
async fn under_retry(layer: LayerHandle, max_attempts: i64) -> LayerHandle {
    let config = HashMap::from([
        ("initial_delay_ms".to_string(), ConfigValue::Int(0)),
        ("max_attempts".to_string(), ConfigValue::Int(max_attempts)),
    ]);
    ovstorage_plugin_core::RetryWrapperFactory
        .create_wrapper("retry", &config, layer, None)
        .await
        .unwrap()
}

/// Under the host's retry layer, a `Body::Bytes` write whose commit the Hub
/// refuses for an object its store does not hold is repeated whole and
/// lands on the second attempt: the second batch is offered an upload, the
/// bytes go to the store once, and the second commit carries the same
/// `lfsFile` line as the first, the same object at the same path. The
/// refused attempt is one `debug` event, logged as `already held`.
#[tokio::test]
async fn a_retry_layer_repeats_the_batch_the_upload_and_the_commit_of_a_refused_write() {
    const REQUEST_ID: &str = "Root=1-6b0f41b0-retried";
    let capture = ProcessLogs::start();
    let oid = sha256_hex(TEN);
    let text = no_object_text(FILE_PATH);
    let hub = MockHub::start();
    let layer = under_retry(repo_layer(&hub, Some(TOKEN)).await, 3).await;
    let offered = upload_object(&oid, 10, basic_action(&hub.store_url("/lfs/basic")), None);
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        Route::sequence(
            "POST",
            BATCH,
            vec![
                json_response(
                    200,
                    &batch_answer("basic", json!({ "oid": oid, "size": 10 })),
                ),
                json_response(200, &batch_answer("basic", offered)),
            ],
        ),
        commit_sequence(vec![
            with_header(commit_refusal(&text, &text), "x-request-id", REQUEST_ID),
            json_response(200, &committed(COMMIT_OID)),
        ]),
        committed_lfs_entry_at(COMMIT_OID, FILE_PATH, &oid, 10),
    ]);
    hub.script_store(store_accepts());

    let written = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap();

    assert_eq!(written.info.etag.as_deref(), Some(oid.as_str()));
    assert_eq!(written.info.version.as_deref(), Some(COMMIT_OID));
    let captures = hub.hub_captures();
    assert_eq!(batches(&captures).len(), 2, "{:?}", wire(&captures));
    let posted = commits(&captures);
    assert_eq!(posted.len(), 2, "{:?}", wire(&captures));
    for commit in posted {
        assert_lfs_commit(commit, &oid, 10, None);
    }
    assert_eq!(hub.store_hits(), 1, "the second attempt uploads the object");
    let events = refused_commit_events(&capture, REQUEST_ID);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].level(), tracing::Level::DEBUG);
    assert_eq!(events[0].field_text("lfs.source"), Some("already held"));
}

/// The retry layer's attempt budget bounds the repeats: a Hub that refuses
/// every commit this way is asked once per attempt, and the caller is told
/// `Transient` in the same sentence.
#[tokio::test]
async fn a_write_refused_on_every_attempt_fails_transient_once_the_retry_budget_is_spent() {
    const ATTEMPTS: usize = 3;
    let oid = sha256_hex(TEN);
    let text = no_object_text(FILE_PATH);
    let hub = MockHub::start();
    let layer = under_retry(repo_layer(&hub, Some(TOKEN)).await, ATTEMPTS as i64).await;
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        batch_route(json!({ "oid": oid, "size": 10 })),
        Route::new("POST", COMMIT, commit_refusal(&text, &text)),
    ]);
    hub.script_store(Vec::new());

    let err = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap_err();

    assert_eq!(err.code(), ErrorCode::Transient, "{err:?}");
    assert_eq!(err.message(), OBJECT_NOT_FOUND);
    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), ATTEMPTS, "{:?}", wire(&captures));
    assert_eq!(batches(&captures).len(), ATTEMPTS, "{:?}", wire(&captures));
}

/// A streamed body cannot be replayed, so a retry layer passes it through
/// on one attempt: the stream is pulled through once, to its end and no
/// further, one commit is posted, and the caller is told `Transient`, the
/// code that says the write is the caller's to repeat.
#[tokio::test]
async fn a_streamed_write_refused_for_a_missing_object_is_transient_and_never_replayed() {
    let content = patterned(3 * 1024);
    let text = no_object_text(FILE_PATH);
    let hub = MockHub::start();
    let layer = under_retry(repo_layer(&hub, Some(TOKEN)).await, 3).await;
    hub.script_hub(vec![
        lfs_preupload(FILE_PATH),
        basic_batch(&hub, &content),
        Route::new("POST", COMMIT, commit_refusal(&text, &text)),
    ]);
    hub.script_store(store_accepts());
    let pulls = Arc::new(AtomicUsize::new(0));
    let counted = pulls.clone();
    let mut chunks = content
        .chunks(1024)
        .map(<[u8]>::to_vec)
        .collect::<Vec<_>>()
        .into_iter();
    let body = Body::Stream(BodyStream::from_iter(std::iter::from_fn(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        chunks.next().map(Ok)
    })));

    let err = write_stream(&layer, body, WriteOptions::default())
        .await
        .unwrap_err();

    assert_eq!(err.code(), ErrorCode::Transient, "{err:?}");
    assert_eq!(err.message(), OBJECT_NOT_FOUND);
    assert_eq!(
        pulls.load(Ordering::SeqCst),
        3 + 1,
        "one pass: each chunk and the stream's end, and no pull after the refusal"
    );
    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "{:?}", wire(&captures));
    assert_eq!(batches(&captures).len(), 1, "{:?}", wire(&captures));
    assert_eq!(hub.store_hits(), 1, "the object is uploaded once");
}

/// A `400` the Hub gives an `lfsFile` commit in other words is answered
/// once even under a retry layer: `InvalidArgument` in the plugin's own
/// sentence, with one batch and one commit. So is the missing-object
/// refusal of a commit that names no LFS object, which stays `Internal`.
#[tokio::test]
async fn a_retry_layer_never_repeats_a_commit_refused_for_another_reason() {
    let oid = sha256_hex(TEN);
    let hub = MockHub::start();
    let layer = under_retry(repo_layer(&hub, Some(TOKEN)).await, 3).await;
    for text in [
        "`content` is required if `oldPath` is not set",
        "Your push was rejected for a reason this plugin does not recognise",
        "an LFS pointer pointed to a file that does not exist",
    ] {
        hub.script_hub(vec![
            lfs_preupload(FILE_PATH),
            batch_route(json!({ "oid": oid, "size": 10 })),
            Route::new("POST", COMMIT, commit_refusal(text, text)),
        ]);
        hub.script_store(Vec::new());

        let err = write(&layer, FILE_PATH, bytes(TEN), WriteOptions::default())
            .await
            .unwrap_err();

        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{text}: {err:?}");
        assert!(!err.code().retryable(), "{text}");
        assert_eq!(err.message(), MALFORMED, "{text}");
        let captures = hub.hub_captures();
        assert_eq!(commits(&captures).len(), 1, "{text}: {:?}", wire(&captures));
        assert_eq!(batches(&captures).len(), 1, "{text}: {:?}", wire(&captures));
    }

    let text = no_object_text("inline/never-repeated.txt");
    hub.script_hub(vec![
        regular_preupload("inline/never-repeated.txt"),
        Route::new("POST", COMMIT, commit_refusal(&text, &text)),
    ]);
    hub.script_store(Vec::new());

    let err = write(
        &layer,
        "inline/never-repeated.txt",
        bytes(TEN),
        WriteOptions::default(),
    )
    .await
    .unwrap_err();

    assert_eq!(err.code(), ErrorCode::Internal, "{err:?}");
    assert_eq!(err.message(), OBJECT_MISSING);
    assert_eq!(commits(&hub.hub_captures()).len(), 1);
}

/// A write whose commit lands records no such event, whether its batch
/// offered an upload or not.
#[tokio::test]
async fn a_commit_that_lands_records_no_refused_commit_event() {
    const HELD_PATH: &str = "logged/landed-held.safetensors";
    const UPLOADED_PATH: &str = "logged/landed-uploaded.safetensors";
    let capture = ProcessLogs::start();
    let oid = sha256_hex(TEN);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;

    hub.script_hub(vec![
        lfs_preupload(HELD_PATH),
        batch_route(json!({ "oid": oid, "size": 10 })),
        commit_route(COMMIT_OID),
        committed_lfs_entry_at(COMMIT_OID, HELD_PATH, &oid, 10),
    ]);
    hub.script_store(Vec::new());
    write(&layer, HELD_PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap();

    hub.script_hub(vec![
        lfs_preupload(UPLOADED_PATH),
        basic_batch(&hub, TEN),
        commit_route(COMMIT_OID),
        committed_lfs_entry_at(COMMIT_OID, UPLOADED_PATH, &oid, 10),
    ]);
    hub.script_store(store_accepts());
    write(&layer, UPLOADED_PATH, bytes(TEN), WriteOptions::default())
        .await
        .unwrap();

    let events: Vec<_> = capture
        .recording()
        .events_with("lfs.source")
        .into_iter()
        .filter(|event| {
            [HELD_PATH, UPLOADED_PATH]
                .iter()
                .any(|path| event.field_text("lfs.path") == Some(path))
        })
        .collect();
    assert!(events.is_empty(), "{events:?}");
}

// === A stream that ends within the read-ahead ===

/// `GET` — the repository's Xet write token, which a stream that ends
/// within the read-ahead never asks for.
const XET_WRITE_TOKEN: &str = "/api/models/acme/demo/xet-write-token/main";
/// The text a scripted refusal carries, which no message may echo.
const SECRET_TEXT: &str = "SECRET HUB TEXT";

/// `content` as a streamed body of three chunks.
fn three_chunk_stream(content: &[u8]) -> Body {
    let third = content.len() / 3;
    let chunks = vec![
        content[..third].to_vec(),
        content[third..2 * third].to_vec(),
        content[2 * third..].to_vec(),
    ];
    Body::Stream(BodyStream::from_iter(chunks.into_iter().map(Ok)))
}

/// `write_stream` of `body` to [`FILE_PATH`].
async fn write_stream(
    layer: &LayerHandle,
    body: Body,
    options: WriteOptions,
) -> Result<WriteResult> {
    layer
        .write_stream(
            Request::new(WriteRequest {
                address: repo_address(FILE_PATH),
                body,
                options,
            }),
            None,
        )
        .await
}

/// Every captured request as `METHOD path`, in wire order.
fn wire(captures: &[CapturedRequest]) -> Vec<String> {
    captures
        .iter()
        .map(|capture| format!("{} {}", capture.method, capture.path))
        .collect()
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

/// What one write on a Hub and a store of its own left behind.
struct Sent {
    outcome: Result<WriteResult>,
    hub: Vec<CapturedRequest>,
    store: Vec<CapturedRequest>,
}

/// One write of `body` to [`FILE_PATH`] under `options` on a new Hub and
/// store, scripted by `script` once the connection is added: through
/// `write_stream` for a stream, through `write` otherwise.
async fn sent_on_a_new_hub(
    script: impl Fn(&MockHub) -> (Vec<Route>, Vec<Route>),
    body: Body,
    options: WriteOptions,
) -> Sent {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    let (hub_routes, store_routes) = script(&hub);
    hub.script_hub(hub_routes);
    hub.script_store(store_routes);
    let outcome = if matches!(body, Body::Stream(_)) {
        write_stream(&layer, body, options).await
    } else {
        write(&layer, FILE_PATH, body, options).await
    };
    Sent {
        outcome,
        hub: hub.hub_captures(),
        store: hub.store_captures(),
    }
}

/// A stream that ends within the read-ahead asks for no Xet write token.
fn assert_no_token_fetch(what: &str, captures: &[CapturedRequest]) {
    assert!(
        requests(captures, "GET", XET_WRITE_TOKEN).is_empty(),
        "{what}: no write token is asked for: {:?}",
        wire(captures)
    );
}

/// A small stream the Hub classes as `lfs` is the bytes write of the same
/// content: the same `preupload`, the same batch (offering exactly the
/// `basic` and `multipart` transfers), the same `PUT` of the whole content
/// to the store, the same `lfsFile` commit and read-back, and an equal
/// result. No Xet write token is asked for.
#[tokio::test]
async fn a_small_stream_the_hub_classes_as_lfs_sends_the_wire_of_the_bytes_write() {
    let content = patterned(3 * 1024);
    let oid = sha256_hex(&content);
    let size = content.len() as u64;
    let script = |hub: &MockHub| {
        (
            vec![
                lfs_preupload(FILE_PATH),
                basic_batch(hub, &content),
                commit_route(COMMIT_OID),
                committed_lfs_entry_at(COMMIT_OID, FILE_PATH, &oid, size),
            ],
            store_accepts(),
        )
    };
    let through_bytes = sent_on_a_new_hub(script, bytes(&content), WriteOptions::default()).await;
    let through_stream = sent_on_a_new_hub(
        script,
        three_chunk_stream(&content),
        WriteOptions::default(),
    )
    .await;

    assert_eq!(
        through_stream.outcome.as_ref().expect("the stream lands"),
        through_bytes
            .outcome
            .as_ref()
            .expect("the bytes write lands")
    );
    let captures = &through_stream.hub;
    assert_eq!(
        captures.len(),
        4,
        "preupload, batch, commit, paths-info: {:?}",
        wire(captures)
    );
    assert_eq!(captures[0].path, PREUPLOAD);
    assert_eq!(
        json_body(&captures[0])["files"][0]["size"],
        json!(size),
        "the stream's real size is classified"
    );
    assert_batch(&captures[1], &oid, size);
    assert_lfs_commit(&captures[2], &oid, size, None);
    assert_same_wire("the Hub", &through_bytes.hub, captures);
    assert_eq!(through_stream.store.len(), 1, "one whole-object PUT");
    assert_store_put(&through_stream.store[0], &content);
    assert_same_wire("the store", &through_bytes.store, &through_stream.store);
    assert_no_token_fetch("stream", captures);
}

/// A small stream whose inline commit the Hub refuses as binary content is
/// uploaded through LFS as the bytes write is: the refused inline commit
/// carrying the stream's bytes, the batch, one `PUT` of the whole content,
/// and a second commit of one `lfsFile` line. No Xet write token is asked
/// for: the bytes in hand go to the LFS store, not through hf-xet.
#[tokio::test]
async fn a_small_stream_refused_as_binary_is_uploaded_through_lfs_like_the_bytes_write() {
    let content = text_then_binary();
    let oid = sha256_hex(&content);
    let size = content.len() as u64;
    let script = |hub: &MockHub| {
        (
            vec![
                regular_preupload(FILE_PATH),
                commit_sequence(vec![
                    binary_refusal(FILE_PATH),
                    json_response(200, &committed(COMMIT_OID)),
                ]),
                basic_batch(hub, &content),
                committed_lfs_entry_at(COMMIT_OID, FILE_PATH, &oid, size),
            ],
            store_accepts(),
        )
    };
    let through_bytes = sent_on_a_new_hub(script, bytes(&content), WriteOptions::default()).await;
    let through_stream = sent_on_a_new_hub(
        script,
        three_chunk_stream(&content),
        WriteOptions::default(),
    )
    .await;

    assert_eq!(
        through_stream.outcome.as_ref().expect("the stream lands"),
        through_bytes
            .outcome
            .as_ref()
            .expect("the bytes write lands")
    );
    let captures = &through_stream.hub;
    assert_eq!(
        captures.len(),
        5,
        "preupload, inline commit, batch, lfsFile commit, paths-info: {:?}",
        wire(captures)
    );
    assert_inline_commit(&captures[1], &content, None);
    assert_batch(&captures[2], &oid, size);
    assert_lfs_commit(&captures[3], &oid, size, None);
    assert_same_wire("the Hub", &through_bytes.hub, captures);
    assert_eq!(through_stream.store.len(), 1, "one whole-object PUT");
    assert_store_put(&through_stream.store[0], &content);
    assert_same_wire("the store", &through_bytes.store, &through_stream.store);
    assert_no_token_fetch("stream", captures);
}

/// A refusal of `status` carrying [`SECRET_TEXT`] in its header and body.
fn unexpected(status: u16) -> ScriptedResponse {
    let mut refusal = commit_refusal(SECRET_TEXT, SECRET_TEXT);
    refusal.status = status;
    refusal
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

/// Once a small stream has been pulled, no answer of the plugin's own on
/// the LFS side of its write is `Unsupported`. For a stream the Hub classes
/// `lfs`, the batch, the `PUT` to the store, the verify and the `lfsFile`
/// commit are each answered in turn with a status the shared table codes
/// that way. For a stream whose inline commit was refused as binary
/// content, the same is done to the requests that follow the refusal: the
/// batch and the second commit, and under `Fail` the second head read and
/// the second lookup. Every answer is `Internal`, carrying the table's own
/// sentence for the status inside the plugin's and none of the Hub's or the
/// store's text; the scripted request is served once and no commit lands. A
/// commit refused as binary content twice is `Internal` around the commit
/// engine's own sentence, its next action kept.
#[tokio::test]
async fn no_lfs_answer_of_the_plugins_own_is_unsupported_once_a_small_stream_was_pulled() {
    let lfs_content = patterned(3 * 1024);
    let lfs_oid = sha256_hex(&lfs_content);
    let lfs_size = lfs_content.len() as u64;
    let refused_content = text_then_binary();
    let verify_ok = || {
        Route::new(
            "POST",
            VERIFY,
            ScriptedResponse {
                status: 200,
                headers: vec![("content-type".into(), "text/plain".into())],
                body: b"OK".to_vec(),
            },
        )
    };
    let batch_with_verify = |hub: &MockHub| {
        batch_route(upload_object(
            &lfs_oid,
            lfs_size,
            basic_action(&hub.store_url("/lfs/basic")),
            Some(&hub.hub_url(VERIFY)),
        ))
    };
    let lookup_at_second = paths_info_at(HEAD_2);

    for status in [405u16, 413, 418] {
        let refused = |method: &str, path: &str| Route::new(method, path, unexpected(status));

        // A stream the Hub classes `lfs`: every request of its upload and its commit.
        type LfsCell<'a> = (
            &'a str,
            Box<dyn Fn(&MockHub) -> (Vec<Route>, Vec<Route>) + 'a>,
            (&'a str, &'a str),
            usize,
            usize,
        );
        let cells: Vec<LfsCell<'_>> = vec![
            (
                "the batch",
                Box::new(|_hub: &MockHub| {
                    (
                        vec![lfs_preupload(FILE_PATH), refused("POST", BATCH)],
                        store_accepts(),
                    )
                }),
                ("POST", BATCH),
                2,
                0,
            ),
            (
                "the PUT to the store",
                Box::new(|hub: &MockHub| {
                    (
                        vec![lfs_preupload(FILE_PATH), batch_with_verify(hub)],
                        vec![refused("PUT", "/lfs/basic")],
                    )
                }),
                ("POST", BATCH),
                2,
                1,
            ),
            (
                "the verify",
                Box::new(|hub: &MockHub| {
                    (
                        vec![
                            lfs_preupload(FILE_PATH),
                            batch_with_verify(hub),
                            refused("POST", VERIFY),
                        ],
                        store_accepts(),
                    )
                }),
                ("POST", VERIFY),
                3,
                1,
            ),
            (
                "the lfsFile commit",
                Box::new(|hub: &MockHub| {
                    (
                        vec![
                            lfs_preupload(FILE_PATH),
                            batch_with_verify(hub),
                            verify_ok(),
                            refused("POST", COMMIT),
                        ],
                        store_accepts(),
                    )
                }),
                ("POST", COMMIT),
                4,
                1,
            ),
        ];
        for (name, script, counted, hub_requests, store_requests) in cells {
            let what = format!("classed lfs: {name} answered {status}");
            let run = sent_on_a_new_hub(
                script,
                three_chunk_stream(&lfs_content),
                WriteOptions::default(),
            )
            .await;
            let error = run.outcome.expect_err("the write is refused");
            assert_recoded(&what, &error, table_sentence(status));
            assert_eq!(
                requests(&run.hub, counted.0, counted.1).len(),
                1,
                "{what}: served once: {:?}",
                wire(&run.hub)
            );
            assert_eq!(
                run.hub.len(),
                hub_requests,
                "{what}: nothing follows the refusal: {:?}",
                wire(&run.hub)
            );
            assert_eq!(run.store.len(), store_requests, "{what}");
        }

        // After a binary refusal, unguarded: the batch and the second commit.
        type FallbackCell<'a> = (
            &'a str,
            WriteOptions,
            Box<dyn Fn(&MockHub) -> (Vec<Route>, Vec<Route>) + 'a>,
            (&'a str, &'a str, usize),
            usize,
            usize,
        );
        let cells: Vec<FallbackCell<'_>> = vec![
            (
                "unguarded: the batch",
                WriteOptions::default(),
                Box::new(|_hub: &MockHub| {
                    (
                        vec![
                            regular_preupload(FILE_PATH),
                            commit_sequence(vec![binary_refusal(FILE_PATH)]),
                            refused("POST", BATCH),
                        ],
                        store_accepts(),
                    )
                }),
                ("POST", BATCH, 1),
                3,
                0,
            ),
            (
                "unguarded: the second commit",
                WriteOptions::default(),
                Box::new(|hub: &MockHub| {
                    (
                        vec![
                            regular_preupload(FILE_PATH),
                            commit_sequence(vec![binary_refusal(FILE_PATH), unexpected(status)]),
                            basic_batch(hub, &refused_content),
                        ],
                        store_accepts(),
                    )
                }),
                ("POST", COMMIT, 2),
                4,
                1,
            ),
            (
                "under Fail: the second head read",
                fail_if_exists(),
                Box::new(|_hub: &MockHub| {
                    (
                        vec![
                            regular_preupload(FILE_PATH),
                            Route::sequence(
                                "GET",
                                REVISION,
                                vec![
                                    json_response(200, &json!({ "sha": HEAD_1 })),
                                    unexpected(status),
                                ],
                            ),
                            absent_at(HEAD_1),
                            commit_sequence(vec![binary_refusal(FILE_PATH)]),
                        ],
                        store_accepts(),
                    )
                }),
                ("GET", REVISION, 2),
                5,
                0,
            ),
            (
                "under Fail: the second lookup",
                fail_if_exists(),
                Box::new(|_hub: &MockHub| {
                    (
                        vec![
                            regular_preupload(FILE_PATH),
                            moving_head(&[HEAD_1, HEAD_2]),
                            absent_at(HEAD_1),
                            refused("POST", &lookup_at_second),
                            commit_sequence(vec![binary_refusal(FILE_PATH)]),
                        ],
                        store_accepts(),
                    )
                }),
                ("POST", &lookup_at_second, 1),
                6,
                0,
            ),
            (
                "under Fail: the batch",
                fail_if_exists(),
                Box::new(|_hub: &MockHub| {
                    (
                        vec![
                            regular_preupload(FILE_PATH),
                            moving_head(&[HEAD_1, HEAD_2]),
                            absent_at(HEAD_1),
                            absent_at(HEAD_2),
                            commit_sequence(vec![binary_refusal(FILE_PATH)]),
                            refused("POST", BATCH),
                        ],
                        store_accepts(),
                    )
                }),
                ("POST", BATCH, 1),
                7,
                0,
            ),
            (
                "under Fail: the second commit",
                fail_if_exists(),
                Box::new(|hub: &MockHub| {
                    (
                        vec![
                            regular_preupload(FILE_PATH),
                            moving_head(&[HEAD_1, HEAD_2]),
                            absent_at(HEAD_1),
                            absent_at(HEAD_2),
                            commit_sequence(vec![binary_refusal(FILE_PATH), unexpected(status)]),
                            basic_batch(hub, &refused_content),
                        ],
                        store_accepts(),
                    )
                }),
                ("POST", COMMIT, 2),
                8,
                1,
            ),
        ];
        for (name, options, script, counted, hub_requests, store_requests) in cells {
            let what = format!("after a binary refusal, {name} answered {status}");
            let run =
                sent_on_a_new_hub(script, three_chunk_stream(&refused_content), options).await;
            let error = run.outcome.expect_err("the write is refused");
            assert_recoded(&what, &error, table_sentence(status));
            assert_eq!(
                requests(&run.hub, counted.0, counted.1).len(),
                counted.2,
                "{what}: served once: {:?}",
                wire(&run.hub)
            );
            assert_eq!(
                run.hub.len(),
                hub_requests,
                "{what}: nothing follows the refusal: {:?}",
                wire(&run.hub)
            );
            assert_eq!(run.store.len(), store_requests, "{what}");
        }
    }

    // Refused as binary twice: no LFS upload stands in for an `lfsFile` line.
    let run = sent_on_a_new_hub(
        |hub: &MockHub| {
            (
                vec![
                    regular_preupload(FILE_PATH),
                    commit_sequence(vec![binary_refusal(FILE_PATH)]),
                    basic_batch(hub, &refused_content),
                ],
                store_accepts(),
            )
        },
        three_chunk_stream(&refused_content),
        WriteOptions::default(),
    )
    .await;
    let error = run.outcome.expect_err("the second commit is refused too");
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
    assert!(
        !format!("{error:?}").contains(BINARY_REFUSAL),
        "none of the Hub's words: {error:?}"
    );
    assert_eq!(
        commits(&run.hub).len(),
        2,
        "the inline commit and the lfsFile commit"
    );
    assert_eq!(batches(&run.hub).len(), 1, "one upload, not repeated");
    assert_eq!(run.store.len(), 1);
}
