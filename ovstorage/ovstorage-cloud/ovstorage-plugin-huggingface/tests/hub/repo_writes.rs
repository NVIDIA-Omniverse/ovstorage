// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Repository `write` and `delete` through the Hugging Face layer, driven
//! against a mock Hub: the write set a tokened branch connection advertises,
//! the wire shape of a commit (`preupload`, one NDJSON `commit`, `paths-info`
//! at the new commit), the preconditions judged at the branch head the commit
//! then names as `parentCommit`, the refusals answered before any request
//! leaves, the delete flow, how a commit whose answer is lost, answered
//! with a 5xx, or answered with a success this plugin cannot read is
//! reconciled, and how the Hub's statuses map without echoing a response
//! body.

use std::path::PathBuf;

use base64::Engine as _;
use ovstorage_plugin::{
    Body, BodyStream, CancellationToken, ConfigValue, ConnectionKey, DeleteOptions, DeleteRequest,
    Error, ErrorCode, ErrorContext, EtagStrength, Extensions, IfDestExists, InfoFields,
    LayerHandle, ListOptions, ListRequest, ObjectInfo, ObjectKind, Request, Result, StatOptions,
    StatRequest, UpdateConnectionCredentialsRequest, UserMetadata, WriteOptions, WriteRequest,
    WriteResult,
};
use ovstorage_plugin_huggingface::{hf_capabilities, repository_write_capabilities};
use ovstorage_plugin_test::{CapturedRequest, Route, ScriptedResponse};
use ovstorage_test_log::ThreadLogs;
use serde_json::json;
use sha1::Digest as _;

use crate::support;
use support::mock_hub::{
    MockHub, REPO_CONFIG, REPO_ROOT, add_connection, bucket_address, bucket_layer,
    connection_request, empty_layer, json_body, json_response, ndjson_lines, repo_address,
    repo_layer, repo_layer_with, request_query, route_bytes, route_json, route_status,
    status_response, timestamp, token_bundle, with_header, with_last_commit,
};

const TOKEN: &str = "hf_tok";
const BEARER: &str = "Bearer hf_tok";

const API: &str = "/api/models/acme/demo";
const PREUPLOAD: &str = "/api/models/acme/demo/preupload/main";
const COMMIT: &str = "/api/models/acme/demo/commit/main";
const REVISION: &str = "/api/models/acme/demo/revision/main";
const PATHS_INFO_MAIN: &str = "/api/models/acme/demo/paths-info/main";

const FILE_PATH: &str = "docs/a.txt";
const HELLO: &[u8] = b"hello\n";
/// `printf 'hello\n' | git hash-object --stdin`.
const HELLO_OID: &str = "ce013625030ba8dba906f756967f9e9ca394464a";
/// The empty blob.
const EMPTY_OID: &str = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391";

const HEAD_1: &str = "1111111111111111111111111111111111111111";
const HEAD_2: &str = "2222222222222222222222222222222222222222";
const HEAD_3: &str = "3333333333333333333333333333333333333333";
const COMMIT_OID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// The date the Hub reports for the commit a write lands as.
const COMMIT_DATE: &str = "2026-11-13T00:30:32.000Z";

// === Oracles ===

/// The git blob id of `content`, by git's own definition: the SHA-1 of
/// `blob <len>\0` followed by the bytes. An independent oracle for the oid
/// the plugin compares a preupload answer against.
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

// === Hub answers ===

fn paths_info_at(revision: &str) -> String {
    format!("{API}/paths-info/{revision}")
}

/// One paths-info file entry as the Hub spells a regular (non-LFS) file.
fn file_entry(path: &str, oid: &str, size: u64) -> serde_json::Value {
    json!({ "type": "file", "path": path, "oid": oid, "size": size })
}

fn directory_entry(path: &str) -> serde_json::Value {
    json!({ "type": "directory", "path": path, "oid": HEAD_3 })
}

/// The preupload answer classifying `path`; `oid` is the blob already at the
/// path, when the Hub reports one.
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

fn committed(oid: &str) -> serde_json::Value {
    json!({
        "commitUrl": format!("https://huggingface.co/acme/demo/commit/{oid}"),
        "commitOid": oid,
        "pullRequestUrl": null,
    })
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

/// `POST commit/main` answering a landed commit `oid`.
fn commit_route(oid: &str) -> Route {
    route_json("POST", COMMIT, 200, &committed(oid))
}

/// `GET revision/main` answering head `sha`.
fn head(sha: &str) -> Route {
    route_json("GET", REVISION, 200, &json!({ "sha": sha }))
}

/// `GET revision/main` whose answers walk through `shas`, one per read, the
/// last repeating: a branch other writers keep moving.
fn moving_head(shas: &[&str]) -> Route {
    Route::sequence(
        "GET",
        REVISION,
        shas.iter()
            .map(|sha| json_response(200, &json!({ "sha": sha })))
            .collect(),
    )
}

/// `POST paths-info/{revision}` answering one file entry.
fn entry_at(revision: &str, path: &str, oid: &str, size: u64) -> Route {
    route_json(
        "POST",
        &paths_info_at(revision),
        200,
        &json!([file_entry(path, oid, size)]),
    )
}

/// The entry of a regular file as paths-info answers `expand: true` at the
/// commit `revision` that wrote it: the plain entry plus that commit as its
/// `lastCommit`, titled `title` and dated [`COMMIT_DATE`].
fn committed_entry(
    revision: &str,
    path: &str,
    oid: &str,
    size: u64,
    title: &str,
) -> serde_json::Value {
    with_last_commit(file_entry(path, oid, size), revision, title, COMMIT_DATE)
}

/// `POST paths-info/{revision}` answering [`committed_entry`] under the
/// summary a write without a message gives its commit: the read-back at the
/// commit a write made.
fn committed_entry_at(revision: &str, path: &str, oid: &str, size: u64) -> Route {
    committed_entry_titled(
        revision,
        path,
        oid,
        size,
        &format!("Upload {path} with ovstorage"),
    )
}

/// [`committed_entry_at`] for a commit whose summary is `title`.
fn committed_entry_titled(revision: &str, path: &str, oid: &str, size: u64, title: &str) -> Route {
    route_json(
        "POST",
        &paths_info_at(revision),
        200,
        &json!([committed_entry(revision, path, oid, size, title)]),
    )
}

/// `POST paths-info/{revision}` answering an empty array: the path is absent.
fn absent_at(revision: &str) -> Route {
    route_json("POST", &paths_info_at(revision), 200, &json!([]))
}

/// A status line no HTTP client reads as an answer. The request reached the
/// listener in full and nothing usable came back: the shape a reset or a
/// dropped connection has from the commit engine's side.
fn unreadable_answer() -> ScriptedResponse {
    ScriptedResponse {
        status: 1000,
        headers: Vec::new(),
        body: Vec::new(),
    }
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

async fn delete(layer: &LayerHandle, path: &str, options: DeleteOptions) -> Result<()> {
    layer
        .delete(
            Request::new(DeleteRequest {
                address: repo_address(path),
                options,
            }),
            None,
        )
        .await
}

async fn stat(layer: &LayerHandle, path: &str, options: StatOptions) -> Result<ObjectInfo> {
    layer
        .stat(
            Request::new(StatRequest {
                address: repo_address(path),
                options,
            }),
            None,
        )
        .await
}

fn bytes(content: &[u8]) -> Body {
    Body::Bytes(content.to_vec())
}

/// A stream whose first pull is a test failure, so a refusal that touches
/// the body cannot pass.
fn untouchable_stream() -> Body {
    Body::Stream(BodyStream::from_iter(std::iter::from_fn(
        || -> Option<Result<Vec<u8>>> { panic!("the body stream was pulled") },
    )))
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

fn if_match(etag: &str) -> DeleteOptions {
    DeleteOptions {
        if_match: Some(etag.to_string()),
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

fn commits(captures: &[CapturedRequest]) -> Vec<&CapturedRequest> {
    requests(captures, "POST", COMMIT)
}

/// The value under `key` in an info's system metadata.
fn system_metadata<'a>(info: &'a ObjectInfo, key: &str) -> Option<&'a str> {
    info.system_metadata
        .as_ref()
        .and_then(|metadata| metadata.get(key))
        .map(String::as_str)
}

fn head_reads(captures: &[CapturedRequest]) -> usize {
    requests(captures, "GET", REVISION).len()
}

/// The `value` of a commit's `header` line.
fn commit_header(commit: &CapturedRequest) -> serde_json::Value {
    let lines = ndjson_lines(commit);
    assert_eq!(lines[0]["key"], "header", "{lines:?}");
    lines[0]["value"].clone()
}

fn parent_commit(commit: &CapturedRequest) -> Option<String> {
    commit_header(commit)["parentCommit"]
        .as_str()
        .map(str::to_string)
}

/// Every write-side request carries the connection's bearer and lands on
/// the Hub origin; the store never sees one.
fn assert_bearer_on_every_request(hub: &MockHub) {
    for capture in hub.hub_captures() {
        assert_eq!(
            capture.header("authorization"),
            Some(BEARER),
            "{} {}",
            capture.method,
            capture.path
        );
    }
    assert_eq!(
        hub.store_hits(),
        0,
        "no write-side request leaves the Hub origin"
    );
}

/// A per-test scratch directory under the system temp dir, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "ovstorage-hf-repo-writes-{test}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir creates");
        Self(dir)
    }

    fn file(&self, name: &str, content: &[u8]) -> PathBuf {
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

// === The write gate, as advertised ===

/// A tokened repository connection on a branch advertises exactly the read
/// set plus the eleven bits a Hub commit backs: the six of a write and a
/// delete, the streamed write, and copy, rename and the two rename
/// mechanism bits. A copy is not advertised as server-side, and
/// directories and metadata stay off. Root lookups are local.
#[tokio::test]
async fn a_tokened_branch_connection_advertises_the_repository_write_set() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    assert_eq!(hub.hub_hits(), 1, "a tokened add spends one whoami verify");

    let info = layer
        .root_info_for(&repo_address(""), &Extensions::default(), None)
        .await
        .unwrap();
    assert_eq!(info.root.as_str(), REPO_ROOT);
    assert_eq!(info.capabilities, repository_write_capabilities());
    let caps = &info.capabilities;
    assert!(caps.supports_write);
    assert!(caps.supports_delete);
    assert!(caps.writes_are_atomic);
    assert!(caps.supports_no_overwrite_write);
    assert!(caps.supports_if_match_write);
    assert!(caps.supports_if_match_delete);
    assert!(caps.supports_copy);
    assert!(caps.supports_rename);
    assert!(caps.supports_server_side_rename);
    assert!(caps.supports_atomic_rename);
    assert!(caps.supports_write_stream);
    assert!(!caps.supports_server_side_copy);
    assert!(!caps.supports_write_redirect);
    assert!(!caps.supports_native_metadata_patch);

    let mut widened = hf_capabilities();
    widened.supports_write = true;
    widened.supports_write_stream = true;
    widened.supports_delete = true;
    widened.writes_are_atomic = true;
    widened.supports_no_overwrite_write = true;
    widened.supports_if_match_write = true;
    widened.supports_if_match_delete = true;
    widened.supports_copy = true;
    widened.supports_rename = true;
    widened.supports_server_side_rename = true;
    widened.supports_atomic_rename = true;
    assert_eq!(
        repository_write_capabilities(),
        widened,
        "the write set is the read set plus exactly eleven bits"
    );
    assert_eq!(hub.hub_hits(), 1, "root lookups are local");
}

/// Anonymous, `read_only`, commit-sha and `refs/` connections keep the read
/// set exactly, token or not.
#[tokio::test]
async fn anonymous_read_only_sha_and_ref_connections_advertise_only_the_read_set() {
    let hub = MockHub::start();
    let cx = Extensions::default();
    let root = repo_address("");

    let anonymous = repo_layer(&hub, None).await;
    let info = anonymous.root_info_for(&root, &cx, None).await.unwrap();
    assert_eq!(info.capabilities, hf_capabilities(), "anonymous");
    let caps = &info.capabilities;
    assert!(
        !caps.supports_copy
            && !caps.supports_rename
            && !caps.supports_server_side_rename
            && !caps.supports_atomic_rename,
        "anonymous"
    );

    for (what, key, value) in [
        ("read_only", "read_only", ConfigValue::Bool(true)),
        (
            "a commit sha",
            "revision",
            ConfigValue::String(HEAD_1.into()),
        ),
        (
            "a refs/ name",
            "revision",
            ConfigValue::String("refs/pr/1".into()),
        ),
    ] {
        let layer = repo_layer_with(&hub, Some(TOKEN), vec![(key, value)]).await;
        let info = layer.root_info_for(&root, &cx, None).await.unwrap();
        assert_eq!(info.capabilities, hf_capabilities(), "{what}");
        assert!(!info.capabilities.supports_write, "{what}");
        assert!(!info.capabilities.supports_write_stream, "{what}");
        assert!(!info.capabilities.supports_delete, "{what}");
        let caps = &info.capabilities;
        assert!(
            !caps.supports_copy
                && !caps.supports_rename
                && !caps.supports_server_side_rename
                && !caps.supports_atomic_rename,
            "{what}"
        );
    }
}

/// Rotating the token verifies the new one and leaves the root's bits
/// exactly as installed; the next commit carries the new bearer on every
/// request it sends.
#[tokio::test]
async fn rotating_the_token_keeps_the_root_bits_and_the_next_commit_carries_the_new_bearer() {
    let hub = MockHub::start();
    let layer = empty_layer().await;
    let connection = add_connection(
        &layer,
        connection_request(&hub, REPO_CONFIG, token_bundle("hf_A")),
    )
    .await
    .unwrap();
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        commit_route(COMMIT_OID),
        committed_entry_at(COMMIT_OID, FILE_PATH, HELLO_OID, 6),
    ]);
    let cx = Extensions::default();
    let before = layer
        .root_info_for(&repo_address(""), &cx, None)
        .await
        .unwrap()
        .capabilities;
    assert_eq!(before, repository_write_capabilities());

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
    let after = layer
        .root_info_for(&repo_address(""), &cx, None)
        .await
        .unwrap()
        .capabilities;
    assert_eq!(
        after, before,
        "a credential update never changes a root's bits"
    );

    write(&layer, FILE_PATH, bytes(HELLO), WriteOptions::default())
        .await
        .unwrap();
    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        4,
        "verify, preupload, commit, paths-info: {captures:?}"
    );
    assert_eq!(captures[0].path, "/api/whoami-v2");
    for capture in &captures {
        assert_eq!(
            capture.header("authorization"),
            Some("Bearer hf_B"),
            "{}",
            capture.path
        );
    }
}

// === The commit flow ===

/// A `Body::Bytes` write is one preupload, one NDJSON commit and one
/// paths-info at the new commit asking for the entry's commit facts: the
/// commit body is a `header` line with the default summary and no
/// `parentCommit` (an overwrite is unguarded) and a `file` line carrying the
/// bytes as base64; the result is the entry at the commit, versioned by the
/// commit, dated by it and naming it and its title in `hf.last-commit.*`,
/// without a versioned address.
#[tokio::test]
async fn a_bytes_write_preuploads_commits_one_ndjson_body_and_reads_the_entry_at_the_commit() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        commit_route(COMMIT_OID),
        committed_entry_at(COMMIT_OID, FILE_PATH, HELLO_OID, 6),
    ]);

    let info = write(&layer, FILE_PATH, bytes(HELLO), WriteOptions::default())
        .await
        .unwrap()
        .info;
    assert_eq!(info.address, repo_address(FILE_PATH));
    assert_eq!(info.kind, ObjectKind::File);
    assert_eq!(info.etag.as_deref(), Some(HELLO_OID));
    assert_eq!(info.size, Some(6));
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));
    assert_eq!(info.versioned_address, None);
    assert_eq!(
        info.mtime,
        Some(timestamp(COMMIT_DATE)),
        "the result is dated by the commit"
    );
    assert_eq!(system_metadata(&info, "hf.oid"), Some(HELLO_OID));
    assert_eq!(
        system_metadata(&info, "hf.last-commit.id"),
        Some(COMMIT_OID)
    );
    assert_eq!(
        system_metadata(&info, "hf.last-commit.title"),
        Some("Upload docs/a.txt with ovstorage")
    );

    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        3,
        "preupload, commit, paths-info: {captures:?}"
    );
    let preupload = &captures[0];
    assert_eq!(preupload.method, "POST");
    assert_eq!(preupload.path, PREUPLOAD);
    assert_eq!(preupload.header("content-type"), Some("application/json"));
    assert_eq!(
        json_body(preupload),
        json!({ "files": [{ "path": FILE_PATH, "size": 6, "sample": base64(HELLO) }] })
    );
    let commit = &captures[1];
    assert_eq!(commit.method, "POST");
    assert_eq!(commit.path, COMMIT);
    assert_eq!(commit.header("content-type"), Some("application/x-ndjson"));
    assert!(
        commit.body.ends_with(b"\n"),
        "every NDJSON line is terminated"
    );
    assert_eq!(
        ndjson_lines(commit),
        vec![
            json!({ "key": "header", "value": { "summary": "Upload docs/a.txt with ovstorage" } }),
            json!({ "key": "file", "value": {
                "path": FILE_PATH, "content": base64(HELLO), "encoding": "base64"
            } }),
        ]
    );
    let lookup = &captures[2];
    assert_eq!(lookup.method, "POST");
    assert_eq!(lookup.path, paths_info_at(COMMIT_OID));
    assert_eq!(
        json_body(lookup),
        json!({ "paths": [FILE_PATH], "expand": true }),
        "the read-back asks for the entry's commit facts"
    );
    assert_bearer_on_every_request(&hub);
}

/// Only the read-back at the commit asks the Hub for commit facts. The
/// lookup a guarded write judges its precondition on, at the branch head
/// and before anything is committed, asks for the entry alone
/// (`expand: false`); the one at the commit the write made asks for them
/// (`expand: true`), and the result is dated by that commit.
#[tokio::test]
async fn a_guarded_write_asks_for_commit_facts_only_at_the_read_back() {
    let current = git_blob_oid(b"someone else's bytes\n");
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        head(HEAD_1),
        entry_at(HEAD_1, FILE_PATH, &current, 21),
        commit_route(COMMIT_OID),
        committed_entry_at(COMMIT_OID, FILE_PATH, HELLO_OID, 6),
    ]);

    let info = write(&layer, FILE_PATH, bytes(HELLO), match_etag(&current))
        .await
        .unwrap()
        .info;
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));
    assert_eq!(info.mtime, Some(timestamp(COMMIT_DATE)));
    assert_eq!(
        system_metadata(&info, "hf.last-commit.id"),
        Some(COMMIT_OID)
    );

    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        5,
        "preupload, head, paths-info, commit, paths-info: {captures:?}"
    );
    let at_head = requests(&captures, "POST", &paths_info_at(HEAD_1));
    assert_eq!(at_head.len(), 1);
    assert_eq!(
        json_body(at_head[0]),
        json!({ "paths": [FILE_PATH], "expand": false }),
        "the precondition lookup asks for no commit facts"
    );
    let commits = commits(&captures);
    assert_eq!(commits.len(), 1);
    assert_eq!(parent_commit(commits[0]).as_deref(), Some(HEAD_1));
    let read_back = requests(&captures, "POST", &paths_info_at(COMMIT_OID));
    assert_eq!(read_back.len(), 1);
    assert_eq!(
        json_body(read_back[0]),
        json!({ "paths": [FILE_PATH], "expand": true }),
        "the read-back at the commit asks for them"
    );
}

#[tokio::test]
async fn repository_stat_and_list_expand_when_the_requested_fields_need_commit_facts() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    let entries = json!([file_entry(FILE_PATH, HELLO_OID, 6)]);
    for (fields, versioned_address, expand) in [
        (InfoFields::empty(), false, false),
        (InfoFields::SIZE | InfoFields::CONTENT_TYPE, false, false),
        (InfoFields::MTIME, false, true),
        (InfoFields::VERSION, false, true),
        (InfoFields::SYSTEM_METADATA, false, true),
        (InfoFields::empty(), true, true),
    ] {
        hub.script_hub(vec![
            route_json("POST", PATHS_INFO_MAIN, 200, &entries),
            route_json("GET", "/api/models/acme/demo/tree/main/docs", 200, &entries),
        ]);
        stat(
            &layer,
            FILE_PATH,
            StatOptions {
                fields,
                versioned_address,
            },
        )
        .await
        .unwrap();
        let request = ListRequest {
            prefix: repo_address("docs/"),
            options: ListOptions {
                fields,
                versioned_address,
                ..ListOptions::default()
            },
        };
        let stream = layer
            .list_stream(Request::new(request), None)
            .await
            .unwrap();
        ovstorage_plugin::collect_complete_list_stream(stream, usize::MAX)
            .await
            .unwrap();

        let captures = hub.hub_captures();
        assert_eq!(captures.len(), 2);
        assert_eq!(json_body(&captures[0])["expand"], expand, "{fields:?}");
        let query = request_query(&captures[1]);
        let list_expand = query.iter().find(|(key, _)| key == "expand");
        assert_eq!(
            list_expand.map(|(_, value)| value.as_str()),
            expand.then_some("true"),
            "{fields:?}"
        );
    }
}

/// A committed write's result carries what a `stat` naming every field
/// reports for the file while that commit is the last to touch it: the same
/// etag, kind, size, `mtime`, version, checksums and system metadata. The
/// two differ in the versioned address alone, which a write never reports
/// and that `stat` does.
#[tokio::test]
async fn a_write_result_carries_what_a_stat_naming_every_field_reports_for_the_entry() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        commit_route(COMMIT_OID),
        committed_entry_at(COMMIT_OID, FILE_PATH, HELLO_OID, 6),
    ]);
    let written = write(&layer, FILE_PATH, bytes(HELLO), WriteOptions::default())
        .await
        .unwrap()
        .info;
    let read_back = hub.hub_captures();
    assert_eq!(
        json_body(&read_back[2]),
        json!({ "paths": [FILE_PATH], "expand": true }),
        "the Hub sends an entry's commit facts only when the lookup asks for them"
    );

    // The branch as the Hub shows it straight after: the same entry, the
    // write's commit the last to touch it.
    hub.script_hub(vec![route_json(
        "POST",
        PATHS_INFO_MAIN,
        200,
        &json!([committed_entry(
            COMMIT_OID,
            FILE_PATH,
            HELLO_OID,
            6,
            "Upload docs/a.txt with ovstorage"
        )]),
    )]);
    let stated = stat(
        &layer,
        FILE_PATH,
        StatOptions {
            fields: InfoFields::all(),
            ..StatOptions::default()
        },
    )
    .await
    .unwrap();
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 1, "{captures:?}");
    assert_eq!(
        json_body(&captures[0]),
        json!({ "paths": [FILE_PATH], "expand": true })
    );

    assert_eq!(written.address, stated.address);
    assert_eq!(written.kind, stated.kind);
    assert_eq!(written.etag, stated.etag);
    assert_eq!(written.etag_strength, stated.etag_strength);
    assert_eq!(written.size, stated.size);
    assert_eq!(written.mtime, stated.mtime);
    assert_eq!(written.version, stated.version);
    assert_eq!(written.checksums, stated.checksums);
    assert_eq!(written.system_metadata, stated.system_metadata);
    // Not vacuous: each side carries the commit's facts.
    assert_eq!(written.mtime, Some(timestamp(COMMIT_DATE)));
    assert_eq!(written.version.as_deref(), Some(COMMIT_OID));
    assert_eq!(
        system_metadata(&written, "hf.last-commit.title"),
        Some("Upload docs/a.txt with ovstorage")
    );
    assert_eq!(written.versioned_address, None);
    assert_eq!(
        stated.versioned_address,
        Some(repo_address(&format!("{FILE_PATH}?revision={COMMIT_OID}")))
    );
}

/// A `Body::LocalFile` is read by the plugin itself: preupload sees the
/// file's size and its first 512 bytes, the commit carries every byte, and
/// the result is the same entry a bytes write yields.
#[tokio::test]
async fn a_local_file_write_commits_the_file_bytes_without_streaming_them() {
    let content: Vec<u8> = b"0123456789".iter().copied().cycle().take(700).collect();
    let oid = git_blob_oid(&content);
    let scratch = Scratch::new("local_file_write");
    let file = scratch.file("model.bin", &content);
    let path = "weights/model.bin";

    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(path),
        commit_route(COMMIT_OID),
        committed_entry_at(COMMIT_OID, path, &oid, 700),
    ]);

    let info = write(&layer, path, Body::LocalFile(file), WriteOptions::default())
        .await
        .unwrap()
        .info;
    assert_eq!(info.etag.as_deref(), Some(oid.as_str()));
    assert_eq!(info.size, Some(700));
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));
    assert_eq!(info.versioned_address, None);

    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 3, "{captures:?}");
    assert_eq!(
        json_body(&captures[0]),
        json!({ "files": [{ "path": path, "size": 700, "sample": base64(&content[..512]) }] }),
        "preupload samples the first 512 bytes of the file"
    );
    let lines = ndjson_lines(&captures[1]);
    assert_eq!(
        lines[0]["value"],
        json!({ "summary": "Upload weights/model.bin with ovstorage" })
    );
    assert_eq!(
        lines[1],
        json!({ "key": "file", "value": {
            "path": path, "content": base64(&content), "encoding": "base64"
        } })
    );
    assert_bearer_on_every_request(&hub);
}

/// A local file that cannot be read is the caller's argument at fault,
/// reported before the Hub is asked anything.
#[tokio::test]
async fn an_unreadable_local_file_is_invalid_argument_before_any_request() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(Vec::new());
    let missing = std::env::temp_dir()
        .join(format!(
            "ovstorage-hf-repo-writes-absent-{}",
            std::process::id()
        ))
        .join("absent.bin");

    let err = write(
        &layer,
        FILE_PATH,
        Body::LocalFile(missing),
        WriteOptions::default(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert_eq!(hub.hub_hits(), 0);
}

/// The first line of the caller's message is the commit `summary` and the
/// rest its `description`; a single-line message has no description.
#[tokio::test]
async fn a_multi_line_message_splits_into_summary_and_description() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        commit_route(COMMIT_OID),
        committed_entry_titled(COMMIT_OID, FILE_PATH, HELLO_OID, 6, "Add weights"),
    ]);

    let options = WriteOptions {
        message: Some("Add weights\n\nTrained on v2.\n".into()),
        ..WriteOptions::default()
    };
    write(&layer, FILE_PATH, bytes(HELLO), options)
        .await
        .unwrap();
    let captures = hub.hub_captures();
    assert_eq!(
        commit_header(&captures[1]),
        json!({ "summary": "Add weights", "description": "Trained on v2." })
    );

    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        commit_route(COMMIT_OID),
        committed_entry_titled(COMMIT_OID, FILE_PATH, HELLO_OID, 6, "one line"),
    ]);
    let options = WriteOptions {
        message: Some("one line".into()),
        ..WriteOptions::default()
    };
    write(&layer, FILE_PATH, bytes(HELLO), options)
        .await
        .unwrap();
    let captures = hub.hub_captures();
    assert_eq!(
        commit_header(&captures[1]),
        json!({ "summary": "one line" })
    );
}

/// An empty file is a regular blob whatever pattern its path matches: the
/// Hub's `lfs` classification of a zero-byte file does not refuse the write,
/// and the commit carries the (empty) content inline.
#[tokio::test]
async fn a_zero_byte_file_the_hub_classes_as_lfs_is_still_committed_inline() {
    let path = "model.safetensors";
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        route_json(
            "POST",
            PREUPLOAD,
            200,
            &preupload_answer(path, "lfs", false, None),
        ),
        commit_route(COMMIT_OID),
        committed_entry_at(COMMIT_OID, path, EMPTY_OID, 0),
    ]);

    let info = write(&layer, path, bytes(b""), WriteOptions::default())
        .await
        .unwrap()
        .info;
    assert_eq!(info.size, Some(0));
    assert_eq!(info.etag.as_deref(), Some(EMPTY_OID));
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));

    let captures = hub.hub_captures();
    assert_eq!(
        json_body(&captures[0]),
        json!({ "files": [{ "path": path, "size": 0, "sample": "" }] })
    );
    let lines = ndjson_lines(&captures[1]);
    assert_eq!(
        lines[1],
        json!({ "key": "file", "value": { "path": path, "content": "", "encoding": "base64" } })
    );
}

/// When preupload reports the path already holds a blob with the same git
/// oid as the bytes being written, nothing is committed: the result is the
/// entry at the current head, versioned by that head. The entry is read
/// without commit facts (`expand: false`), so the result carries no `mtime`
/// and no `hf.last-commit.*`.
#[tokio::test]
async fn a_byte_identical_rewrite_makes_no_commit_and_reports_the_head() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        route_json(
            "POST",
            PREUPLOAD,
            200,
            &preupload_answer(FILE_PATH, "regular", false, Some(HELLO_OID)),
        ),
        head(HEAD_1),
        entry_at(HEAD_1, FILE_PATH, HELLO_OID, 6),
    ]);

    let info = write(&layer, FILE_PATH, bytes(HELLO), WriteOptions::default())
        .await
        .unwrap()
        .info;
    assert_eq!(info.etag.as_deref(), Some(HELLO_OID));
    assert_eq!(info.size, Some(6));
    assert_eq!(info.version.as_deref(), Some(HEAD_1));
    assert_eq!(info.versioned_address, None);
    assert_eq!(info.mtime, None, "nothing was committed to date it by");
    assert_eq!(system_metadata(&info, "hf.oid"), Some(HELLO_OID));
    assert_eq!(system_metadata(&info, "hf.last-commit.id"), None);
    assert_eq!(system_metadata(&info, "hf.last-commit.title"), None);

    let captures = hub.hub_captures();
    assert!(commits(&captures).is_empty(), "{captures:?}");
    assert_eq!(head_reads(&captures), 1);
    let lookups = requests(&captures, "POST", &paths_info_at(HEAD_1));
    assert_eq!(lookups.len(), 1);
    assert_eq!(
        json_body(lookups[0]),
        json!({ "paths": [FILE_PATH], "expand": false })
    );
    assert_eq!(
        captures.len(),
        3,
        "preupload, head, paths-info: {captures:?}"
    );
}

/// Preupload's "already there" verdict is only a hint: the entry is read at
/// a head of record before the commit is skipped, so bytes that changed
/// after preupload answered are still committed.
#[tokio::test]
async fn a_byte_identical_preupload_answer_is_rechecked_at_the_head_before_skipping_the_commit() {
    let other = git_blob_oid(b"someone else's bytes\n");
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        route_json(
            "POST",
            PREUPLOAD,
            200,
            &preupload_answer(FILE_PATH, "regular", false, Some(HELLO_OID)),
        ),
        head(HEAD_1),
        entry_at(HEAD_1, FILE_PATH, &other, 21),
        commit_route(COMMIT_OID),
        committed_entry_at(COMMIT_OID, FILE_PATH, HELLO_OID, 6),
    ]);

    let info = write(&layer, FILE_PATH, bytes(HELLO), WriteOptions::default())
        .await
        .unwrap()
        .info;
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));
    assert_eq!(info.etag.as_deref(), Some(HELLO_OID));
    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "{captures:?}");
    assert_eq!(
        parent_commit(commits(&captures)[0]),
        None,
        "an unguarded write commits without parentCommit"
    );
}

/// Once the commit has landed, the read-back at the new commit cannot fail
/// the write. A `paths-info` the Hub refuses, or one that comes back empty,
/// is logged, and the result is built from what the plugin already knows
/// about the regular file it committed: its git blob id as a strong etag
/// (and as `hf.oid`), its size, the commit as its version, and no versioned
/// address. The commit is never replayed.
#[tokio::test]
async fn a_failed_read_back_after_a_landed_commit_still_reports_the_commit() {
    let events = ThreadLogs::start();
    let local_oid = git_blob_oid(HELLO);
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    for (what, read_back) in [
        (
            "a refused lookup",
            route_status("POST", &paths_info_at(COMMIT_OID), 503),
        ),
        ("an empty lookup", absent_at(COMMIT_OID)),
    ] {
        hub.script_hub(vec![
            regular_preupload(FILE_PATH),
            commit_route(COMMIT_OID),
            read_back,
        ]);

        let info = write(&layer, FILE_PATH, bytes(HELLO), WriteOptions::default())
            .await
            .unwrap_or_else(|err| panic!("{what}: {err:?}"))
            .info;
        assert_eq!(info.address, repo_address(FILE_PATH), "{what}");
        assert_eq!(info.kind, ObjectKind::File, "{what}");
        assert_eq!(info.version.as_deref(), Some(COMMIT_OID), "{what}");
        assert_eq!(
            info.etag.as_deref(),
            Some(local_oid.as_str()),
            "{what}: the etag is the git blob id of the bytes"
        );
        assert_eq!(info.etag_strength, EtagStrength::Strong, "{what}");
        assert_eq!(info.size, Some(6), "{what}");
        assert_eq!(info.versioned_address, None, "{what}");
        assert_eq!(
            info.mtime, None,
            "{what}: the commit's date is the Hub's to report"
        );
        assert_eq!(
            info.system_metadata
                .as_ref()
                .and_then(|metadata| metadata.get("hf.oid"))
                .map(String::as_str),
            Some(local_oid.as_str()),
            "{what}"
        );
        assert_eq!(system_metadata(&info, "hf.last-commit.id"), None, "{what}");

        let captures = hub.hub_captures();
        assert_eq!(commits(&captures).len(), 1, "{what}: {captures:?}");
        assert_eq!(
            captures.len(),
            3,
            "{what}: preupload, commit, one read-back: {captures:?}"
        );
        assert_eq!(captures[2].path, paths_info_at(COMMIT_OID), "{what}");
        assert_eq!(
            json_body(&captures[2]),
            json!({ "paths": [FILE_PATH], "expand": true }),
            "{what}: the read-back asked for the commit facts"
        );
    }
    assert!(
        events.events().iter().any(|event| {
            event
                .field_text("message")
                .is_some_and(|message| message.contains("post-commit lookup failed"))
        }),
        "the failed read-back is logged"
    );
}

/// A listing whose prefix names a file is a type mismatch, not a miss: the
/// Hub answers the tree lookup for a file exactly as for a missing path, so
/// one `paths-info` lookup tells the two apart and the file case answers
/// `InvalidArgument`.
#[tokio::test]
async fn listing_a_file_path_is_invalid_argument_after_one_paths_info_lookup() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        Route::new(
            "GET",
            &format!("{API}/tree/main/{FILE_PATH}"),
            ScriptedResponse {
                status: 404,
                headers: vec![("x-error-code".into(), "EntryNotFound".into())],
                body: br#"{"error":"docs/a.txt does not exist on \"main\""}"#.to_vec(),
            },
        ),
        entry_at("main", FILE_PATH, HELLO_OID, 6),
    ]);

    let stream = layer
        .list_stream(
            Request::new(ovstorage_plugin::ListRequest {
                prefix: repo_address(FILE_PATH),
                options: ovstorage_plugin::ListOptions::default(),
            }),
            None,
        )
        .await;
    let err = match stream {
        Ok(stream) => ovstorage_plugin::collect_complete_list_stream(stream, usize::MAX)
            .await
            .expect_err("a file is not a listable prefix"),
        Err(err) => err,
    };
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert!(
        !err.message().contains("does not exist"),
        "no Hub body text: {err}"
    );
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 2, "tree, then paths-info: {captures:?}");
    assert_eq!(captures[1].path, PATHS_INFO_MAIN);

    // A missing prefix keeps its plain answer.
    hub.script_hub(vec![
        route_status("GET", &format!("{API}/tree/main/{FILE_PATH}"), 404),
        absent_at("main"),
    ]);
    let stream = layer
        .list_stream(
            Request::new(ovstorage_plugin::ListRequest {
                prefix: repo_address(FILE_PATH),
                options: ovstorage_plugin::ListOptions::default(),
            }),
            None,
        )
        .await;
    let err = match stream {
        Ok(stream) => ovstorage_plugin::collect_complete_list_stream(stream, usize::MAX)
            .await
            .expect_err("a missing prefix is not found"),
        Err(err) => err,
    };
    assert_eq!(err.code(), ErrorCode::NotFound);
}

/// A tree miss is classified by the paths-info entry for the prefix asked
/// about, never by whichever entry the Hub answered first. An entry for some
/// other path is refused rather than judged, so a missing prefix cannot read
/// as a file because an unrelated file was answered.
#[tokio::test]
async fn a_tree_miss_is_not_classified_by_a_paths_info_answer_for_another_path() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        route_status("GET", &format!("{API}/tree/main/{FILE_PATH}"), 404),
        entry_at("main", "docs/b.txt", HELLO_OID, 6),
    ]);

    let stream = layer
        .list_stream(
            Request::new(ovstorage_plugin::ListRequest {
                prefix: repo_address(FILE_PATH),
                options: ovstorage_plugin::ListOptions::default(),
            }),
            None,
        )
        .await;
    let err = match stream {
        Ok(stream) => ovstorage_plugin::collect_complete_list_stream(stream, usize::MAX)
            .await
            .expect_err("an answer for another path classifies nothing"),
        Err(err) => err,
    };
    assert_eq!(err.code(), ErrorCode::Internal);
    assert!(
        err.message().contains("different path"),
        "{}",
        err.message()
    );
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 2, "tree, then paths-info: {captures:?}");
    assert_eq!(captures[1].path, PATHS_INFO_MAIN);
}

// === Preconditions at the branch head ===

/// `IfDestExists::Fail` reads the head, inspects the destination there, and
/// refuses with `AlreadyExists` when the path is present: no commit is sent.
#[tokio::test]
async fn fail_on_an_existing_path_is_already_exists_without_a_commit() {
    let current = git_blob_oid(b"older bytes\n");
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        head(HEAD_1),
        entry_at(HEAD_1, FILE_PATH, &current, 12),
    ]);

    let err = write(&layer, FILE_PATH, bytes(HELLO), fail_if_exists())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::AlreadyExists);

    let captures = hub.hub_captures();
    assert!(commits(&captures).is_empty(), "{captures:?}");
    assert_eq!(
        captures.len(),
        3,
        "preupload, head, paths-info: {captures:?}"
    );
    assert_eq!(captures[1].path, REVISION);
    assert_eq!(captures[2].path, paths_info_at(HEAD_1));
}

/// `MatchEtag` on a path the head does not have is `NotFound`: there is no
/// object whose etag could match, and nothing is committed.
#[tokio::test]
async fn match_etag_on_a_missing_path_is_not_found_without_a_commit() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        head(HEAD_1),
        absent_at(HEAD_1),
    ]);

    let err = write(&layer, FILE_PATH, bytes(HELLO), match_etag(HELLO_OID))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::NotFound);
    assert!(
        !err.message().contains("supply a token"),
        "a tokened miss carries no anonymous hint: {}",
        err.message()
    );
    let captures = hub.hub_captures();
    assert!(commits(&captures).is_empty(), "{captures:?}");
}

/// A `MatchEtag` that does not match the entry at the head is
/// `PreconditionFailed`, and the error carries the etag the path has now so
/// the caller can decide without another stat.
#[tokio::test]
async fn an_etag_mismatch_is_precondition_failed_carrying_the_current_etag() {
    let current = git_blob_oid(b"older bytes\n");
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        head(HEAD_1),
        entry_at(HEAD_1, FILE_PATH, &current, 12),
    ]);

    let err = write(&layer, FILE_PATH, bytes(HELLO), match_etag("stale-etag"))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::PreconditionFailed);
    assert_eq!(
        err.context(),
        Some(&ErrorContext::Identity {
            new_etag: Some(current),
        })
    );
    assert!(commits(&hub.hub_captures()).is_empty());
}

/// `IfDestExists::Fail` is judged before the byte-identical shortcut: a
/// path that already holds exactly the bytes being written is still a path
/// that exists, so the write is `AlreadyExists` without a commit.
#[tokio::test]
async fn fail_against_matching_bytes_is_still_already_exists() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        route_json(
            "POST",
            PREUPLOAD,
            200,
            &preupload_answer(FILE_PATH, "regular", false, Some(HELLO_OID)),
        ),
        head(HEAD_1),
        entry_at(HEAD_1, FILE_PATH, HELLO_OID, 6),
    ]);

    let err = write(&layer, FILE_PATH, bytes(HELLO), fail_if_exists())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::AlreadyExists);
    let captures = hub.hub_captures();
    assert!(commits(&captures).is_empty(), "{captures:?}");
    assert_eq!(
        captures.len(),
        3,
        "preupload, head, paths-info: {captures:?}"
    );
}

/// `MatchEtag` naming the etag the path has, with the same bytes already
/// there, is an elided success: the precondition holds at the head, nothing
/// is committed, and the result is the entry at that head versioned by it.
#[tokio::test]
async fn match_etag_against_matching_bytes_is_an_elided_success() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        route_json(
            "POST",
            PREUPLOAD,
            200,
            &preupload_answer(FILE_PATH, "regular", false, Some(HELLO_OID)),
        ),
        head(HEAD_1),
        entry_at(HEAD_1, FILE_PATH, HELLO_OID, 6),
    ]);

    let info = write(&layer, FILE_PATH, bytes(HELLO), match_etag(HELLO_OID))
        .await
        .unwrap()
        .info;
    assert_eq!(info.version.as_deref(), Some(HEAD_1));
    assert_eq!(info.etag.as_deref(), Some(HELLO_OID));
    assert_eq!(info.size, Some(6));
    assert_eq!(info.versioned_address, None);

    let captures = hub.hub_captures();
    assert!(commits(&captures).is_empty(), "{captures:?}");
    assert_eq!(head_reads(&captures), 1);
    assert_eq!(
        captures.len(),
        3,
        "preupload, head, paths-info: {captures:?}"
    );
}

/// An empty etag is no validator a caller can have copied from a stat or a
/// write, and reading it as "any content" would pass on a present path and
/// fail on an absent one: `MatchEtag("")` and an empty `if_match` are both
/// `InvalidArgument`, naming the option at fault. Nothing is committed, the
/// head is never read and the destination is never inspected, on a present
/// path and on an absent one alike; the delete refuses before any request.
#[tokio::test]
async fn an_empty_etag_is_invalid_argument_for_write_and_delete() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    for (what, at_head) in [
        (
            "a present path",
            entry_at(HEAD_1, FILE_PATH, &git_blob_oid(b"older bytes\n"), 12),
        ),
        ("an absent path", absent_at(HEAD_1)),
    ] {
        // The head, the destination and the commit are scripted so that a
        // write reading the empty etag either way would find them.
        hub.script_hub(vec![
            regular_preupload(FILE_PATH),
            head(HEAD_1),
            at_head,
            commit_route(COMMIT_OID),
            committed_entry_at(COMMIT_OID, FILE_PATH, HELLO_OID, 6),
        ]);

        let err = write(&layer, FILE_PATH, bytes(HELLO), match_etag(""))
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{what}: {err:?}");
        assert!(
            err.message().contains("if_dest") && err.message().contains("empty etag"),
            "{what}: the option at fault is named: {}",
            err.message()
        );

        let captures = hub.hub_captures();
        assert!(commits(&captures).is_empty(), "{what}: {captures:?}");
        assert_eq!(head_reads(&captures), 0, "{what}: no head read");
        assert!(
            requests(&captures, "POST", &paths_info_at(HEAD_1)).is_empty(),
            "{what}: the destination is never inspected"
        );
    }

    hub.script_hub(vec![
        head(HEAD_1),
        entry_at(HEAD_1, FILE_PATH, HELLO_OID, 6),
        entry_at("main", FILE_PATH, HELLO_OID, 6),
        commit_route(COMMIT_OID),
    ]);
    let err = delete(&layer, FILE_PATH, if_match("")).await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument, "{err:?}");
    assert!(
        err.message().contains("if_match") && err.message().contains("empty etag"),
        "the option at fault is named: {}",
        err.message()
    );
    assert_eq!(hub.hub_hits(), 0, "the delete refuses before any request");
}

/// The precondition is judged at one branch head and the commit names that
/// same head as `parentCommit`: not the preupload's staleness hint and not a
/// head read later. A concurrent commit that lands in between therefore
/// makes the Hub answer 412 instead of being silently overwritten, so the
/// Hub, not the plugin, decides the race.
#[tokio::test]
async fn a_head_that_moves_between_check_and_preupload_does_not_lose_the_concurrent_update() {
    let current = git_blob_oid(b"older bytes\n");
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        route_json(
            "POST",
            PREUPLOAD,
            200,
            &json!({
                "commitOid": HEAD_3,
                "files": [{ "path": FILE_PATH, "uploadMode": "regular", "shouldIgnore": false }],
            }),
        ),
        moving_head(&[HEAD_1, HEAD_2]),
        entry_at(HEAD_1, FILE_PATH, &current, 12),
        entry_at(HEAD_2, FILE_PATH, &current, 12),
        commit_route(COMMIT_OID),
        committed_entry_at(COMMIT_OID, FILE_PATH, HELLO_OID, 6),
    ]);

    let info = write(&layer, FILE_PATH, bytes(HELLO), match_etag(&current))
        .await
        .unwrap()
        .info;
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));

    let captures = hub.hub_captures();
    assert_eq!(head_reads(&captures), 1, "one head read, before the check");
    let commits = commits(&captures);
    assert_eq!(commits.len(), 1);
    assert_eq!(
        commit_header(commits[0]),
        json!({ "summary": "Upload docs/a.txt with ovstorage", "parentCommit": HEAD_1 }),
        "the commit names the head the precondition was judged at"
    );
    assert_eq!(
        requests(&captures, "POST", &paths_info_at(HEAD_1)).len(),
        1,
        "the destination was inspected at that head"
    );
    assert!(requests(&captures, "POST", &paths_info_at(HEAD_2)).is_empty());
    assert!(requests(&captures, "POST", &paths_info_at(HEAD_3)).is_empty());
}

/// A 412 on `parentCommit` re-reads the head, judges the precondition there
/// again, and re-commits naming the new head; the write succeeds on the
/// second commit.
#[tokio::test]
async fn a_stale_parent_commit_is_rechecked_at_the_new_head_and_committed_again() {
    let current = git_blob_oid(b"older bytes\n");
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        moving_head(&[HEAD_1, HEAD_2]),
        entry_at(HEAD_1, FILE_PATH, &current, 12),
        entry_at(HEAD_2, FILE_PATH, &current, 12),
        Route::sequence(
            "POST",
            COMMIT,
            vec![
                status_response(412),
                json_response(200, &committed(COMMIT_OID)),
            ],
        ),
        committed_entry_at(COMMIT_OID, FILE_PATH, HELLO_OID, 6),
    ]);

    let info = write(&layer, FILE_PATH, bytes(HELLO), match_etag(&current))
        .await
        .unwrap()
        .info;
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));
    assert_eq!(info.etag.as_deref(), Some(HELLO_OID));

    let captures = hub.hub_captures();
    assert_eq!(
        head_reads(&captures),
        2,
        "the head is re-read after the 412"
    );
    assert_eq!(requests(&captures, "POST", &paths_info_at(HEAD_1)).len(), 1);
    assert_eq!(
        requests(&captures, "POST", &paths_info_at(HEAD_2)).len(),
        1,
        "the precondition is judged again at the new head"
    );
    for head in [HEAD_1, HEAD_2] {
        for lookup in requests(&captures, "POST", &paths_info_at(head)) {
            assert_eq!(
                json_body(lookup),
                json!({ "paths": [FILE_PATH], "expand": false }),
                "a precondition lookup at a head asks for no commit facts"
            );
        }
    }
    let commits = commits(&captures);
    assert_eq!(commits.len(), 2);
    assert_eq!(parent_commit(commits[0]).as_deref(), Some(HEAD_1));
    assert_eq!(parent_commit(commits[1]).as_deref(), Some(HEAD_2));
    assert_eq!(requests(&captures, "POST", PREUPLOAD).len(), 1);
}

/// A precondition that stops holding at the re-read head is reported, never
/// retried past: a path that appears between a `Fail` check and its 412
/// re-arm turns the write into `AlreadyExists`.
#[tokio::test]
async fn a_precondition_that_stops_holding_after_a_412_is_reported_not_retried() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        moving_head(&[HEAD_1, HEAD_2]),
        absent_at(HEAD_1),
        entry_at(HEAD_2, FILE_PATH, &git_blob_oid(b"raced in\n"), 9),
        route_status("POST", COMMIT, 412),
    ]);

    let err = write(&layer, FILE_PATH, bytes(HELLO), fail_if_exists())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::AlreadyExists);
    let captures = hub.hub_captures();
    assert_eq!(
        commits(&captures).len(),
        1,
        "no commit follows the failed re-check"
    );
    assert_eq!(head_reads(&captures), 2);
}

/// Three stale heads in a row are a `Conflict`: exactly three commits are
/// sent, each naming the head read just before it, and the caller is told
/// the commit was not applied.
#[tokio::test]
async fn three_stale_heads_are_a_conflict_after_exactly_three_commits() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        moving_head(&[HEAD_1, HEAD_2, HEAD_3]),
        absent_at(HEAD_1),
        absent_at(HEAD_2),
        absent_at(HEAD_3),
        route_status("POST", COMMIT, 412),
    ]);

    let err = write(&layer, FILE_PATH, bytes(HELLO), fail_if_exists())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Conflict);
    assert!(err.message().contains("not applied"), "{}", err.message());
    assert!(err.next_action().is_some());

    let captures = hub.hub_captures();
    let commits = commits(&captures);
    assert_eq!(commits.len(), 3, "{captures:?}");
    assert_eq!(
        commits
            .iter()
            .map(|commit| parent_commit(commit))
            .collect::<Vec<_>>(),
        vec![
            Some(HEAD_1.to_string()),
            Some(HEAD_2.to_string()),
            Some(HEAD_3.to_string())
        ]
    );
    assert_eq!(head_reads(&captures), 3);
}

// === A commit whose answer is lost ===

/// A commit whose answer is lost is never replayed. The head is read once,
/// the entry there is fetched once and, when it shows the written bytes at
/// the path, the write is the success it was: that entry, versioned by that
/// head. The entry is read without commit facts (`expand: false`), so the
/// result carries no `mtime` and no `hf.last-commit.*`.
#[tokio::test]
async fn a_commit_whose_answer_is_lost_but_landed_is_reported_as_success() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        Route::new("POST", COMMIT, unreadable_answer()),
        head(HEAD_2),
        entry_at(HEAD_2, FILE_PATH, HELLO_OID, 6),
    ]);

    let info = write(&layer, FILE_PATH, bytes(HELLO), WriteOptions::default())
        .await
        .unwrap()
        .info;
    assert_eq!(info.version.as_deref(), Some(HEAD_2));
    assert_eq!(info.etag.as_deref(), Some(HELLO_OID));
    assert_eq!(info.size, Some(6));
    assert_eq!(info.versioned_address, None);
    assert_eq!(info.mtime, None, "the reconciling lookup reads no date");
    assert_eq!(system_metadata(&info, "hf.last-commit.id"), None);
    assert_eq!(system_metadata(&info, "hf.last-commit.title"), None);

    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "the commit is never replayed");
    assert_eq!(
        head_reads(&captures),
        1,
        "the head is read once to reconcile"
    );
    let lookups = requests(&captures, "POST", &paths_info_at(HEAD_2));
    assert_eq!(
        lookups.len(),
        1,
        "the entry at the head is fetched once and reported directly"
    );
    assert_eq!(
        json_body(lookups[0]),
        json!({ "paths": [FILE_PATH], "expand": false })
    );
    assert_eq!(
        captures.len(),
        4,
        "preupload, commit, head, paths-info: {captures:?}"
    );
}

/// When the head does not show the written bytes after a lost answer, the
/// write is `CommitAmbiguous` with a next action, never `Transient`: a retry
/// wrapper must not replay a commit that may have landed.
#[tokio::test]
async fn a_commit_whose_answer_is_lost_and_is_not_at_the_head_is_commit_ambiguous() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        Route::new("POST", COMMIT, unreadable_answer()),
        head(HEAD_2),
        entry_at(HEAD_2, FILE_PATH, &git_blob_oid(b"someone else\n"), 13),
    ]);

    let err = write(&layer, FILE_PATH, bytes(HELLO), WriteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::CommitAmbiguous);
    assert!(err.next_action().is_some(), "{err:?}");
    assert!(err.message().contains(FILE_PATH), "{}", err.message());
    assert_eq!(commits(&hub.hub_captures()).len(), 1);

    // A reconcile that cannot even read the head is ambiguous too.
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        Route::new("POST", COMMIT, unreadable_answer()),
        route_status("GET", REVISION, 503),
    ]);
    let err = write(&layer, FILE_PATH, bytes(HELLO), WriteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::CommitAmbiguous);
    assert_eq!(commits(&hub.hub_captures()).len(), 1);
}

/// A guarded write whose commit answer is lost is `CommitAmbiguous` even
/// when the head holds its bytes. Two create-only writes of the same content
/// both find the path absent at `HEAD_1`; one commits `HEAD_2`, and the
/// other's commit naming `HEAD_1` is refused with a 412. When that refusal
/// is the answer that was lost, the head shows the winner's blob, identical
/// to the loser's, and crediting it would hand two callers one exclusive
/// create. The loser is told its fate is unknown, and the head is not even
/// consulted: nothing there can tell the two commits apart.
#[tokio::test]
async fn a_guarded_create_whose_answer_is_lost_is_ambiguous_even_when_the_head_holds_its_bytes() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        moving_head(&[HEAD_1, HEAD_2]),
        absent_at(HEAD_1),
        Route::new("POST", COMMIT, unreadable_answer()),
        // The winner's commit: the same bytes at the new head.
        entry_at(HEAD_2, FILE_PATH, HELLO_OID, 6),
    ]);

    let err = write(&layer, FILE_PATH, bytes(HELLO), fail_if_exists())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::CommitAmbiguous);
    assert!(err.message().contains(FILE_PATH), "{}", err.message());
    assert!(err.message().contains("concurrent"), "{}", err.message());
    assert!(err.next_action().is_some(), "{err:?}");

    let captures = hub.hub_captures();
    let commits = commits(&captures);
    assert_eq!(
        commits.len(),
        1,
        "the commit is never replayed: {captures:?}"
    );
    assert_eq!(parent_commit(commits[0]).as_deref(), Some(HEAD_1));
    assert_eq!(
        head_reads(&captures),
        1,
        "the head is read for the precondition only, never to credit the write"
    );
    assert!(
        requests(&captures, "POST", &paths_info_at(HEAD_2)).is_empty(),
        "the winner's entry is never read as this write's: {captures:?}"
    );
    assert_eq!(
        captures.len(),
        4,
        "preupload, head, paths-info, commit: {captures:?}"
    );
}

/// The same for a compare-and-swap: two replacements of the entry at
/// `HEAD_1` with the same bytes both pass `MatchEtag` there, and whichever
/// commit lost its 412 would otherwise be credited with the winner's blob.
#[tokio::test]
async fn a_guarded_replacement_whose_answer_is_lost_is_ambiguous_even_when_the_head_holds_its_bytes()
 {
    let current = git_blob_oid(b"older bytes\n");
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        moving_head(&[HEAD_1, HEAD_2]),
        entry_at(HEAD_1, FILE_PATH, &current, 12),
        Route::new("POST", COMMIT, unreadable_answer()),
        entry_at(HEAD_2, FILE_PATH, HELLO_OID, 6),
    ]);

    let err = write(&layer, FILE_PATH, bytes(HELLO), match_etag(&current))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::CommitAmbiguous);
    assert!(err.next_action().is_some(), "{err:?}");

    let captures = hub.hub_captures();
    let commits = commits(&captures);
    assert_eq!(commits.len(), 1, "{captures:?}");
    assert_eq!(parent_commit(commits[0]).as_deref(), Some(HEAD_1));
    assert_eq!(head_reads(&captures), 1);
    assert!(requests(&captures, "POST", &paths_info_at(HEAD_2)).is_empty());
    assert_eq!(captures.len(), 4, "{captures:?}");
}

/// A commit the Hub answers with any `5xx` is a lost answer too: the Hub's
/// gateways answer for a commit it may still be applying. The head is read
/// once, the entry there is fetched once, and when it shows the written
/// bytes the write is the success it was; the commit is never replayed.
#[tokio::test]
async fn a_commit_answered_5xx_is_reconciled_against_the_head() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        Route::new(
            "POST",
            COMMIT,
            json_response(504, &json!({ "error": "secret-text" })),
        ),
        head(HEAD_2),
        entry_at(HEAD_2, FILE_PATH, HELLO_OID, 6),
    ]);

    let info = write(&layer, FILE_PATH, bytes(HELLO), WriteOptions::default())
        .await
        .unwrap()
        .info;
    assert_eq!(info.version.as_deref(), Some(HEAD_2));
    assert_eq!(info.etag.as_deref(), Some(HELLO_OID));
    assert_eq!(info.size, Some(6));
    assert_eq!(info.versioned_address, None);

    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "the commit is never replayed");
    assert_eq!(head_reads(&captures), 1, "the head is read once");
    assert_eq!(
        requests(&captures, "POST", &paths_info_at(HEAD_2)).len(),
        1,
        "the entry at the head is fetched once"
    );
    assert_eq!(
        captures.len(),
        4,
        "preupload, commit, head, paths-info: {captures:?}"
    );

    // The head showing other bytes is `CommitAmbiguous` whatever the `5xx`,
    // never the retryable code the status maps to elsewhere; the message
    // names the status and never the body the Hub sent with it.
    for status in [500, 502, 503, 504] {
        hub.script_hub(vec![
            regular_preupload(FILE_PATH),
            Route::new(
                "POST",
                COMMIT,
                json_response(status, &json!({ "error": "secret-text" })),
            ),
            head(HEAD_2),
            entry_at(HEAD_2, FILE_PATH, &git_blob_oid(b"someone else\n"), 13),
        ]);
        let err = write(&layer, FILE_PATH, bytes(HELLO), WriteOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::CommitAmbiguous, "HTTP {status}");
        assert!(err.next_action().is_some(), "HTTP {status}: {err:?}");
        assert!(
            err.message().contains(FILE_PATH),
            "HTTP {status}: {}",
            err.message()
        );
        assert!(
            err.message().contains(&status.to_string()),
            "HTTP {status}: the message names the status: {}",
            err.message()
        );
        assert!(
            !err.message().contains("secret-text"),
            "HTTP {status} echoed the body: {}",
            err.message()
        );
        let captures = hub.hub_captures();
        assert_eq!(commits(&captures).len(), 1, "HTTP {status}");
        assert_eq!(head_reads(&captures), 1, "HTTP {status}");
        assert_eq!(
            requests(&captures, "POST", &paths_info_at(HEAD_2)).len(),
            1,
            "HTTP {status}"
        );
    }
}

/// A `2xx` commit answer this plugin cannot read, because its `commitOid`
/// is not a commit sha or its body is not JSON at all, is a lost answer,
/// not a failed write: the Hub recorded the commit, so it is reconciled
/// against the head and never replayed. The written blob at the head is the
/// success it was, versioned by that head; a foreign blob there is
/// `CommitAmbiguous`, and neither message echoes the body.
#[tokio::test]
async fn a_commit_success_the_plugin_cannot_read_is_reconciled_against_the_head() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        route_json("POST", COMMIT, 200, &json!({ "commitOid": "nope" })),
        head(HEAD_2),
        entry_at(HEAD_2, FILE_PATH, HELLO_OID, 6),
    ]);

    let info = write(&layer, FILE_PATH, bytes(HELLO), WriteOptions::default())
        .await
        .unwrap()
        .info;
    assert_eq!(info.version.as_deref(), Some(HEAD_2));
    assert_eq!(info.etag.as_deref(), Some(HELLO_OID));
    assert_eq!(info.size, Some(6));
    assert_eq!(info.versioned_address, None);

    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "the commit is never replayed");
    assert_eq!(head_reads(&captures), 1, "the head is read once");
    assert_eq!(
        requests(&captures, "POST", &paths_info_at(HEAD_2)).len(),
        1,
        "the entry at the head is fetched once"
    );
    assert_eq!(
        captures.len(),
        4,
        "preupload, commit, head, paths-info: {captures:?}"
    );

    // A success whose body is not JSON, with someone else's bytes at the
    // head, is ambiguous: the commit may still be the one that landed.
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        route_bytes("POST", COMMIT, 200, b"not json"),
        head(HEAD_2),
        entry_at(HEAD_2, FILE_PATH, &git_blob_oid(b"someone else\n"), 13),
    ]);
    let err = write(&layer, FILE_PATH, bytes(HELLO), WriteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::CommitAmbiguous);
    assert!(err.next_action().is_some(), "{err:?}");
    assert!(err.message().contains(FILE_PATH), "{}", err.message());
    assert!(
        !err.message().contains("not json"),
        "the body was echoed: {}",
        err.message()
    );
    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "{captures:?}");
    assert_eq!(head_reads(&captures), 1);
    assert_eq!(requests(&captures, "POST", &paths_info_at(HEAD_2)).len(), 1);
}

// === Refusals before any request ===

/// Everything a mutation is refused for before the wire is checked here: the
/// write and the delete both answer `Unsupported` with a next action, and
/// the Hub sees nothing.
async fn assert_mutations_unsupported_without_a_request(
    hub: &MockHub,
    layer: &LayerHandle,
    what: &str,
) {
    hub.script_hub(Vec::new());
    let err = write(layer, FILE_PATH, bytes(HELLO), WriteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Unsupported, "{what}: write");
    assert!(err.next_action().is_some(), "{what}: write guidance");
    let err = delete(layer, FILE_PATH, DeleteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Unsupported, "{what}: delete");
    assert!(err.next_action().is_some(), "{what}: delete guidance");
    assert_eq!(
        hub.hub_hits(),
        0,
        "{what}: the refusal precedes any request"
    );
}

/// A connection added without a token refuses `write` and `delete` in the
/// layer, before the body is touched (a stream that panics on its first
/// pull is never pulled) and before any request, with the next action that
/// names the repository as the root the token must be scoped to.
#[tokio::test]
async fn an_anonymous_connection_refuses_write_and_delete_before_the_body_or_the_wire() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, None).await;
    hub.script_hub(Vec::new());
    let next_action = "add the connection with a write-scoped token to modify the repository";

    let err = write(
        &layer,
        FILE_PATH,
        untouchable_stream(),
        WriteOptions::default(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Unsupported);
    assert_eq!(
        err.next_action(),
        Some(next_action),
        "the write's next action names the repository"
    );
    assert_eq!(hub.hub_hits(), 0);

    let err = delete(&layer, FILE_PATH, DeleteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Unsupported);
    assert_eq!(
        err.next_action(),
        Some(next_action),
        "the delete's next action names the repository"
    );
    assert_eq!(hub.hub_hits(), 0);

    assert_mutations_unsupported_without_a_request(&hub, &layer, "anonymous").await;
}

/// The refusal the layer answers an anonymous Storage Bucket connection:
/// the anonymous repository's guidance, `Unsupported` naming the missing
/// token and the operation, with the add-with-a-write-scoped-token next
/// action naming the bucket. A tokened bucket connection writes through
/// hf-xet instead; that path is pinned in `bucket_writes.rs`.
fn assert_anonymous_bucket_refusal(err: &Error, what: &str) {
    assert_eq!(err.code(), ErrorCode::Unsupported, "{what}");
    assert_eq!(
        err.message(),
        format!("this huggingface connection was added without a token, so it cannot {what}"),
        "{what}: names the missing token and the operation"
    );
    assert_eq!(
        err.next_action(),
        Some("add the connection with a write-scoped token to modify the Storage Bucket"),
        "{what}: the next action names the bucket"
    );
}

/// `write` (with a stream that panics on its first pull) and `delete` on a
/// bucket address, both refused with the missing-token guidance before the
/// body or the wire is touched.
async fn assert_bucket_mutations_refused(hub: &MockHub, layer: &LayerHandle) {
    hub.script_hub(Vec::new());
    let err = layer
        .write(
            Request::new(WriteRequest {
                address: bucket_address(FILE_PATH),
                body: untouchable_stream(),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_anonymous_bucket_refusal(&err, "write");
    let err = layer
        .delete(
            Request::new(DeleteRequest {
                address: bucket_address(FILE_PATH),
                options: DeleteOptions::default(),
            }),
            None,
        )
        .await
        .unwrap_err();
    assert_anonymous_bucket_refusal(&err, "delete");
    assert_eq!(hub.hub_hits(), 0, "the refusal precedes any request");
}

/// A Storage Bucket connection added without a token refuses `write` and
/// `delete` with the guidance an anonymous repository connection gets: the
/// missing token, and a write-scoped one to add, named for the bucket.
#[tokio::test]
async fn an_anonymous_bucket_connection_refuses_writes_with_the_missing_token_guidance() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    assert_bucket_mutations_refused(&hub, &layer).await;
}

/// `read_only` keeps a tokened connection on the read set: both mutations
/// are `Unsupported` before any request, whether the flag is a bool or its
/// text spelling.
#[tokio::test]
async fn a_read_only_connection_refuses_write_and_delete_without_a_request() {
    let hub = MockHub::start();
    for value in [ConfigValue::Bool(true), ConfigValue::String("true".into())] {
        let layer = repo_layer_with(&hub, Some(TOKEN), vec![("read_only", value.clone())]).await;
        assert_mutations_unsupported_without_a_request(&hub, &layer, &format!("{value:?}")).await;
    }
}

/// The connection's write gate is judged before the body is inspected: on a
/// `read_only` connection a `Body::LocalFile` is never opened, so a file
/// that does not exist still answers `Unsupported`, not `InvalidArgument`,
/// and the Hub sees nothing.
#[tokio::test]
async fn a_read_only_connection_never_opens_the_local_file() {
    let hub = MockHub::start();
    let layer = repo_layer_with(
        &hub,
        Some(TOKEN),
        vec![("read_only", ConfigValue::Bool(true))],
    )
    .await;
    hub.script_hub(Vec::new());
    let missing = std::env::temp_dir()
        .join(format!(
            "ovstorage-hf-repo-writes-read-only-{}",
            std::process::id()
        ))
        .join("absent.bin");

    let err = write(
        &layer,
        FILE_PATH,
        Body::LocalFile(missing),
        WriteOptions::default(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Unsupported);
    assert!(err.next_action().is_some());
    assert_eq!(hub.hub_hits(), 0);
}

/// A connection serving an immutable commit or a `refs/` name has no branch
/// to commit onto: both mutations are `Unsupported` before any request.
#[tokio::test]
async fn a_connection_on_a_commit_sha_or_a_git_ref_refuses_mutations_without_a_request() {
    let hub = MockHub::start();
    for revision in [HEAD_1, "refs/pr/1"] {
        let layer = repo_layer_with(
            &hub,
            Some(TOKEN),
            vec![("revision", ConfigValue::String(revision.into()))],
        )
        .await;
        assert_mutations_unsupported_without_a_request(&hub, &layer, revision).await;
    }
}

/// A streamed body is written on a connection that writes: a stream that
/// ends within the read-ahead is committed as its bytes are, on `write` and
/// on `write_stream` alike, with the preupload and the one inline commit a
/// `Body::Bytes` write of the same bytes sends. On a connection that does
/// not write it stays `Unsupported`, before a single chunk is pulled and
/// before any request.
#[tokio::test]
async fn a_stream_body_is_written_on_a_root_that_writes_and_refused_unpulled_on_the_others() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    for slot in ["write", "write_stream"] {
        hub.script_hub(vec![
            regular_preupload(FILE_PATH),
            commit_route(COMMIT_OID),
            committed_entry_at(COMMIT_OID, FILE_PATH, HELLO_OID, 6),
        ]);
        let request = Request::new(WriteRequest {
            address: repo_address(FILE_PATH),
            body: Body::Stream(BodyStream::from_iter(
                [b"hel".to_vec(), Vec::new(), b"lo\n".to_vec()]
                    .into_iter()
                    .map(Ok),
            )),
            options: WriteOptions::default(),
        });
        let written = if slot == "write" {
            layer.write(request, None).await
        } else {
            layer.write_stream(request, None).await
        };
        let info = written.unwrap_or_else(|err| panic!("{slot}: {err:?}")).info;
        assert_eq!(info.etag.as_deref(), Some(HELLO_OID), "{slot}");
        assert_eq!(info.size, Some(6), "{slot}");
        assert_eq!(info.version.as_deref(), Some(COMMIT_OID), "{slot}");

        let captures = hub.hub_captures();
        assert_eq!(
            captures.len(),
            3,
            "{slot}: preupload, commit, paths-info: {captures:?}"
        );
        assert_eq!(captures[0].path, PREUPLOAD, "{slot}");
        assert_eq!(
            json_body(&captures[0]),
            json!({ "files": [{ "path": FILE_PATH, "size": 6, "sample": base64(HELLO) }] }),
            "{slot}: the stream's real size and its leading bytes are classified"
        );
        assert_eq!(captures[1].path, COMMIT, "{slot}");
        assert_eq!(
            ndjson_lines(&captures[1]),
            vec![
                json!({ "key": "header", "value": {
                    "summary": "Upload docs/a.txt with ovstorage"
                } }),
                json!({ "key": "file", "value": {
                    "path": FILE_PATH, "content": base64(HELLO), "encoding": "base64"
                } }),
            ],
            "{slot}: the commit a bytes write of the same content sends"
        );
        assert_eq!(captures[2].path, paths_info_at(COMMIT_OID), "{slot}");
    }

    for (what, token, config) in [
        ("anonymous", None, Vec::new()),
        (
            "read_only",
            Some(TOKEN),
            vec![("read_only", ConfigValue::Bool(true))],
        ),
        (
            "a commit sha",
            Some(TOKEN),
            vec![("revision", ConfigValue::String(HEAD_1.into()))],
        ),
        (
            "a refs/ name",
            Some(TOKEN),
            vec![("revision", ConfigValue::String("refs/pr/1".into()))],
        ),
    ] {
        let hub = MockHub::start();
        let layer = repo_layer_with(&hub, token, config).await;
        hub.script_hub(Vec::new());
        let err = write(
            &layer,
            FILE_PATH,
            untouchable_stream(),
            WriteOptions::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unsupported, "{what}: write");
        let err = layer
            .write_stream(
                Request::new(WriteRequest {
                    address: repo_address(FILE_PATH),
                    body: untouchable_stream(),
                    options: WriteOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unsupported, "{what}: write_stream");
        assert_eq!(
            hub.hub_hits(),
            0,
            "{what}: the refusal precedes any request"
        );
    }
}

/// Everything before a commit is raced against the caller's token, so a
/// token that has already fired refuses `write` and `delete` with
/// `Cancelled` before the Hub is asked anything: the routes that would serve
/// both mutations stand ready and see no request.
#[tokio::test]
async fn a_cancelled_token_refuses_write_and_delete_before_any_request() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        entry_at("main", FILE_PATH, HELLO_OID, 6),
        commit_route(COMMIT_OID),
        committed_entry_at(COMMIT_OID, FILE_PATH, HELLO_OID, 6),
    ]);
    let cancel = CancellationToken::new();
    cancel.cancel();

    let err = layer
        .write(
            Request::new(WriteRequest {
                address: repo_address(FILE_PATH),
                body: bytes(HELLO),
                options: WriteOptions::default(),
            }),
            Some(cancel.clone()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Cancelled, "write: {err:?}");

    let err = layer
        .delete(
            Request::new(DeleteRequest {
                address: repo_address(FILE_PATH),
                options: DeleteOptions::default(),
            }),
            Some(cancel),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Cancelled, "delete: {err:?}");
    assert_eq!(hub.hub_hits(), 0, "a cancelled mutation sends nothing");
}

/// Cancellation stops at the send. A commit whose answer is still in flight
/// when the caller cancels is settled all the same: the write and the delete
/// report the committed outcome, never `Cancelled`, and exactly one commit
/// was sent. The Hub's answer is held by the test until the token has
/// fired, so the order is deterministic.
#[tokio::test]
async fn a_commit_in_flight_is_settled_even_when_the_caller_cancels() {
    // Write.
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    let gate = ovstorage_plugin_test::ResponseGate::new();
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        Route::held(
            "POST",
            COMMIT,
            json_response(200, &committed(COMMIT_OID)),
            &gate,
        ),
        committed_entry_at(COMMIT_OID, FILE_PATH, HELLO_OID, 6),
    ]);
    let cancel = CancellationToken::new();
    let in_flight = {
        let layer = layer.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            layer
                .write(
                    Request::new(WriteRequest {
                        address: repo_address(FILE_PATH),
                        body: bytes(HELLO),
                        options: WriteOptions::default(),
                    }),
                    Some(cancel),
                )
                .await
        })
    };
    let waiting = gate.clone();
    tokio::task::spawn_blocking(move || waiting.wait_requested())
        .await
        .unwrap();
    cancel.cancel();
    gate.release();
    let result = in_flight
        .await
        .unwrap()
        .expect("a sent commit is settled, not cancelled");
    assert_eq!(result.info.version.as_deref(), Some(COMMIT_OID));
    assert_eq!(commits(&hub.hub_captures()).len(), 1);

    // Delete.
    let gate = ovstorage_plugin_test::ResponseGate::new();
    hub.script_hub(vec![
        head(HEAD_1),
        entry_at(HEAD_1, FILE_PATH, HELLO_OID, 6),
        Route::held(
            "POST",
            COMMIT,
            json_response(200, &committed(COMMIT_OID)),
            &gate,
        ),
    ]);
    let cancel = CancellationToken::new();
    let in_flight = {
        let layer = layer.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            layer
                .delete(
                    Request::new(DeleteRequest {
                        address: repo_address(FILE_PATH),
                        options: DeleteOptions::default(),
                    }),
                    Some(cancel),
                )
                .await
        })
    };
    let waiting = gate.clone();
    tokio::task::spawn_blocking(move || waiting.wait_requested())
        .await
        .unwrap();
    cancel.cancel();
    gate.release();
    in_flight
        .await
        .unwrap()
        .expect("a sent delete commit is settled, not cancelled");
    assert_eq!(commits(&hub.hub_captures()).len(), 1);
}

/// Before the send, cancellation still wins: a token that fires while the
/// Hub is answering `preupload` ends the write with `Cancelled` and no commit
/// is ever sent, even though the commit route stands ready.
#[tokio::test]
async fn a_cancel_during_preparation_sends_no_commit() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    let gate = ovstorage_plugin_test::ResponseGate::new();
    hub.script_hub(vec![
        Route::held(
            "POST",
            PREUPLOAD,
            json_response(200, &preupload_answer(FILE_PATH, "regular", false, None)),
            &gate,
        ),
        commit_route(COMMIT_OID),
        committed_entry_at(COMMIT_OID, FILE_PATH, HELLO_OID, 6),
    ]);
    let cancel = CancellationToken::new();
    let in_flight = {
        let layer = layer.clone();
        let cancel = cancel.clone();
        tokio::spawn(async move {
            layer
                .write(
                    Request::new(WriteRequest {
                        address: repo_address(FILE_PATH),
                        body: bytes(HELLO),
                        options: WriteOptions::default(),
                    }),
                    Some(cancel),
                )
                .await
        })
    };
    let waiting = gate.clone();
    tokio::task::spawn_blocking(move || waiting.wait_requested())
        .await
        .unwrap();
    cancel.cancel();
    let err = in_flight.await.unwrap().unwrap_err();
    assert_eq!(err.code(), ErrorCode::Cancelled, "{err:?}");
    gate.release();
    assert!(
        commits(&hub.hub_captures()).is_empty(),
        "no commit after a cancelled preparation"
    );
}

/// A `?revision=` pin on the address names one version, which a mutation
/// cannot operate on: `InvalidArgument` for write and delete, before any
/// request.
#[tokio::test]
async fn a_revision_pin_on_the_address_is_invalid_argument_for_write_and_delete() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(Vec::new());

    for pinned in [
        "docs/a.txt?revision=main",
        "docs/a.txt?revision=refs%2Fpr%2F1",
    ] {
        let err = write(&layer, pinned, bytes(HELLO), WriteOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{pinned}");
        assert!(
            err.message().contains("pinned"),
            "{pinned}: {}",
            err.message()
        );
        let err = delete(&layer, pinned, DeleteOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{pinned}");
    }
    assert_eq!(hub.hub_hits(), 0);
}

/// The Hub stores no per-object user metadata, so a write that carries any
/// is `Unsupported` before any request; an empty map is not metadata.
#[tokio::test]
async fn user_metadata_is_unsupported_before_any_request() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(Vec::new());

    let mut metadata = UserMetadata::new();
    metadata.insert("owner".into(), "tester".into());
    let options = WriteOptions {
        user_metadata: Some(metadata),
        ..WriteOptions::default()
    };
    let err = write(&layer, FILE_PATH, bytes(HELLO), options)
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Unsupported);
    assert_eq!(hub.hub_hits(), 0);

    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        commit_route(COMMIT_OID),
        committed_entry_at(COMMIT_OID, FILE_PATH, HELLO_OID, 6),
    ]);
    let options = WriteOptions {
        user_metadata: Some(UserMetadata::new()),
        ..WriteOptions::default()
    };
    write(&layer, FILE_PATH, bytes(HELLO), options)
        .await
        .expect("an empty metadata map does not refuse the write");
}

/// A non-empty file is committed inline only on the Hub's `regular`
/// verdict. A classification this plugin does not recognise, and a preupload
/// answer that carries no `uploadMode` at all, are not read as permission:
/// both are `Internal` after the one preupload request, with the commit
/// route left untouched. A zero-byte file is a regular blob whatever the
/// Hub calls it, so the same unknown verdict on an empty body still commits
/// inline.
#[tokio::test]
async fn an_unrecognised_preupload_classification_is_refused_without_a_commit() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    for (what, answer) in [
        (
            "an unknown uploadMode",
            preupload_answer(FILE_PATH, "xet", false, None),
        ),
        (
            "no uploadMode",
            json!({ "files": [{ "path": FILE_PATH, "shouldIgnore": false }] }),
        ),
    ] {
        hub.script_hub(vec![
            route_json("POST", PREUPLOAD, 200, &answer),
            commit_route(COMMIT_OID),
            committed_entry_at(COMMIT_OID, FILE_PATH, HELLO_OID, 6),
        ]);

        let err = write(&layer, FILE_PATH, bytes(HELLO), WriteOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal, "{what}");
        assert!(
            err.message().contains("upload mode"),
            "{what}: {}",
            err.message()
        );
        let captures = hub.hub_captures();
        assert_eq!(
            captures.len(),
            1,
            "{what}: only the preupload: {captures:?}"
        );
        assert_eq!(captures[0].path, PREUPLOAD, "{what}");
        assert!(commits(&captures).is_empty(), "{what}");
    }

    hub.script_hub(vec![
        route_json(
            "POST",
            PREUPLOAD,
            200,
            &preupload_answer(FILE_PATH, "xet", false, None),
        ),
        commit_route(COMMIT_OID),
        committed_entry_at(COMMIT_OID, FILE_PATH, EMPTY_OID, 0),
    ]);
    let info = write(&layer, FILE_PATH, bytes(b""), WriteOptions::default())
        .await
        .expect("an empty file is a regular blob whatever the Hub calls it")
        .info;
    assert_eq!(info.size, Some(0));
    assert_eq!(info.etag.as_deref(), Some(EMPTY_OID));
    assert_eq!(info.version.as_deref(), Some(COMMIT_OID));
    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "{captures:?}");
    assert_eq!(
        ndjson_lines(&captures[1])[1],
        json!({ "key": "file", "value": {
            "path": FILE_PATH, "content": "", "encoding": "base64"
        } })
    );
}

/// A preupload answer that does not say whether the path is ignored is not
/// read as permission: an ignored path is one the Hub accepts the commit for
/// and then drops, so the write is `Internal` after the one preupload
/// request, and nothing is committed.
#[tokio::test]
async fn a_preupload_answer_without_an_ignore_classification_is_refused_without_a_commit() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        route_json(
            "POST",
            PREUPLOAD,
            200,
            &json!({ "files": [{ "path": FILE_PATH, "uploadMode": "regular" }] }),
        ),
        commit_route(COMMIT_OID),
        committed_entry_at(COMMIT_OID, FILE_PATH, HELLO_OID, 6),
    ]);

    let err = write(&layer, FILE_PATH, bytes(HELLO), WriteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Internal);
    assert!(
        err.message().contains("ignore classification"),
        "{}",
        err.message()
    );
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 1, "only the preupload: {captures:?}");
    assert!(commits(&captures).is_empty(), "{captures:?}");
}

/// A paths-info answer for some other path is refused rather than judged: a
/// precondition checked against the wrong object would permit a commit
/// against the one asked for. `Internal`, and nothing is committed.
#[tokio::test]
async fn a_paths_info_answer_for_another_path_is_refused_without_a_commit() {
    let current = git_blob_oid(b"older bytes\n");
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        regular_preupload(FILE_PATH),
        head(HEAD_1),
        entry_at(HEAD_1, "docs/b.txt", &current, 12),
        commit_route(COMMIT_OID),
    ]);

    let err = write(&layer, FILE_PATH, bytes(HELLO), fail_if_exists())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Internal);
    assert!(
        err.message().contains("different path"),
        "{}",
        err.message()
    );
    assert!(commits(&hub.hub_captures()).is_empty());
}

/// Only a file is judged by a precondition. An entry of a kind this plugin
/// does not recognise fails closed: neither `Fail` nor `MatchEtag` compares
/// against it, the write is `Internal`, and nothing is committed.
#[tokio::test]
async fn an_entry_of_an_unrecognised_kind_fails_the_precondition_closed() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    for (what, options) in [
        ("Fail", fail_if_exists()),
        ("MatchEtag", match_etag(HELLO_OID)),
    ] {
        hub.script_hub(vec![
            regular_preupload(FILE_PATH),
            head(HEAD_1),
            route_json(
                "POST",
                &paths_info_at(HEAD_1),
                200,
                &json!([{ "type": "symlink", "path": FILE_PATH, "oid": HELLO_OID }]),
            ),
            commit_route(COMMIT_OID),
        ]);

        let err = write(&layer, FILE_PATH, bytes(HELLO), options)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal, "{what}");
        assert!(
            err.message().contains("entry type"),
            "{what}: {}",
            err.message()
        );
        assert!(commits(&hub.hub_captures()).is_empty(), "{what}");
    }
}

/// A path the repository's ignore rules exclude is `InvalidArgument` after
/// the preupload says so, and nothing is committed.
#[tokio::test]
async fn an_ignored_path_is_invalid_argument_without_a_commit() {
    let path = ".DS_Store";
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![route_json(
        "POST",
        PREUPLOAD,
        200,
        &preupload_answer(path, "regular", true, None),
    )]);

    let err = write(&layer, path, bytes(b"junk"), WriteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 1, "only the preupload: {captures:?}");
    assert!(commits(&captures).is_empty());
}

/// A directory address (a trailing slash, or the repository root) is not a
/// file a commit can replace or remove: `InvalidArgument` for write and
/// delete, before any request.
#[tokio::test]
async fn a_directory_address_is_invalid_argument_for_write_and_delete_without_a_request() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(Vec::new());

    for directory in ["docs/", ""] {
        let err = write(&layer, directory, bytes(HELLO), WriteOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{directory:?}");
        assert!(
            err.message().contains("directory"),
            "{directory:?}: {}",
            err.message()
        );
        let err = delete(&layer, directory, DeleteOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{directory:?}");
    }
    assert_eq!(hub.hub_hits(), 0);
}

// === Delete ===

/// Deleting a path the branch does not have is an idempotent success: one
/// head read, one paths-info at that head, no commit.
#[tokio::test]
async fn deleting_a_missing_path_succeeds_without_a_commit() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![head(HEAD_1), absent_at(HEAD_1)]);

    delete(&layer, FILE_PATH, DeleteOptions::default())
        .await
        .unwrap();
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 2, "head, paths-info: {captures:?}");
    assert_eq!(captures[0].method, "GET");
    assert_eq!(captures[0].path, REVISION);
    assert_eq!(captures[1].method, "POST");
    assert_eq!(captures[1].path, paths_info_at(HEAD_1));
    assert!(requests(&captures, "POST", PATHS_INFO_MAIN).is_empty());
    assert_eq!(
        json_body(&captures[1]),
        json!({ "paths": [FILE_PATH], "expand": false })
    );
    assert_bearer_on_every_request(&hub);
}

/// Deleting a file is one NDJSON commit with a `deletedFile` line under the
/// default summary, naming the head the file was found at as `parentCommit`
/// without any `if_match`; the commit carries the bearer.
#[tokio::test]
async fn deleting_a_file_sends_one_deleted_file_commit_with_the_default_summary() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        head(HEAD_1),
        entry_at(HEAD_1, FILE_PATH, HELLO_OID, 6),
        commit_route(COMMIT_OID),
    ]);

    delete(&layer, FILE_PATH, DeleteOptions::default())
        .await
        .unwrap();
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 3, "head, paths-info, commit: {captures:?}");
    assert_eq!(captures[0].path, REVISION);
    assert_eq!(captures[1].path, paths_info_at(HEAD_1));
    let commit = &captures[2];
    assert_eq!(commit.method, "POST");
    assert_eq!(commit.path, COMMIT);
    assert_eq!(commit.header("content-type"), Some("application/x-ndjson"));
    assert_eq!(
        ndjson_lines(commit),
        vec![
            json!({ "key": "header", "value": {
                "summary": "Delete docs/a.txt with ovstorage", "parentCommit": HEAD_1
            } }),
            json!({ "key": "deletedFile", "value": { "path": FILE_PATH } }),
        ]
    );
    assert_eq!(parent_commit(commit).as_deref(), Some(HEAD_1));
    assert_bearer_on_every_request(&hub);
}

/// Deleting a path that is a directory is `InvalidArgument`: a file delete
/// cannot remove a tree, and no commit is sent.
#[tokio::test]
async fn deleting_a_directory_is_invalid_argument_without_a_commit() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        head(HEAD_1),
        route_json(
            "POST",
            &paths_info_at(HEAD_1),
            200,
            &json!([directory_entry("docs")]),
        ),
    ]);

    let err = delete(&layer, "docs", DeleteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 2, "head, paths-info: {captures:?}");
    assert!(commits(&captures).is_empty());
}

/// An unguarded delete inspects its destination too, and an entry of a kind
/// this plugin does not recognise is refused there: a `deletedFile` is never
/// sent at an object the plugin cannot tell from a tree. The delete is
/// `Internal` and nothing is committed.
#[tokio::test]
async fn deleting_an_entry_of_an_unrecognised_kind_is_refused_without_a_commit() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        head(HEAD_1),
        route_json(
            "POST",
            &paths_info_at(HEAD_1),
            200,
            &json!([{ "type": "symlink", "path": FILE_PATH, "oid": HELLO_OID }]),
        ),
        commit_route(COMMIT_OID),
    ]);

    let err = delete(&layer, FILE_PATH, DeleteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Internal);
    assert!(err.message().contains("entry type"), "{}", err.message());
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 2, "head, paths-info: {captures:?}");
    assert!(commits(&captures).is_empty());
}

/// A delete with `if_match` judges the etag at the head it reads first and
/// commits naming that head as `parentCommit`, like every delete.
#[tokio::test]
async fn a_guarded_delete_names_the_head_it_checked_as_parent_commit() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        head(HEAD_1),
        entry_at(HEAD_1, FILE_PATH, HELLO_OID, 6),
        commit_route(COMMIT_OID),
    ]);

    delete(&layer, FILE_PATH, if_match(HELLO_OID))
        .await
        .unwrap();
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 3, "head, paths-info, commit: {captures:?}");
    assert_eq!(captures[0].path, REVISION);
    assert_eq!(captures[1].path, paths_info_at(HEAD_1));
    assert!(requests(&captures, "POST", PATHS_INFO_MAIN).is_empty());
    assert_eq!(
        ndjson_lines(&captures[2]),
        vec![
            json!({ "key": "header", "value": {
                "summary": "Delete docs/a.txt with ovstorage", "parentCommit": HEAD_1
            } }),
            json!({ "key": "deletedFile", "value": { "path": FILE_PATH } }),
        ]
    );
}

/// A guarded delete whose etag does not match is `PreconditionFailed` with
/// the current etag, and a guarded delete of a missing path is already its
/// own post-condition, so it succeeds; neither sends a commit.
#[tokio::test]
async fn a_guarded_delete_with_a_stale_etag_is_precondition_failed_without_a_commit() {
    let current = git_blob_oid(b"older bytes\n");
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        head(HEAD_1),
        entry_at(HEAD_1, FILE_PATH, &current, 12),
    ]);

    let err = delete(&layer, FILE_PATH, if_match("stale-etag"))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::PreconditionFailed);
    assert_eq!(
        err.context(),
        Some(&ErrorContext::Identity {
            new_etag: Some(current),
        })
    );
    assert!(commits(&hub.hub_captures()).is_empty());

    hub.script_hub(vec![head(HEAD_1), absent_at(HEAD_1)]);
    delete(&layer, FILE_PATH, if_match(HELLO_OID))
        .await
        .expect("an absent path already satisfies a guarded delete");
    let captures = hub.hub_captures();
    assert!(commits(&captures).is_empty());
    assert_eq!(captures.len(), 2, "head, then paths-info: {captures:?}");
}

/// A 412 on a guarded delete's `parentCommit` re-reads the head, judges the
/// etag there again, and re-commits naming the new head; the delete
/// succeeds on the second commit.
#[tokio::test]
async fn a_guarded_delete_with_a_stale_parent_commit_is_rechecked_and_committed_again() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        moving_head(&[HEAD_1, HEAD_2]),
        entry_at(HEAD_1, FILE_PATH, HELLO_OID, 6),
        entry_at(HEAD_2, FILE_PATH, HELLO_OID, 6),
        Route::sequence(
            "POST",
            COMMIT,
            vec![
                status_response(412),
                json_response(200, &committed(COMMIT_OID)),
            ],
        ),
    ]);

    delete(&layer, FILE_PATH, if_match(HELLO_OID))
        .await
        .unwrap();
    let captures = hub.hub_captures();
    assert_eq!(
        head_reads(&captures),
        2,
        "the head is re-read after the 412"
    );
    assert_eq!(requests(&captures, "POST", &paths_info_at(HEAD_1)).len(), 1);
    assert_eq!(
        requests(&captures, "POST", &paths_info_at(HEAD_2)).len(),
        1,
        "the etag is judged again at the new head"
    );
    let commits = commits(&captures);
    assert_eq!(commits.len(), 2);
    assert_eq!(parent_commit(commits[0]).as_deref(), Some(HEAD_1));
    assert_eq!(parent_commit(commits[1]).as_deref(), Some(HEAD_2));
}

/// A guarded delete whose path is gone at the re-read head already has its
/// post-condition: a success after the one commit the 412 refused.
#[tokio::test]
async fn a_guarded_delete_whose_path_vanished_at_the_new_head_is_a_success() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        moving_head(&[HEAD_1, HEAD_2]),
        entry_at(HEAD_1, FILE_PATH, HELLO_OID, 6),
        absent_at(HEAD_2),
        route_status("POST", COMMIT, 412),
    ]);

    delete(&layer, FILE_PATH, if_match(HELLO_OID))
        .await
        .unwrap();
    let captures = hub.hub_captures();
    let commits = commits(&captures);
    assert_eq!(commits.len(), 1, "{captures:?}");
    assert_eq!(parent_commit(commits[0]).as_deref(), Some(HEAD_1));
    assert_eq!(head_reads(&captures), 2);
    assert_eq!(requests(&captures, "POST", &paths_info_at(HEAD_2)).len(), 1);
}

/// The race every delete's `parentCommit` exists for. The file is found at
/// head `H1` and the one commit names `H1`; another writer has since
/// replaced the file with a populated directory, so the Hub answers `412`.
/// The re-arm reads the new head, finds a directory at the path and refuses
/// with `InvalidArgument`: a `deletedFile` line sent without a parent would
/// have removed that whole tree. No second commit is sent, even though the
/// commit route stands ready to accept one.
#[tokio::test]
async fn an_unguarded_delete_whose_path_became_a_directory_at_a_new_head_is_refused() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        moving_head(&[HEAD_1, HEAD_2]),
        entry_at(HEAD_1, FILE_PATH, HELLO_OID, 6),
        route_json(
            "POST",
            &paths_info_at(HEAD_2),
            200,
            &json!([directory_entry(FILE_PATH)]),
        ),
        Route::sequence(
            "POST",
            COMMIT,
            vec![
                status_response(412),
                json_response(200, &committed(COMMIT_OID)),
            ],
        ),
    ]);

    let err = delete(&layer, FILE_PATH, DeleteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument, "{err:?}");
    assert_eq!(err.message(), "delete target is a directory");

    let captures = hub.hub_captures();
    let sent = commits(&captures);
    assert_eq!(
        sent.len(),
        1,
        "the refused commit is never re-sent: {captures:?}"
    );
    assert_eq!(parent_commit(sent[0]).as_deref(), Some(HEAD_1));
    assert_eq!(
        captures
            .iter()
            .map(|capture| format!("{} {}", capture.method, capture.path))
            .collect::<Vec<_>>(),
        vec![
            format!("GET {REVISION}"),
            format!("POST {}", paths_info_at(HEAD_1)),
            format!("POST {COMMIT}"),
            format!("GET {REVISION}"),
            format!("POST {}", paths_info_at(HEAD_2)),
        ],
        "head, paths-info at it, the refused commit, the new head, paths-info at it"
    );
}

/// Three stale heads in a row on a delete are a `Conflict`: exactly three
/// commits are sent, each naming the head read just before it, and the
/// caller is told the commit was not applied.
#[tokio::test]
async fn three_stale_heads_on_a_delete_are_a_conflict() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        moving_head(&[HEAD_1, HEAD_2, HEAD_3]),
        entry_at(HEAD_1, FILE_PATH, HELLO_OID, 6),
        entry_at(HEAD_2, FILE_PATH, HELLO_OID, 6),
        entry_at(HEAD_3, FILE_PATH, HELLO_OID, 6),
        Route::sequence(
            "POST",
            COMMIT,
            (0..3).map(|_| status_response(412)).collect(),
        ),
    ]);

    let err = delete(&layer, FILE_PATH, if_match(HELLO_OID))
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Conflict);
    assert!(err.message().contains("not applied"), "{}", err.message());
    assert!(err.next_action().is_some());

    let captures = hub.hub_captures();
    let commits = commits(&captures);
    assert_eq!(commits.len(), 3, "{captures:?}");
    assert_eq!(
        commits
            .iter()
            .map(|commit| parent_commit(commit))
            .collect::<Vec<_>>(),
        vec![
            Some(HEAD_1.to_string()),
            Some(HEAD_2.to_string()),
            Some(HEAD_3.to_string())
        ]
    );
    assert_eq!(head_reads(&captures), 3);
}

/// A delete commit the Hub answers `404` with `x-error-code: EntryNotFound`
/// is a success (the entry was already gone); a plain `404` stays
/// `NotFound`.
#[tokio::test]
async fn a_delete_commit_answering_entry_not_found_is_a_success() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        head(HEAD_1),
        entry_at(HEAD_1, FILE_PATH, HELLO_OID, 6),
        Route::new(
            "POST",
            COMMIT,
            with_header(status_response(404), "x-error-code", "EntryNotFound"),
        ),
    ]);
    delete(&layer, FILE_PATH, DeleteOptions::default())
        .await
        .unwrap();
    assert_eq!(commits(&hub.hub_captures()).len(), 1);

    hub.script_hub(vec![
        head(HEAD_1),
        entry_at(HEAD_1, FILE_PATH, HELLO_OID, 6),
        route_status("POST", COMMIT, 404),
    ]);
    let err = delete(&layer, FILE_PATH, DeleteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::NotFound);
}

/// A delete whose commit answer is lost is reconciled against the head: the
/// path gone is a success, the path still there is `CommitAmbiguous`, and
/// the commit is never replayed either way.
#[tokio::test]
async fn a_delete_whose_commit_answer_is_lost_is_reconciled_against_the_head() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        moving_head(&[HEAD_1, HEAD_2]),
        entry_at(HEAD_1, FILE_PATH, HELLO_OID, 6),
        Route::new("POST", COMMIT, unreadable_answer()),
        absent_at(HEAD_2),
    ]);
    delete(&layer, FILE_PATH, DeleteOptions::default())
        .await
        .unwrap();
    let captures = hub.hub_captures();
    let sent = commits(&captures);
    assert_eq!(sent.len(), 1, "{captures:?}");
    assert_eq!(parent_commit(sent[0]).as_deref(), Some(HEAD_1));
    assert_eq!(
        head_reads(&captures),
        2,
        "the head judged before the commit, then the head reconciled against"
    );
    assert_eq!(requests(&captures, "POST", &paths_info_at(HEAD_2)).len(), 1);

    hub.script_hub(vec![
        moving_head(&[HEAD_1, HEAD_2]),
        entry_at(HEAD_1, FILE_PATH, HELLO_OID, 6),
        Route::new("POST", COMMIT, unreadable_answer()),
        entry_at(HEAD_2, FILE_PATH, HELLO_OID, 6),
    ]);
    let err = delete(&layer, FILE_PATH, DeleteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::CommitAmbiguous);
    assert!(err.next_action().is_some());
    assert_eq!(commits(&hub.hub_captures()).len(), 1);
}

/// A delete commit the Hub answers with a `5xx` is a lost answer, reconciled
/// against the head: the path gone is a success, the path still there is
/// `CommitAmbiguous` whose message never carries the body, and the commit
/// is never replayed either way.
#[tokio::test]
async fn a_delete_answered_5xx_is_reconciled_against_the_head() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    hub.script_hub(vec![
        moving_head(&[HEAD_1, HEAD_2]),
        entry_at(HEAD_1, FILE_PATH, HELLO_OID, 6),
        Route::new(
            "POST",
            COMMIT,
            json_response(503, &json!({ "error": "secret-text" })),
        ),
        absent_at(HEAD_2),
    ]);
    delete(&layer, FILE_PATH, DeleteOptions::default())
        .await
        .unwrap();
    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "{captures:?}");
    assert_eq!(head_reads(&captures), 2);
    assert_eq!(requests(&captures, "POST", &paths_info_at(HEAD_1)).len(), 1);
    assert_eq!(requests(&captures, "POST", &paths_info_at(HEAD_2)).len(), 1);
    assert_eq!(
        captures.len(),
        5,
        "head, paths-info, commit, head, paths-info: {captures:?}"
    );

    hub.script_hub(vec![
        moving_head(&[HEAD_1, HEAD_2]),
        entry_at(HEAD_1, FILE_PATH, HELLO_OID, 6),
        Route::new(
            "POST",
            COMMIT,
            json_response(503, &json!({ "error": "secret-text" })),
        ),
        entry_at(HEAD_2, FILE_PATH, HELLO_OID, 6),
    ]);
    let err = delete(&layer, FILE_PATH, DeleteOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::CommitAmbiguous);
    assert!(err.next_action().is_some(), "{err:?}");
    assert!(err.message().contains("503"), "{}", err.message());
    assert!(
        !err.message().contains("secret-text"),
        "the body was echoed: {}",
        err.message()
    );
    assert_eq!(commits(&hub.hub_captures()).len(), 1);
}

// === The status map ===

/// The Hub's refusals of a commit map to the documented codes: 400 and 422
/// are `InvalidArgument`, 409 is `Conflict`, 413 is `Unsupported` (a backend
/// limit); the message names the status and never echoes the response body.
#[tokio::test]
async fn hub_commit_statuses_map_to_the_documented_codes_without_echoing_the_body() {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    for (status, code) in [
        (400, ErrorCode::InvalidArgument),
        (409, ErrorCode::Conflict),
        (413, ErrorCode::Unsupported),
        (422, ErrorCode::InvalidArgument),
    ] {
        hub.script_hub(vec![
            regular_preupload(FILE_PATH),
            Route::new(
                "POST",
                COMMIT,
                json_response(status, &json!({ "error": "secret-text" })),
            ),
        ]);
        let err = write(&layer, FILE_PATH, bytes(HELLO), WriteOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.code(), code, "HTTP {status}");
        assert!(
            err.message().contains(&status.to_string()),
            "HTTP {status}: {}",
            err.message()
        );
        assert!(
            !err.message().contains("secret-text"),
            "HTTP {status} echoed the body: {}",
            err.message()
        );
        assert_eq!(commits(&hub.hub_captures()).len(), 1, "HTTP {status}");
    }
}
