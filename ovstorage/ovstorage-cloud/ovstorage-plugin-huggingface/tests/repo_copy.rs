// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Repository `copy` and `rename` through the Hugging Face layer, driven
//! against a mock Hub: the bits a tokened branch repository advertises for
//! them, the connections that refuse both before any request, the wire of
//! one judgement (the branch head, the source lookup, one lookup of the
//! destination together with every directory path above it, one `preupload`
//! for the ignore classification) and of the single commit that follows it,
//! which names the judged head as `parentCommit` whatever the options. A
//! rename is one `file` line carrying the destination as `path` and the
//! source as `oldPath`, preceded by a `deletedFile` line only when a file is
//! at the destination. A copy of an LFS file is one `lfsFile` line naming
//! the source's object, with no batch call and no upload; a copy of a
//! regular file is declined with `Unsupported` after two reads.
//!
//! The suite also pins how `if_source` and `if_dest` are judged at the
//! head, how a `412`, an occupied-path `409` and an `EntryNotFound` `404`
//! are handled on a moved and on an unmoved head, that a commit the Hub
//! refused and a lookup it refused are never answered `Unsupported`, that no
//! answer is retryable while a commit's fate is unknown, how a lost commit
//! answer is settled, where cancellation is honoured, and that no message
//! carries the Hub's text.
//!
//! The Hub's answers are the shapes [`support::repo_hub`] spells.

use std::time::Duration;

use ovstorage_plugin::{
    CancellationToken, Capabilities, ChecksumAlgorithm, ConfigValue, CopyOptions, CopyRequest,
    Error, ErrorCode, ErrorContext, EtagStrength, Extensions, IfDestExists, LayerHandle,
    ObjectKind, RenameOptions, RenameRequest, Request, Result, Url, WriteResult, WriteStep,
    address,
};
use ovstorage_plugin_huggingface::repository_write_capabilities;
use ovstorage_plugin_test::{CapturedRequest, ResponseGate, Route, ScriptedResponse};
use ovstorage_test_log::ProcessLogs;
use serde_json::{Value, json};

mod support;
use support::mock_hub::{
    BUCKET_BATCH, BUCKET_CONFIG, BUCKET_PATHS_INFO, MockHub, REPO_CONFIG, add_connection,
    batch_result_json, bucket_address, bucket_file_entry, connection_request, empty_layer,
    json_body, json_response, lfs_file_entry, ndjson_lines, repo_address, repo_layer,
    repo_layer_with, route_json, status_response, timestamp, token_bundle, with_header,
    with_last_commit,
};
use support::repo_hub::{
    API, COMMIT, COMMIT_DATE, COMMIT_OID, HEAD_1, HEAD_2, HEAD_3, PREUPLOAD, REVISION, TOKEN,
    assert_bearer_on_every_request, binary, classified, commit_answers, commits, directory_entry,
    directory_entry_sized, file_entry, head, head_reads, hook_crashed, ignored, invalid_change,
    invalid_name, landed, lookup_paths, lookups, missing, moving_head, no_object, no_object_text,
    occupied, parent_commit, paths_info_at, preupload_answers, preuploads, refusal, stale_parent,
    tag_refused, unreadable_answer, wire,
};

// === The fixture ===

/// The source of every transfer here, and its destination: two directory
/// paths lie above the destination, so its lookup is seen to name them.
const SRC: &str = "data/a.bin";
const DST: &str = "out/sub/b.bin";
/// The git blob id and size the source carries as a regular file.
const REGULAR_OID: &str = "4a58007052a65fbc2fc3f910f2855f45a4058e74";
const REGULAR_SIZE: u64 = 6;
/// The pointer blob id, content sha256 and size the source carries as an
/// LFS file.
const POINTER_OID: &str = "a90a93e23653a7daa1ca077d0ec2c86e551dfef8";
const SHA: &str = "bdbaf41c85703a8fb6f254bf5b580d8472612a16a2c99123a02ac4be764984db";
const SIZE: u64 = 204_800;
/// What another file at the destination carries: a regular file's blob id,
/// and an LFS file's pointer blob id and content sha256.
const OTHER_OID: &str = "c291bec7db54132df96e360db7828043ac277a24";
const OTHER_SIZE: u64 = 10;
const OTHER_POINTER_OID: &str = "5c3be658b00244d22cc14e6782d052818ef4e779";
const OTHER_SHA: &str = "0b3dce04b8879aee26e7521ee6f62f61124e4a1fdf64d2ff7ed0e089144226ad";
/// A well-formed etag no entry here carries.
const STALE: &str = "0000000000000000000000000000000000000000";
/// A commit a copy source is pinned to, and a fourth branch head.
const PIN: &str = "0123456789abcdef0123456789abcdef01234567";
const HEAD_4: &str = "4444444444444444444444444444444444444444";
/// How long a call that must return while the Hub still holds an answer is
/// waited for before the test fails.
const RETURN_BACKSTOP: Duration = Duration::from_secs(30);

fn regular_source() -> Value {
    file_entry(SRC, REGULAR_OID, REGULAR_SIZE)
}

fn lfs_source() -> Value {
    lfs_file_entry(SRC, POINTER_OID, SHA, SIZE)
}

/// The two directories above [`DST`], as a destination lookup answers them
/// when the destination itself is absent.
fn parents() -> Vec<Value> {
    vec![directory_entry("out"), directory_entry("out/sub")]
}

/// A destination lookup's answer when `entry` is at [`DST`]: the entry,
/// then the two directories, the order the request names the paths in.
fn at_destination(entry: Value) -> Vec<Value> {
    let mut answer = vec![entry];
    answer.extend(parents());
    answer
}

/// Another regular file at the destination.
fn regular_destination() -> Value {
    file_entry(DST, OTHER_OID, OTHER_SIZE)
}

/// An LFS file at the destination whose content is `sha256`.
fn lfs_destination(sha256: &str) -> Value {
    lfs_file_entry(DST, OTHER_POINTER_OID, sha256, SIZE)
}

/// The destination of a landed copy as the read-back at [`COMMIT_OID`]
/// answers it: the LFS entry with that commit as its last.
fn copied_entry(path: &str) -> Value {
    with_last_commit(
        lfs_file_entry(path, OTHER_POINTER_OID, SHA, SIZE),
        COMMIT_OID,
        &format!("Copy {SRC} to {path} with ovstorage"),
        COMMIT_DATE,
    )
}

/// `POST paths-info/{COMMIT_OID}` answering the copied destination: the
/// read-back a landed copy makes. A rename never asks it.
fn read_back() -> Route {
    lookups(COMMIT_OID, vec![vec![copied_entry(DST)]])
}

/// The routes of one judgement at [`HEAD_1`] on a branch that does not
/// move: the head, the source lookup answering `source`, the destination
/// lookup answering `destination`, and a classification that excludes
/// nothing.
fn judgement(source: Value, destination: Vec<Value>) -> Vec<Route> {
    vec![
        head(HEAD_1),
        lookups(HEAD_1, vec![vec![source], destination]),
        preupload_answers(vec![classified(DST, HEAD_1)]),
    ]
}

/// `first` followed by `more`.
fn routes<const N: usize>(first: Vec<Route>, more: [Route; N]) -> Vec<Route> {
    first.into_iter().chain(more).collect()
}

/// A mock Hub and a layer with one tokened repository connection on `main`.
async fn connected() -> (MockHub, LayerHandle) {
    let hub = MockHub::start();
    let layer = repo_layer(&hub, Some(TOKEN)).await;
    (hub, layer)
}

// === Layer calls ===

/// What a copy and a rename take beside their two addresses.
#[derive(Clone, Debug, Default)]
struct Options {
    if_source: Option<String>,
    if_dest: IfDestExists,
    message: Option<String>,
}

fn overwrite() -> Options {
    Options::default()
}

fn fail() -> Options {
    Options {
        if_dest: IfDestExists::Fail,
        ..Options::default()
    }
}

fn match_etag(etag: &str) -> Options {
    Options {
        if_dest: IfDestExists::MatchEtag(etag.to_string()),
        ..Options::default()
    }
}

fn if_source(etag: &str) -> Options {
    Options {
        if_source: Some(etag.to_string()),
        ..Options::default()
    }
}

fn with_message(message: &str) -> Options {
    Options {
        message: Some(message.to_string()),
        ..Options::default()
    }
}

/// The result of a copy that completed.
fn done(step: WriteStep) -> WriteResult {
    match step {
        WriteStep::Done(result) => result,
        other => panic!("a repository copy completes in one step: {other:?}"),
    }
}

/// The two-address operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

    /// The source entry the operation commits natively: an LFS file for a
    /// copy, a regular file for a rename.
    fn source(self) -> Value {
        match self {
            Self::Copy => lfs_source(),
            Self::Rename => regular_source(),
        }
    }

    /// The size of [`Self::source`].
    fn source_size(self) -> u64 {
        match self {
            Self::Copy => SIZE,
            Self::Rename => REGULAR_SIZE,
        }
    }

    /// The summary a commit of [`SRC`] to [`DST`] carries without a message.
    fn default_summary(self) -> String {
        match self {
            Self::Copy => format!("Copy {SRC} to {DST} with ovstorage"),
            Self::Rename => format!("Rename {SRC} to {DST} with ovstorage"),
        }
    }

    /// The lines that follow the header in a commit of [`Self::source`] to
    /// [`DST`]. A copy is one `lfsFile` line whatever is at the destination.
    /// A rename is one `file` line with exactly `path` and `oldPath`, after
    /// a `deletedFile` line for the destination when a file is there.
    fn lines(self, file_at_destination: bool) -> Vec<Value> {
        match self {
            Self::Copy => vec![json!({
                "key": "lfsFile",
                "value": { "path": DST, "algo": "sha256", "oid": SHA, "size": SIZE },
            })],
            Self::Rename => {
                let mut lines = Vec::new();
                if file_at_destination {
                    lines.push(json!({ "key": "deletedFile", "value": { "path": DST } }));
                }
                lines.push(json!({ "key": "file", "value": { "path": DST, "oldPath": SRC } }));
                lines
            }
        }
    }

    /// Run the operation; a copy answers the result it lands, a rename
    /// nothing.
    async fn run(
        self,
        layer: &LayerHandle,
        source: Url,
        destination: Url,
        options: Options,
        cancel: Option<CancellationToken>,
    ) -> Result<Option<WriteResult>> {
        let Options {
            if_source,
            if_dest,
            message,
        } = options;
        match self {
            Self::Copy => layer
                .copy(
                    Request::new(CopyRequest {
                        source,
                        destination,
                        options: CopyOptions {
                            if_source,
                            if_dest,
                            message,
                        },
                    }),
                    cancel,
                )
                .await
                .map(|step| Some(done(step))),
            Self::Rename => layer
                .rename(
                    Request::new(RenameRequest {
                        source,
                        destination,
                        options: RenameOptions {
                            if_source,
                            if_dest,
                            message,
                        },
                    }),
                    cancel,
                )
                .await
                .map(|()| None),
        }
    }

    /// [`Self::run`] of [`SRC`] to [`DST`] without a cancellation token.
    async fn transfer(self, layer: &LayerHandle, options: Options) -> Result<Option<WriteResult>> {
        self.run(layer, repo_address(SRC), repo_address(DST), options, None)
            .await
    }

    /// [`Self::run`] between two addresses with no option set.
    async fn plain(self, layer: &LayerHandle, source: Url, destination: Url) -> Result<()> {
        self.run(layer, source, destination, overwrite(), None)
            .await
            .map(|_| ())
    }
}

async fn root_capabilities(layer: &LayerHandle) -> Capabilities {
    layer
        .root_info_for(&repo_address(""), &Extensions::default(), None)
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

/// The outcome of a spawned operation, waited for no longer than
/// [`RETURN_BACKSTOP`].
async fn outcome_of(
    running: tokio::task::JoinHandle<Result<Option<WriteResult>>>,
    what: &str,
) -> Result<Option<WriteResult>> {
    tokio::time::timeout(RETURN_BACKSTOP, running)
        .await
        .unwrap_or_else(|_| panic!("{what}: the operation returns"))
        .expect("the operation did not panic")
}

/// `op` of [`SRC`] to [`DST`] on its own task, with `cancel` as its token.
fn spawned(
    op: Op,
    layer: &LayerHandle,
    options: Options,
    cancel: &CancellationToken,
) -> tokio::task::JoinHandle<Result<Option<WriteResult>>> {
    let layer = layer.clone();
    let cancel = cancel.clone();
    tokio::spawn(async move {
        op.run(
            &layer,
            repo_address(SRC),
            repo_address(DST),
            options,
            Some(cancel),
        )
        .await
    })
}

// === What the plugin says, spelled here independently of it ===

fn fresh_object_text(op: Op) -> String {
    format!(
        "Hugging Face destination already exists and the {} asked for a fresh object",
        op.name()
    )
}

fn occupied_text(op: Op) -> String {
    format!(
        "Hugging Face refused the {}: it reports the destination path as occupied (HTTP 409), \
         which the lookup at the same branch head did not show; nothing was committed",
        op.name()
    )
}

fn occupied_next_action(op: Op) -> String {
    format!(
        "stat the destination and the paths above it on the branch, then repeat the {}",
        op.name()
    )
}

fn busy_text(op: Op) -> String {
    format!(
        "Hugging Face branch head moved 3 times during the {}; the commit was not applied",
        op.name()
    )
}

fn busy_next_action(op: Op) -> String {
    format!("repeat the {} when the branch is quieter", op.name())
}

/// The message of a lost answer the branch head does not show; `lost` is
/// the sentence of what was lost.
fn lost_text(op: Op, lost: &str) -> String {
    format!(
        "Hugging Face {} of '{SRC}' to '{DST}' may or may not have been committed: the commit \
         answer was lost ({lost}) and the branch head does not show it",
        op.name()
    )
}

fn lost_next_action(op: Op) -> String {
    match op {
        Op::Copy => format!(
            "stat '{DST}' on the branch to learn whether the commit landed before repeating the \
             copy"
        ),
        Op::Rename => format!(
            "stat '{SRC}' and '{DST}' on the branch: the rename landed if the source is gone \
             and the destination carries etag {REGULAR_OID}; repeat it only while the source is \
             still there"
        ),
    }
}

/// The message of a lost answer under a precondition.
fn guarded_lost_text(op: Op, lost: &str) -> String {
    format!(
        "Hugging Face {} of '{SRC}' to '{DST}' may or may not have been committed: the commit \
         answer was lost ({lost}) and, under a precondition, the branch head cannot tell this \
         commit from a concurrent one with the same outcome",
        op.name()
    )
}

fn guarded_lost_next_action(op: Op) -> String {
    let op = op.name();
    format!(
        "stat '{SRC}' and '{DST}' on the branch; their state may come from this {op} or from a \
         concurrent one, so repeat the {op} only under a precondition judged on the state found"
    )
}

fn object_missing_text(op: Op) -> String {
    format!(
        "Hugging Face refused the {}: the repository's LFS store does not hold the source's \
         object (HTTP 400)",
        op.name()
    )
}

fn object_missing_next_action(op: Op) -> String {
    format!(
        "the source entry names content the store no longer has; restore the source before \
         repeating the {}",
        op.name()
    )
}

fn binary_text(op: Op) -> String {
    let op = op.name();
    format!(
        "Hugging Face refused the {op}: the repository takes this file's content only through \
         LFS, and the {op} would commit it as a regular file (HTTP 400); nothing was committed"
    )
}

fn binary_next_action(op: Op) -> &'static str {
    match op {
        Op::Copy => {
            "read the source and write it to the destination; the write stores it through LFS"
        }
        Op::Rename => {
            "read the source, write it to the destination and delete the source; the write \
             stores it through LFS"
        }
    }
}

fn unexpected_status_text(op: Op, status: u16) -> String {
    format!(
        "Hugging Face refused the {} commit with a status this plugin does not expect for one \
         (HTTP {status}); nothing was committed",
        op.name()
    )
}

/// The message of a lookup the Hub answered with a status the status table
/// reads as `Unsupported`; `said` is the table's sentence for the status.
fn lookup_refused_text(op: Op, said: &str) -> String {
    format!(
        "Hugging Face answered a lookup of the {} with a status this plugin does not expect for \
         one ({said})",
        op.name()
    )
}

/// The statuses the status table reads as `Unsupported`, each with the
/// table's sentence for it.
const UNSUPPORTED_BY_THE_TABLE: [(u16, &str); 3] = [
    (405, "Hugging Face method not allowed"),
    (
        413,
        "Hugging Face refused the request as too large (HTTP 413)",
    ),
    (418, "unsupported Hugging Face response status 418"),
];

const WRONG_PATH_TEXT: &str =
    "Hugging Face paths-info answered for a different path than the one asked";
const MALFORMED_TEXT: &str = "Hugging Face rejected the request as malformed (HTTP 400)";
const REJECTED_BODY_TEXT: &str = "Hugging Face rejected the request body (HTTP 422)";
const PLAIN_CONFLICT_TEXT: &str = "Hugging Face reported a conflict (HTTP 409)";
const TIMED_OUT_TEXT: &str = "Hugging Face request timed out (HTTP 408)";

// === Assertions ===

fn assert_error(err: &Error, code: ErrorCode, message: &str, what: &str) {
    assert_eq!(err.code(), code, "{what}: {err}");
    assert_eq!(err.message(), message, "{what}");
}

/// The etag a `PreconditionFailed` carries as its identity.
fn assert_identity(err: &Error, etag: &str, what: &str) {
    assert_eq!(
        err.context(),
        Some(&ErrorContext::Identity {
            new_etag: Some(etag.to_string()),
        }),
        "{what}"
    );
}

/// Everything of `err` a caller can read: the message and the next action.
fn rendered(err: &Error) -> String {
    format!(
        "{} | {} | {err}",
        err.message(),
        err.next_action().unwrap_or_default()
    )
}

/// `err` carries none of `needles`, the words only the Hub's own text has,
/// and no control character.
fn assert_no_hub_text(err: &Error, needles: &[&str], what: &str) {
    let text = rendered(err);
    for needle in needles {
        assert!(
            !text.contains(needle),
            "{what}: the error carries the Hub's {needle:?}: {text}"
        );
    }
    assert!(
        !text.chars().any(char::is_control),
        "{what}: the error carries a control character: {text:?}"
    );
}

/// `captures[at..at + 4]` are one judgement at `revision`: the head read,
/// the source lookup naming [`SRC`] alone, the destination lookup naming
/// [`DST`] and the two directory paths above it, neither asking for commit
/// facts, and one `preupload` naming [`DST`], `size` and an empty sample.
fn assert_judgement(
    captures: &[CapturedRequest],
    at: usize,
    revision: &str,
    size: u64,
    what: &str,
) {
    let lookup = format!("POST {}", paths_info_at(revision));
    assert!(
        captures.len() >= at + 4,
        "{what}: a judgement is four requests: {:?}",
        wire(captures)
    );
    assert_eq!(
        wire(&captures[at..at + 4]),
        [
            format!("GET {REVISION}"),
            lookup.clone(),
            lookup,
            format!("POST {PREUPLOAD}"),
        ],
        "{what}"
    );
    assert_eq!(
        json_body(&captures[at + 1]),
        json!({ "paths": [SRC], "expand": false }),
        "{what}: the source lookup"
    );
    assert_eq!(
        json_body(&captures[at + 2]),
        json!({ "paths": [DST, "out", "out/sub"], "expand": false }),
        "{what}: the destination lookup names the destination and each path above it"
    );
    assert_eq!(
        json_body(&captures[at + 3]),
        json!({ "files": [{ "path": DST, "size": size, "sample": "" }] }),
        "{what}: the classification names the destination, the source's size and no sample"
    );
}

/// The wire of a refusal the destination lookup answers at [`HEAD_1`]: the
/// head read and the two lookups, no classification and no commit.
fn assert_refused_at_the_destination(hub: &MockHub, what: &str) {
    let lookup = format!("POST {}", paths_info_at(HEAD_1));
    assert_eq!(
        wire(&hub.hub_captures()),
        [format!("GET {REVISION}"), lookup.clone(), lookup],
        "{what}: the head and the two lookups; no preupload, no commit"
    );
}

/// The wire of a refusal the source lookup answers at [`HEAD_1`]: the head
/// read and that one lookup.
fn assert_refused_at_the_source(hub: &MockHub, what: &str) {
    let captures = hub.hub_captures();
    assert_eq!(
        wire(&captures),
        [
            format!("GET {REVISION}"),
            format!("POST {}", paths_info_at(HEAD_1)),
        ],
        "{what}: the head and the source lookup; nothing about the destination"
    );
    assert_eq!(
        json_body(&captures[1]),
        json!({ "paths": [SRC], "expand": false }),
        "{what}"
    );
}

/// `commit` is an NDJSON commit whose header carries exactly `summary` and
/// `parent` as `parentCommit`, followed by exactly `lines`.
fn assert_commit_lines(
    commit: &CapturedRequest,
    summary: &str,
    parent: &str,
    lines: Vec<Value>,
    what: &str,
) {
    assert_eq!(
        commit.header("content-type"),
        Some("application/x-ndjson"),
        "{what}"
    );
    let mut expected =
        vec![json!({ "key": "header", "value": { "summary": summary, "parentCommit": parent } })];
    expected.extend(lines);
    assert_eq!(ndjson_lines(commit), expected, "{what}");
}

/// `commit` is `op`'s commit of [`SRC`] to [`DST`] under its default
/// summary, naming `parent`.
fn assert_commit(
    commit: &CapturedRequest,
    op: Op,
    parent: &str,
    file_at_destination: bool,
    what: &str,
) {
    assert_commit_lines(
        commit,
        &op.default_summary(),
        parent,
        op.lines(file_at_destination),
        what,
    );
}

/// Every request went to the Hub with the bearer, and none is an upload:
/// no `PUT`, no LFS batch call, no Xet token.
fn assert_no_upload(hub: &MockHub, what: &str) {
    assert_bearer_on_every_request(hub);
    for capture in hub.hub_captures() {
        assert_ne!(capture.method, "PUT", "{what}: {}", capture.path);
        assert!(
            !capture.path.contains("/info/lfs/") && !capture.path.contains("xet-"),
            "{what}: a transfer uploads nothing: {} {}",
            capture.method,
            capture.path
        );
    }
}

/// The sha256 `hex` names, as bytes.
fn sha256_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("hex digit pair"))
        .collect()
}

/// The value under `key` in a result's system metadata.
fn system_metadata<'a>(result: &'a WriteResult, key: &str) -> Option<&'a str> {
    result
        .info
        .system_metadata
        .as_ref()
        .and_then(|metadata| metadata.get(key))
        .map(String::as_str)
}

// === Capabilities and gates ===

/// A tokened repository connection on a branch advertises copy and rename
/// beside the six bits of a write and a delete and the streamed write, and
/// the rename as performed by the Hub in one atomic step. A copy is not
/// advertised as server-side. The lookup is local.
#[tokio::test]
async fn a_tokened_branch_repository_advertises_copy_and_rename_with_the_rename_mechanism_bits() {
    let (hub, layer) = connected().await;
    hub.script_hub(Vec::new());

    let caps = root_capabilities(&layer).await;
    assert_eq!(caps, repository_write_capabilities());
    assert!(caps.supports_copy);
    assert!(caps.supports_rename);
    assert!(caps.supports_server_side_rename);
    assert!(caps.supports_atomic_rename);
    assert!(
        caps.supports_write
            && caps.supports_delete
            && caps.writes_are_atomic
            && caps.supports_no_overwrite_write
            && caps.supports_if_match_write
            && caps.supports_if_match_delete,
        "the six bits of a write and a delete stay beside them"
    );
    assert!(!caps.supports_server_side_copy);
    assert!(caps.supports_write_stream);
    assert_eq!(hub.hub_hits(), 0, "the root's bits are read locally");
}

/// The malformed requests a connection that advertises neither slot still
/// answers `Unsupported`: a well-formed pair first, then a directory-shaped
/// destination, a pinned destination, and one object at both ends, each of
/// which a writable repository answers with another code.
fn requests_a_writable_repository_judges() -> [(Url, Url); 4] {
    [
        (repo_address(SRC), repo_address(DST)),
        (repo_address(SRC), repo_address("out/")),
        (
            repo_address(SRC),
            repo_address("out/sub/b.bin?revision=main"),
        ),
        (repo_address(SRC), repo_address(SRC)),
    ]
}

/// A repository connection that may not mutate (added without a token,
/// configured `read_only`, or served from a commit sha or a `refs/` name)
/// advertises neither copy nor rename, and answers both `Unsupported`
/// before any request and whatever the request carries, each with the
/// sentence and next action of its own shape.
#[tokio::test]
async fn repositories_that_cannot_mutate_refuse_copy_and_rename_before_any_request() {
    let hub = MockHub::start();
    let a_branch = "configure the connection's revision as a branch name";
    for (shape, token, config, message, next_action) in [
        (
            "anonymous",
            None,
            Vec::new(),
            None,
            "add the connection with a write-scoped token to modify the repository",
        ),
        (
            "read_only",
            Some(TOKEN),
            vec![("read_only", ConfigValue::Bool(true))],
            Some("this huggingface connection is configured read_only"),
            "remove read_only from the connection config to write with its token",
        ),
        (
            "a commit sha",
            Some(TOKEN),
            vec![("revision", ConfigValue::String(PIN.into()))],
            Some("this huggingface connection serves an immutable commit; commits need a branch"),
            a_branch,
        ),
        (
            "a refs/ name",
            Some(TOKEN),
            vec![("revision", ConfigValue::String("refs/pr/1".into()))],
            Some("this huggingface connection serves a git ref the Hub does not commit onto"),
            a_branch,
        ),
    ] {
        let layer = repo_layer_with(&hub, token, config).await;
        hub.script_hub(Vec::new());
        let caps = root_capabilities(&layer).await;
        assert!(
            !caps.supports_copy
                && !caps.supports_server_side_copy
                && !caps.supports_rename
                && !caps.supports_server_side_rename
                && !caps.supports_atomic_rename,
            "{shape}"
        );
        for op in Op::BOTH {
            for (source, destination) in requests_a_writable_repository_judges() {
                let what = format!("{shape} {op:?} {source} -> {destination}");
                let err = op.plain(&layer, source, destination).await.unwrap_err();
                let expected = message.map(str::to_string).unwrap_or_else(|| {
                    format!(
                        "this huggingface connection was added without a token, so it cannot {}",
                        op.name()
                    )
                });
                assert_error(&err, ErrorCode::Unsupported, &expected, &what);
                assert_eq!(err.next_action(), Some(next_action), "{what}");
            }
        }
        assert_eq!(
            hub.hub_hits(),
            0,
            "{shape}: the refusals precede any request"
        );
        assert_eq!(hub.store_hits(), 0, "{shape}");
    }
}

/// The config of a second model repository on the layer.
const OTHER_REPO_CONFIG: &[(&str, &str)] = &[("repo_id", "acme/other"), ("repo_type", "model")];

/// A copy or a rename whose two addresses route to two connections is
/// `Unsupported` before any request, between two repositories and between
/// a repository and a Storage Bucket, in both directions; an address no
/// connection serves is `NoRoute`.
#[tokio::test]
async fn a_copy_or_rename_between_connections_is_unsupported_before_any_request() {
    let hub = MockHub::start();
    let layer = empty_layer().await;
    for config in [REPO_CONFIG, OTHER_REPO_CONFIG, BUCKET_CONFIG] {
        add_connection(
            &layer,
            connection_request(&hub, config, token_bundle(TOKEN)),
        )
        .await
        .expect("a tokened connection adds");
    }
    hub.script_hub(Vec::new());
    let other = |path: &str| {
        address::parse(&format!("hf://models/acme/other/{path}")).expect("an address parses")
    };
    let unrouted = address::parse("hf://models/nobody/none/a.bin").expect("an address parses");

    for op in Op::BOTH {
        let crossings = [
            (repo_address(SRC), other(DST)),
            (other(SRC), repo_address(DST)),
            (repo_address(SRC), bucket_address(DST)),
            (bucket_address(SRC), repo_address(DST)),
        ];
        for (source, destination) in crossings {
            let what = format!("{op:?} {source} -> {destination}");
            let err = op.plain(&layer, source, destination).await.unwrap_err();
            assert_error(
                &err,
                ErrorCode::Unsupported,
                &format!(
                    "huggingface does not support cross-connection {}",
                    op.name()
                ),
                &what,
            );
        }
        for (source, destination) in [
            (unrouted.clone(), repo_address(DST)),
            (repo_address(SRC), unrouted.clone()),
        ] {
            let what = format!("{op:?} {source} -> {destination}");
            let err = op.plain(&layer, source, destination).await.unwrap_err();
            assert_eq!(err.code(), ErrorCode::NoRoute, "{what}: {err}");
        }
    }
    assert_eq!(hub.hub_hits(), 0, "every refusal precedes any request");
    assert_eq!(hub.store_hits(), 0);
}

// === The rename ===

/// A rename of a regular file is the head read, the two lookups, one
/// classification and one commit, with nothing after: the commit names the
/// judged head as `parentCommit` under the default summary and carries one
/// `file` line whose value is exactly `path` and `oldPath`. The commit is
/// the same when no directory above the destination exists, and when the
/// lookup answers the directories in another order and with sizes: entries
/// are matched by path and a directory's size is not read.
#[tokio::test]
async fn a_rename_of_a_regular_file_is_one_commit_with_an_old_path_line() {
    let (hub, layer) = connected().await;
    let legs = [
        ("the directories above the destination exist", parents()),
        ("no directory above the destination exists", Vec::new()),
        (
            "the directories are answered in another order, with sizes",
            vec![
                directory_entry_sized("out/sub", 33),
                directory_entry_sized("out", 29),
            ],
        ),
    ];
    for (what, destination) in legs {
        hub.script_hub(routes(
            judgement(regular_source(), destination),
            [commit_answers(vec![landed()])],
        ));

        let result = Op::Rename
            .transfer(&layer, overwrite())
            .await
            .unwrap_or_else(|err| panic!("{what}: {err}"));
        assert!(result.is_none());

        let captures = hub.hub_captures();
        assert_eq!(captures.len(), 5, "{what}: {:?}", wire(&captures));
        assert_judgement(&captures, 0, HEAD_1, REGULAR_SIZE, what);
        assert_eq!(wire(&captures)[4], format!("POST {COMMIT}"), "{what}");
        assert_commit(&captures[4], Op::Rename, HEAD_1, false, what);
        assert_eq!(preuploads(&captures).len(), 1, "{what}");
        assert_no_upload(&hub, what);
    }
}

/// A rename source the Hub names without a size is renamed all the same: a
/// rename line declares no size, and the classification, which is asked for
/// the destination's ignore verdict alone, declares `0`.
#[tokio::test]
async fn a_rename_source_without_a_size_is_classified_with_size_zero() {
    let (hub, layer) = connected().await;
    hub.script_hub(routes(
        judgement(
            json!({ "type": "file", "oid": REGULAR_OID, "path": SRC }),
            parents(),
        ),
        [commit_answers(vec![landed()])],
    ));

    Op::Rename
        .transfer(&layer, overwrite())
        .await
        .expect("a source without a size is renamed");

    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 5, "{:?}", wire(&captures));
    assert_judgement(&captures, 0, HEAD_1, 0, "a source without a size");
    assert_commit(
        &captures[4],
        Op::Rename,
        HEAD_1,
        false,
        "a source without a size",
    );
}

/// A rename of an LFS file is the same single commit: the one `file` line
/// with `path` and `oldPath`, no `lfsFile` line, no batch call and no
/// upload. The classification declares the object's size.
#[tokio::test]
async fn a_rename_of_an_lfs_file_is_the_same_single_commit() {
    let (hub, layer) = connected().await;
    hub.script_hub(routes(
        judgement(lfs_source(), parents()),
        [commit_answers(vec![landed()])],
    ));

    Op::Rename
        .transfer(&layer, overwrite())
        .await
        .expect("the rename lands");

    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 5, "{:?}", wire(&captures));
    assert_judgement(&captures, 0, HEAD_1, SIZE, "an LFS source");
    assert_commit(&captures[4], Op::Rename, HEAD_1, false, "an LFS source");
    assert_eq!(preuploads(&captures).len(), 1);
    assert_no_upload(&hub, "an LFS source");
}

/// A rename onto an existing file is one commit of three lines in this
/// order: the header naming the judged head, a `deletedFile` line for the
/// destination, the rename line. The lines are the same for every pair of
/// kinds, and for a destination that already carries the source's etag.
#[tokio::test]
async fn a_rename_onto_an_existing_file_deletes_it_in_the_same_commit() {
    let (hub, layer) = connected().await;
    let legs = [
        (
            "regular over regular",
            regular_source(),
            regular_destination(),
        ),
        ("LFS over regular", lfs_source(), regular_destination()),
        (
            "regular over LFS",
            regular_source(),
            lfs_destination(OTHER_SHA),
        ),
        ("LFS over LFS", lfs_source(), lfs_destination(OTHER_SHA)),
        (
            "regular over the same blob",
            regular_source(),
            file_entry(DST, REGULAR_OID, REGULAR_SIZE),
        ),
        (
            "LFS over the same object",
            lfs_source(),
            lfs_destination(SHA),
        ),
    ];
    for (what, source, destination) in legs {
        hub.script_hub(routes(
            judgement(source, at_destination(destination)),
            [commit_answers(vec![landed()])],
        ));

        Op::Rename
            .transfer(&layer, overwrite())
            .await
            .unwrap_or_else(|err| panic!("{what}: {err}"));

        let captures = hub.hub_captures();
        let sent = commits(&captures);
        assert_eq!(sent.len(), 1, "{what}: {:?}", wire(&captures));
        assert_commit(sent[0], Op::Rename, HEAD_1, true, what);
        assert_eq!(preuploads(&captures).len(), 1, "{what}");
        assert_no_upload(&hub, what);
    }
}

/// `IfDestExists::Fail` is judged at the head before the destination's
/// kind: a file there and a directory there are both `AlreadyExists`,
/// answered by the destination lookup with no classification and no
/// commit. A destination absent at the head is one commit naming it.
#[tokio::test]
async fn a_rename_under_fail_onto_an_existing_destination_is_already_exists_without_a_commit() {
    assert_fail_is_judged_before_the_kind(Op::Rename).await;
}

async fn assert_fail_is_judged_before_the_kind(op: Op) {
    let (hub, layer) = connected().await;
    for (what, destination) in [
        ("a file", regular_destination()),
        ("a directory", directory_entry(DST)),
    ] {
        hub.script_hub(routes(
            judgement(op.source(), at_destination(destination)),
            [commit_answers(vec![landed()]), read_back()],
        ));
        let err = op.transfer(&layer, fail()).await.unwrap_err();
        assert_error(&err, ErrorCode::AlreadyExists, &fresh_object_text(op), what);
        assert_refused_at_the_destination(&hub, what);
    }

    hub.script_hub(routes(
        judgement(op.source(), parents()),
        [commit_answers(vec![landed()]), read_back()],
    ));
    op.transfer(&layer, fail())
        .await
        .expect("an absent destination takes the transfer");
    let captures = hub.hub_captures();
    let sent = commits(&captures);
    assert_eq!(sent.len(), 1, "{:?}", wire(&captures));
    assert_commit(sent[0], op, HEAD_1, false, "an absent destination");
}

/// `IfDestExists::MatchEtag` is judged against the destination's entry at
/// the head: an equal etag commits, replacing the file; another etag is
/// `PreconditionFailed` carrying the etag found; an absent destination is
/// `NotFound`; an empty etag is `InvalidArgument` before any request. No
/// refusal classifies or commits.
#[tokio::test]
async fn a_rename_under_match_etag_judges_the_destination_at_the_head() {
    assert_match_etag_is_judged_at_the_head(Op::Rename).await;
}

async fn assert_match_etag_is_judged_at_the_head(op: Op) {
    let (hub, layer) = connected().await;
    let present = || {
        routes(
            judgement(op.source(), at_destination(regular_destination())),
            [commit_answers(vec![landed()]), read_back()],
        )
    };

    hub.script_hub(present());
    op.transfer(&layer, match_etag(OTHER_OID))
        .await
        .expect("an equal etag takes the transfer");
    let captures = hub.hub_captures();
    let sent = commits(&captures);
    assert_eq!(sent.len(), 1, "{:?}", wire(&captures));
    assert_commit(sent[0], op, HEAD_1, true, "an equal etag");

    hub.script_hub(present());
    let err = op.transfer(&layer, match_etag(STALE)).await.unwrap_err();
    assert_error(
        &err,
        ErrorCode::PreconditionFailed,
        &format!("Hugging Face {} destination etag changed", op.name()),
        "another etag",
    );
    assert_identity(&err, OTHER_OID, "another etag");
    assert_refused_at_the_destination(&hub, "another etag");

    hub.script_hub(routes(
        judgement(op.source(), parents()),
        [commit_answers(vec![landed()]), read_back()],
    ));
    let err = op
        .transfer(&layer, match_etag(OTHER_OID))
        .await
        .unwrap_err();
    assert_error(
        &err,
        ErrorCode::NotFound,
        &format!(
            "Hugging Face {} destination not found, and if_dest names an etag it must match",
            op.name()
        ),
        "an absent destination",
    );
    assert_refused_at_the_destination(&hub, "an absent destination");

    hub.script_hub(present());
    let err = op.transfer(&layer, match_etag("")).await.unwrap_err();
    assert_error(
        &err,
        ErrorCode::InvalidArgument,
        "if_dest names an empty etag; supply the etag a stat or write returned",
        "an empty etag",
    );
    assert_eq!(
        hub.hub_hits(),
        0,
        "an empty etag is refused before any request"
    );
}

/// `if_source` is compared with the source's etag at the head: an equal
/// etag commits; another is `PreconditionFailed` carrying the etag found,
/// after the head read and the source lookup alone; an empty etag is
/// `InvalidArgument` before any request.
#[tokio::test]
async fn a_rename_honours_if_source_at_the_head() {
    let (hub, layer) = connected().await;
    let script = || {
        routes(
            judgement(regular_source(), parents()),
            [commit_answers(vec![landed()])],
        )
    };

    hub.script_hub(script());
    Op::Rename
        .transfer(&layer, if_source(REGULAR_OID))
        .await
        .expect("an equal etag takes the rename");
    let captures = hub.hub_captures();
    let sent = commits(&captures);
    assert_eq!(sent.len(), 1, "{:?}", wire(&captures));
    assert_commit(sent[0], Op::Rename, HEAD_1, false, "an equal etag");

    hub.script_hub(script());
    let err = Op::Rename
        .transfer(&layer, if_source(STALE))
        .await
        .unwrap_err();
    assert_error(
        &err,
        ErrorCode::PreconditionFailed,
        "Hugging Face rename source etag changed",
        "another etag",
    );
    assert_identity(&err, REGULAR_OID, "another etag");
    assert_refused_at_the_source(&hub, "another etag");

    hub.script_hub(script());
    let err = Op::Rename
        .transfer(&layer, if_source(""))
        .await
        .unwrap_err();
    assert_error(
        &err,
        ErrorCode::InvalidArgument,
        "if_source names an empty etag; supply the etag a stat or write returned",
        "an empty etag",
    );
    assert_eq!(
        hub.hub_hits(),
        0,
        "an empty etag is refused before any request"
    );
}

/// A rename of a source the head does not hold is `NotFound` after the
/// head read and the source lookup: the destination is not looked up and
/// nothing is committed.
#[tokio::test]
async fn a_rename_of_a_missing_source_is_not_found_without_a_commit() {
    assert_a_missing_source_is_not_found(Op::Rename).await;
}

async fn assert_a_missing_source_is_not_found(op: Op) {
    let (hub, layer) = connected().await;
    hub.script_hub(vec![
        head(HEAD_1),
        lookups(
            HEAD_1,
            vec![Vec::new(), at_destination(regular_destination())],
        ),
        preupload_answers(vec![classified(DST, HEAD_1)]),
        commit_answers(vec![landed()]),
    ]);

    let err = op.transfer(&layer, overwrite()).await.unwrap_err();
    assert_error(
        &err,
        ErrorCode::NotFound,
        "Hugging Face path not found",
        "a missing source",
    );
    assert_refused_at_the_source(&hub, "a missing source");
}

/// A rename whose source is a directory, or whose destination is one under
/// `Overwrite` or `MatchEtag`, is `InvalidArgument` naming the end, with no
/// classification and no commit. An address that names the repository root
/// or ends in a slash is refused with the same words before any request.
#[tokio::test]
async fn a_rename_of_or_onto_a_directory_is_invalid_argument() {
    assert_directories_are_refused(Op::Rename).await;
}

async fn assert_directories_are_refused(op: Op) {
    let (hub, layer) = connected().await;
    let source_text = format!("{} source is a directory", op.name());
    let destination_text = format!("{} destination is a directory", op.name());

    hub.script_hub(routes(
        judgement(directory_entry(SRC), parents()),
        [commit_answers(vec![landed()])],
    ));
    let err = op.transfer(&layer, overwrite()).await.unwrap_err();
    assert_error(
        &err,
        ErrorCode::InvalidArgument,
        &source_text,
        "a directory source",
    );
    assert_refused_at_the_source(&hub, "a directory source");

    for (what, options) in [
        ("Overwrite", overwrite()),
        ("MatchEtag", match_etag(OTHER_OID)),
    ] {
        hub.script_hub(routes(
            judgement(op.source(), at_destination(directory_entry(DST))),
            [commit_answers(vec![landed()])],
        ));
        let err = op.transfer(&layer, options).await.unwrap_err();
        assert_error(&err, ErrorCode::InvalidArgument, &destination_text, what);
        assert_refused_at_the_destination(&hub, what);
    }

    hub.script_hub(routes(
        judgement(op.source(), parents()),
        [commit_answers(vec![landed()])],
    ));
    for (source, destination, expected) in [
        (repo_address("data/"), repo_address(DST), &source_text),
        (repo_address(""), repo_address(DST), &source_text),
        (
            repo_address(SRC),
            repo_address("out/sub/"),
            &destination_text,
        ),
        (repo_address(SRC), repo_address(""), &destination_text),
    ] {
        let what = format!("{source} -> {destination}");
        let err = op.plain(&layer, source, destination).await.unwrap_err();
        assert_error(&err, ErrorCode::InvalidArgument, expected, &what);
    }
    assert_eq!(
        hub.hub_hits(),
        0,
        "a directory-shaped address is refused before any request"
    );
}

/// A rename whose two addresses name one object is `Conflict` before any
/// request, whatever else it carries: under `Fail`, with `if_source`, and
/// with an empty `if_source`, which alone is `InvalidArgument`.
#[tokio::test]
async fn a_rename_onto_itself_is_a_conflict_before_any_request() {
    let (hub, layer) = connected().await;
    hub.script_hub(routes(
        judgement(regular_source(), parents()),
        [commit_answers(vec![landed()])],
    ));

    for (what, options) in [
        ("plain", overwrite()),
        ("Fail", fail()),
        ("if_source", if_source(REGULAR_OID)),
        ("an empty if_source", if_source("")),
    ] {
        let err = Op::Rename
            .run(&layer, repo_address(SRC), repo_address(SRC), options, None)
            .await
            .unwrap_err();
        assert_error(
            &err,
            ErrorCode::Conflict,
            "rename source and destination are the same object",
            what,
        );
    }
    assert_eq!(hub.hub_hits(), 0, "the refusal precedes any request");
}

/// A rename refuses a revision pin on either address, a branch name or a
/// commit sha alike, and any other query key, before any request.
#[tokio::test]
async fn a_rename_refuses_a_pin_on_either_end_before_any_request() {
    let (hub, layer) = connected().await;
    hub.script_hub(routes(
        judgement(regular_source(), parents()),
        [commit_answers(vec![landed()])],
    ));

    let pinned = |path: &str, revision: &str| repo_address(&format!("{path}?revision={revision}"));
    for (source, destination, prefix) in [
        (pinned(SRC, "main"), repo_address(DST), "rename(src): "),
        (pinned(SRC, PIN), repo_address(DST), "rename(src): "),
        (repo_address(SRC), pinned(DST, "main"), "rename(dst): "),
        (repo_address(SRC), pinned(DST, PIN), "rename(dst): "),
    ] {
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
    for (source, destination) in [
        (repo_address("data/a.bin?x=1"), repo_address(DST)),
        (repo_address(SRC), repo_address("out/sub/b.bin?x=1")),
    ] {
        let what = format!("{source} -> {destination}");
        let err = Op::Rename
            .plain(&layer, source, destination)
            .await
            .unwrap_err();
        assert_error(
            &err,
            ErrorCode::InvalidArgument,
            "huggingface address carries an unsupported modifier '?x='",
            &what,
        );
    }
    assert_eq!(hub.hub_hits(), 0, "every refusal precedes any request");
}

/// An address whose path holds an empty segment is refused before any
/// request, naming the end: paths-info answers no entry for such a
/// spelling, so the path would be judged absent whatever the tree holds
/// there. The canonical form `address::parse` gives an address has no empty
/// segment, spelled with a second slash or with an encoded one, so the
/// refusal is reached by a layer driven with an address that did not pass
/// through it, which is what this test hands the layer.
#[tokio::test]
async fn a_copy_or_rename_of_a_path_with_an_empty_segment_is_refused_before_any_request() {
    let (hub, layer) = connected().await;
    let raw =
        |path: &str| Url::parse(&format!("hf://models/acme/demo/{path}")).expect("a URL parses");
    for spelling in ["data//a.bin", "data/%2Fa.bin"] {
        assert_eq!(
            repo_address(spelling),
            repo_address(SRC),
            "the canonical form collapses the empty segment of {spelling}"
        );
    }

    for op in Op::BOTH {
        hub.script_hub(routes(
            judgement(op.source(), parents()),
            [commit_answers(vec![landed()]), read_back()],
        ));
        for (source, destination, end) in [
            (raw("data//a.bin"), repo_address(DST), "source"),
            (repo_address(SRC), raw("out//sub/b.bin"), "destination"),
        ] {
            let what = format!("{op:?} {source} -> {destination}");
            let err = op.plain(&layer, source, destination).await.unwrap_err();
            assert_error(
                &err,
                ErrorCode::InvalidArgument,
                &format!("{} {end} path has an empty segment", op.name()),
                &what,
            );
        }
        assert_eq!(
            hub.hub_hits(),
            0,
            "{op:?}: the refusal precedes any request"
        );
    }
}

/// A `412` to a rename's commit runs the whole judgement again at the new
/// head and builds the next commit from it. A destination that appeared
/// gains its `deletedFile` line; one that vanished loses it. Each commit
/// names the head its lines were judged at.
#[tokio::test]
async fn a_rename_rearms_on_a_moved_head_and_rebuilds_its_lines() {
    let (hub, layer) = connected().await;
    let legs = [
        (
            "the destination appeared",
            parents(),
            at_destination(regular_destination()),
            false,
            true,
        ),
        (
            "the destination vanished",
            at_destination(regular_destination()),
            parents(),
            true,
            false,
        ),
    ];
    for (what, first, second, first_deletes, second_deletes) in legs {
        hub.script_hub(vec![
            moving_head(&[HEAD_1, HEAD_2]),
            lookups(HEAD_1, vec![vec![regular_source()], first]),
            lookups(HEAD_2, vec![vec![regular_source()], second]),
            preupload_answers(vec![classified(DST, HEAD_1), classified(DST, HEAD_2)]),
            commit_answers(vec![stale_parent(), landed()]),
        ]);

        Op::Rename
            .transfer(&layer, overwrite())
            .await
            .unwrap_or_else(|err| panic!("{what}: {err}"));

        let captures = hub.hub_captures();
        assert_eq!(captures.len(), 10, "{what}: {:?}", wire(&captures));
        assert_judgement(&captures, 0, HEAD_1, REGULAR_SIZE, what);
        assert_commit(&captures[4], Op::Rename, HEAD_1, first_deletes, what);
        assert_judgement(&captures, 5, HEAD_2, REGULAR_SIZE, what);
        assert_commit(&captures[9], Op::Rename, HEAD_2, second_deletes, what);
        assert_no_upload(&hub, what);
    }
}

/// After one `412`, a judgement that does not hold at the new head is
/// reported, with no second commit: a destination that appeared under
/// `Fail` is `AlreadyExists`, a source whose etag changed under `if_source`
/// is `PreconditionFailed` carrying the new etag, a source that is gone is
/// `NotFound`, and a destination that became a directory is
/// `InvalidArgument`. The one commit sent was judged at the first head,
/// where the destination was absent, so no line was sent at the directory.
#[tokio::test]
async fn a_rename_whose_judgement_stops_holding_at_the_new_head_is_reported() {
    let (hub, layer) = connected().await;
    let changed_source = file_entry(SRC, OTHER_OID, OTHER_SIZE);
    let legs = [
        (
            "the destination appeared under Fail",
            fail(),
            vec![
                vec![regular_source()],
                at_destination(regular_destination()),
            ],
            ErrorCode::AlreadyExists,
            fresh_object_text(Op::Rename),
        ),
        (
            "the source changed under if_source",
            if_source(REGULAR_OID),
            vec![vec![changed_source]],
            ErrorCode::PreconditionFailed,
            "Hugging Face rename source etag changed".to_string(),
        ),
        (
            "the source is gone",
            overwrite(),
            vec![Vec::new()],
            ErrorCode::NotFound,
            "Hugging Face path not found".to_string(),
        ),
        (
            "the destination became a directory",
            overwrite(),
            vec![vec![regular_source()], at_destination(directory_entry(DST))],
            ErrorCode::InvalidArgument,
            "rename destination is a directory".to_string(),
        ),
    ];
    for (what, options, at_the_new_head, code, message) in legs {
        let lookups_at_the_new_head = at_the_new_head.len();
        hub.script_hub(vec![
            moving_head(&[HEAD_1, HEAD_2]),
            lookups(HEAD_1, vec![vec![regular_source()], parents()]),
            lookups(HEAD_2, at_the_new_head),
            preupload_answers(vec![classified(DST, HEAD_1)]),
            commit_answers(vec![stale_parent(), landed()]),
        ]);

        let err = Op::Rename.transfer(&layer, options).await.unwrap_err();
        assert_error(&err, code, &message, what);
        if code == ErrorCode::PreconditionFailed {
            assert_identity(&err, OTHER_OID, what);
        }

        let captures = hub.hub_captures();
        let sent = commits(&captures);
        assert_eq!(sent.len(), 1, "{what}: {:?}", wire(&captures));
        assert_commit(sent[0], Op::Rename, HEAD_1, false, what);
        assert_eq!(
            lookup_paths(&captures, HEAD_2).len(),
            lookups_at_the_new_head,
            "{what}: {:?}",
            wire(&captures)
        );
        assert_eq!(
            preuploads(&captures).len(),
            1,
            "{what}: the refusal at the new head precedes its classification"
        );
    }
}

/// A branch whose head moves under every commit ends the rename with
/// `Conflict` after exactly three commits, each naming the head read
/// before it.
#[tokio::test]
async fn a_rename_on_a_branch_that_keeps_moving_is_a_conflict_after_three_commits() {
    assert_three_stale_parents_are_a_conflict(Op::Rename).await;
}

async fn assert_three_stale_parents_are_a_conflict(op: Op) {
    let (hub, layer) = connected().await;
    let judged = || vec![vec![op.source()], parents()];
    hub.script_hub(vec![
        moving_head(&[HEAD_1, HEAD_2, HEAD_3, HEAD_4]),
        lookups(HEAD_1, judged()),
        lookups(HEAD_2, judged()),
        lookups(HEAD_3, judged()),
        preupload_answers(vec![classified(DST, HEAD_1)]),
        commit_answers(vec![stale_parent()]),
        read_back(),
    ]);

    let err = op.transfer(&layer, overwrite()).await.unwrap_err();
    assert_error(
        &err,
        ErrorCode::Conflict,
        &busy_text(op),
        "three stale heads",
    );
    assert_eq!(err.next_action(), Some(busy_next_action(op).as_str()));

    let captures = hub.hub_captures();
    let parents_named: Vec<_> = commits(&captures)
        .into_iter()
        .map(|commit| parent_commit(commit).expect("every commit names a parent"))
        .collect();
    assert_eq!(parents_named, [HEAD_1, HEAD_2, HEAD_3]);
    assert_eq!(head_reads(&captures), 3, "one head read per commit");
    assert_eq!(
        wire(&captures).last().map(String::as_str),
        Some(format!("POST {COMMIT}").as_str()),
        "nothing follows the third commit"
    );
}

/// The Hub's occupied-path `409` on a head that has not moved contradicts
/// the lookup made at that head. Nothing was applied, and the rename does
/// not add a `deletedFile` line and try again: the head is read once and
/// the answer reported. Under `Fail` it is `AlreadyExists` in the words of
/// the lookup's own refusal; under `Overwrite` and `MatchEtag` it is
/// `Conflict` with a fixed sentence. Neither carries the Hub's text.
#[tokio::test]
async fn a_rename_the_hub_answers_409_on_an_unmoved_head_applied_nothing_and_is_not_repeated() {
    let (hub, layer) = connected().await;
    let legs = [
        ("Fail", fail(), parents(), true),
        ("Overwrite", overwrite(), parents(), false),
        (
            "MatchEtag",
            match_etag(OTHER_OID),
            at_destination(regular_destination()),
            false,
        ),
    ];
    for (what, options, destination, already_exists) in legs {
        hub.script_hub(routes(
            judgement(regular_source(), destination),
            [commit_answers(vec![occupied(DST), landed()])],
        ));

        let err = Op::Rename.transfer(&layer, options).await.unwrap_err();
        if already_exists {
            assert_error(
                &err,
                ErrorCode::AlreadyExists,
                &fresh_object_text(Op::Rename),
                what,
            );
        } else {
            assert_error(&err, ErrorCode::Conflict, &occupied_text(Op::Rename), what);
            assert_eq!(
                err.next_action(),
                Some(occupied_next_action(Op::Rename).as_str()),
                "{what}"
            );
        }
        assert!(!err.code().retryable(), "{what}");
        assert_no_hub_text(
            &err,
            &["A file or folder with the name", &format!("\"{DST}\"")],
            what,
        );

        let captures = hub.hub_captures();
        assert_eq!(commits(&captures).len(), 1, "{what}: {:?}", wire(&captures));
        assert_eq!(
            wire(&captures)[4..],
            [format!("POST {COMMIT}"), format!("GET {REVISION}")],
            "{what}: one head read follows the commit, and nothing follows it"
        );
    }
}

/// An occupied-path `409` or an `EntryNotFound` `404` followed by a head
/// read that shows the branch moved is handled as a `412`: the judgement
/// runs again at the new head, where its own refusals answer, and the next
/// commit is built from it. Three such answers on a head that keeps moving
/// end with `Conflict`.
#[tokio::test]
async fn a_409_or_404_on_a_moved_head_is_judged_again() {
    let (hub, layer) = connected().await;
    // The head read after the refused commit shows the move; the judgement
    // that follows reads the head again.
    let moved = || moving_head(&[HEAD_1, HEAD_2]);

    // The destination appeared: the second commit deletes it.
    hub.script_hub(vec![
        moved(),
        lookups(HEAD_1, vec![vec![regular_source()], parents()]),
        lookups(
            HEAD_2,
            vec![
                vec![regular_source()],
                at_destination(regular_destination()),
            ],
        ),
        preupload_answers(vec![classified(DST, HEAD_1)]),
        commit_answers(vec![occupied(DST), landed()]),
    ]);
    Op::Rename
        .transfer(&layer, overwrite())
        .await
        .expect("the rename lands at the new head");
    let captures = hub.hub_captures();
    let sent = commits(&captures);
    assert_eq!(sent.len(), 2, "{:?}", wire(&captures));
    assert_commit(sent[0], Op::Rename, HEAD_1, false, "the first commit");
    assert_commit(sent[1], Op::Rename, HEAD_2, true, "the second commit");
    assert_eq!(
        head_reads(&captures),
        3,
        "the judgement, the check, the judgement"
    );

    // The deleted destination vanished: the second commit drops the line.
    hub.script_hub(vec![
        moved(),
        lookups(
            HEAD_1,
            vec![
                vec![regular_source()],
                at_destination(regular_destination()),
            ],
        ),
        lookups(HEAD_2, vec![vec![regular_source()], parents()]),
        preupload_answers(vec![classified(DST, HEAD_1)]),
        commit_answers(vec![missing(DST), landed()]),
    ]);
    Op::Rename
        .transfer(&layer, overwrite())
        .await
        .expect("the rename lands at the new head");
    let captures = hub.hub_captures();
    let sent = commits(&captures);
    assert_eq!(sent.len(), 2, "{:?}", wire(&captures));
    assert_commit(sent[0], Op::Rename, HEAD_1, true, "the first commit");
    assert_commit(sent[1], Op::Rename, HEAD_2, false, "the second commit");

    // The source is gone at the new head: the lookup's NotFound.
    hub.script_hub(vec![
        moved(),
        lookups(HEAD_1, vec![vec![regular_source()], parents()]),
        lookups(HEAD_2, vec![Vec::new()]),
        preupload_answers(vec![classified(DST, HEAD_1)]),
        commit_answers(vec![missing(SRC), landed()]),
    ]);
    let err = Op::Rename.transfer(&layer, overwrite()).await.unwrap_err();
    assert_error(
        &err,
        ErrorCode::NotFound,
        "Hugging Face path not found",
        "the source is gone at the new head",
    );
    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "{:?}", wire(&captures));
    assert_eq!(lookup_paths(&captures, HEAD_2), [[SRC]]);

    // The destination is there at the new head under Fail: the lookup's
    // AlreadyExists.
    hub.script_hub(vec![
        moved(),
        lookups(HEAD_1, vec![vec![regular_source()], parents()]),
        lookups(
            HEAD_2,
            vec![
                vec![regular_source()],
                at_destination(regular_destination()),
            ],
        ),
        preupload_answers(vec![classified(DST, HEAD_1)]),
        commit_answers(vec![occupied(DST), landed()]),
    ]);
    let err = Op::Rename.transfer(&layer, fail()).await.unwrap_err();
    assert_error(
        &err,
        ErrorCode::AlreadyExists,
        &fresh_object_text(Op::Rename),
        "the destination is there at the new head",
    );
    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "{:?}", wire(&captures));
    assert_eq!(
        lookup_paths(&captures, HEAD_2).len(),
        2,
        "the refusal is the new head's lookup: {:?}",
        wire(&captures)
    );

    // A head that moves under every commit: three commits, then Conflict.
    let judged = || vec![vec![regular_source()], parents()];
    hub.script_hub(vec![
        moving_head(&[HEAD_1, HEAD_2, HEAD_2, HEAD_3, HEAD_3, HEAD_4]),
        lookups(HEAD_1, judged()),
        lookups(HEAD_2, judged()),
        lookups(HEAD_3, judged()),
        preupload_answers(vec![classified(DST, HEAD_1)]),
        commit_answers(vec![occupied(DST)]),
    ]);
    let err = Op::Rename.transfer(&layer, overwrite()).await.unwrap_err();
    assert_error(
        &err,
        ErrorCode::Conflict,
        &busy_text(Op::Rename),
        "a head that keeps moving",
    );
    assert_eq!(
        err.next_action(),
        Some(busy_next_action(Op::Rename).as_str())
    );
    let captures = hub.hub_captures();
    let parents_named: Vec<_> = commits(&captures)
        .into_iter()
        .map(|commit| parent_commit(commit).expect("every commit names a parent"))
        .collect();
    assert_eq!(parents_named, [HEAD_1, HEAD_2, HEAD_3]);
}

/// A `409` that does not open and close with the Hub's occupied-path words
/// says something else: it is the generic `Conflict`, never
/// `AlreadyExists`, with no head read after it and no second commit.
#[tokio::test]
async fn a_409_with_other_words_is_a_plain_conflict() {
    let (hub, layer) = connected().await;
    let answers = [
        (
            "other words",
            refusal(409, "Conflict: something else", "Conflict: something else"),
        ),
        (
            "words that only contain the closing ones",
            refusal(
                409,
                "The path out/sub/b.bin already exists on this branch",
                "The path out/sub/b.bin already exists on this branch",
            ),
        ),
    ];
    for (what, answer) in answers {
        for options in [fail(), overwrite()] {
            let what = format!("{what} under {:?}", options.if_dest);
            hub.script_hub(routes(
                judgement(regular_source(), parents()),
                [commit_answers(vec![answer.clone(), landed()])],
            ));

            let err = Op::Rename.transfer(&layer, options).await.unwrap_err();
            assert_error(&err, ErrorCode::Conflict, PLAIN_CONFLICT_TEXT, &what);
            assert_no_hub_text(&err, &["something else", "on this branch"], &what);

            let captures = hub.hub_captures();
            assert_eq!(commits(&captures).len(), 1, "{what}: {:?}", wire(&captures));
            assert_eq!(head_reads(&captures), 1, "{what}: no head read follows");
        }
    }
}

/// The Hub's `EntryNotFound` `404` on a head that has not moved contradicts
/// the lookup made there. Nothing was applied: the answer is `NotFound`
/// naming `EntryNotFound`, never a success, with no second commit.
#[tokio::test]
async fn a_rename_the_hub_answers_entry_not_found_on_an_unmoved_head_is_not_found() {
    let (hub, layer) = connected().await;
    hub.script_hub(routes(
        judgement(regular_source(), parents()),
        [commit_answers(vec![missing(SRC), landed()])],
    ));

    let err = Op::Rename.transfer(&layer, overwrite()).await.unwrap_err();
    assert_error(
        &err,
        ErrorCode::NotFound,
        "Hugging Face path not found (x-error-code: EntryNotFound)",
        "an unmoved head",
    );
    assert_no_hub_text(&err, &["A file with the name"], "an unmoved head");

    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "{:?}", wire(&captures));
    assert_eq!(
        wire(&captures)[4..],
        [format!("POST {COMMIT}"), format!("GET {REVISION}")],
        "one head read follows the commit, and nothing follows it"
    );
}

/// The answers of [`assert_refused_commits_are_never_unsupported`]: each
/// commit answer the Hub can refuse with, the code and message the
/// operation reports for it, and its next action when it has one.
fn refused_commit_answers(
    op: Op,
) -> Vec<(String, ScriptedResponse, ErrorCode, String, Option<String>)> {
    let mut answers = Vec::new();
    for status in [405, 413, 418] {
        answers.push((
            format!("HTTP {status}"),
            status_response(status),
            ErrorCode::Internal,
            unexpected_status_text(op, status),
            None,
        ));
    }
    answers.push((
        "the binary-content refusal".to_string(),
        binary(DST),
        ErrorCode::Conflict,
        binary_text(op),
        Some(binary_next_action(op).to_string()),
    ));
    answers.push((
        "the missing-LFS-object refusal".to_string(),
        no_object(DST),
        ErrorCode::NotFound,
        object_missing_text(op),
        Some(object_missing_next_action(op)),
    ));
    for (what, answer, message) in [
        ("Invalid file change", invalid_change(), MALFORMED_TEXT),
        ("Invalid file name", invalid_name(DST), REJECTED_BODY_TEXT),
        ("the tag refusal", tag_refused(), MALFORMED_TEXT),
        ("a crashed push hook", hook_crashed(), MALFORMED_TEXT),
    ] {
        answers.push((
            what.to_string(),
            answer,
            ErrorCode::InvalidArgument,
            message.to_string(),
            None,
        ));
    }
    answers
}

/// A commit the Hub refuses is never `Unsupported`, which a layer that
/// emulates would read as "not performed here", and never retryable: a
/// status the status table reads as `Unsupported` is `Internal`, the
/// binary-content refusal is `Conflict`, the missing-LFS-object refusal is
/// `NotFound`, and the refusals of a `.git` path, a tag-served connection
/// and a crashed push hook are `InvalidArgument` in the status table's
/// words. One commit is sent, and no message carries the Hub's text, an
/// escape character or a newline.
#[tokio::test]
async fn a_rename_commit_the_hub_refuses_is_never_unsupported() {
    assert_refused_commits_are_never_unsupported(Op::Rename).await;
}

async fn assert_refused_commits_are_never_unsupported(op: Op) {
    let (hub, layer) = connected().await;
    for (what, answer, code, message, next_action) in refused_commit_answers(op) {
        hub.script_hub(routes(
            judgement(op.source(), parents()),
            [commit_answers(vec![answer, landed()]), read_back()],
        ));

        let err = op.transfer(&layer, overwrite()).await.unwrap_err();
        assert_error(&err, code, &message, &what);
        assert_eq!(err.next_action(), next_action.as_deref(), "{what}");
        assert_ne!(err.code(), ErrorCode::Unsupported, "{what}");
        assert!(!err.code().retryable(), "{what}");
        assert_no_hub_text(
            &err,
            &[
                "Your push",
                "Offending",
                "Invalid file",
                "tag with the same name",
                "hook",
                "[31m",
            ],
            &what,
        );

        let captures = hub.hub_captures();
        assert_eq!(commits(&captures).len(), 1, "{what}: {:?}", wire(&captures));
        assert_eq!(
            wire(&captures).last().map(String::as_str),
            Some(format!("POST {COMMIT}").as_str()),
            "{what}: nothing follows the refused commit"
        );
    }
}

/// A commit the Hub refuses with `401` or `403` keeps the status table's
/// answer, for both operations: `AuthRequired` and `PermissionDenied` in the
/// table's words, never `Unsupported` and never retryable. A `403` is what a
/// token without write access to the repository draws. One commit is sent
/// and no request to the repository follows it.
#[tokio::test]
async fn a_commit_the_hub_refuses_with_401_or_403_is_the_status_tables_answer() {
    for op in Op::BOTH {
        for (status, code, message) in [
            (
                401,
                ErrorCode::AuthRequired,
                "Hugging Face request requires authentication (HTTP 401)",
            ),
            (
                403,
                ErrorCode::PermissionDenied,
                "Hugging Face request forbidden (HTTP 403)",
            ),
        ] {
            let what = format!("{op:?}, HTTP {status}");
            // A `401` is evidence about the connection's credential, so each
            // leg runs on a connection of its own.
            let (hub, layer) = connected().await;
            hub.script_hub(routes(
                judgement(op.source(), parents()),
                [
                    commit_answers(vec![status_response(status), landed()]),
                    read_back(),
                ],
            ));

            let err = op.transfer(&layer, overwrite()).await.unwrap_err();
            assert_error(&err, code, message, &what);
            assert_ne!(err.code(), ErrorCode::Unsupported, "{what}");
            assert!(!err.code().retryable(), "{what}");
            assert_no_hub_text(&err, &[], &what);

            let captures = hub.hub_captures();
            let repository: Vec<_> = captures
                .iter()
                .filter(|capture| capture.path.starts_with(API))
                .cloned()
                .collect();
            assert_eq!(repository.len(), 5, "{what}: {:?}", wire(&captures));
            assert_judgement(&repository, 0, HEAD_1, op.source_size(), &what);
            assert_commit(&repository[4], op, HEAD_1, false, &what);
        }
    }
}

/// The request of a judgement the Hub refuses.
#[derive(Clone, Copy, Debug)]
enum Lookup {
    Head,
    Source,
    Destination,
    Classification,
}

impl Lookup {
    const ALL: [Self; 4] = [
        Self::Head,
        Self::Source,
        Self::Destination,
        Self::Classification,
    ];

    /// The request as [`wire`] spells it, for a judgement at `head`.
    fn on_the_wire(self, head: &str) -> String {
        match self {
            Self::Head => format!("GET {REVISION}"),
            Self::Source | Self::Destination => format!("POST {}", paths_info_at(head)),
            Self::Classification => format!("POST {PREUPLOAD}"),
        }
    }
}

/// `POST paths-info/{revision}` answering `answers` in order, the last
/// repeating: a lookup route whose answers need not be entries.
fn lookup_answers(revision: &str, answers: Vec<ScriptedResponse>) -> Route {
    Route::sequence("POST", &paths_info_at(revision), answers)
}

/// The entries of one paths-info answer.
fn entries(entries: Vec<Value>) -> ScriptedResponse {
    json_response(200, &Value::Array(entries))
}

/// The routes of `op`'s judgement at `head` in which the Hub answers
/// `lookup` with `status`. `earlier_heads` are the answers the head route
/// gives before this judgement reads it, and `earlier_classifications` the
/// ones the `preupload` route gives before this judgement asks it.
fn judgement_with_a_refused_lookup(
    op: Op,
    head: &str,
    lookup: Lookup,
    status: u16,
    earlier_heads: Vec<ScriptedResponse>,
    earlier_classifications: Vec<ScriptedResponse>,
) -> Vec<Route> {
    let refused = status_response(status);
    let mut heads = earlier_heads;
    heads.push(match lookup {
        Lookup::Head => refused.clone(),
        _ => json_response(200, &json!({ "sha": head })),
    });
    let lookups_at_head = match lookup {
        Lookup::Head => vec![refused.clone()],
        Lookup::Source => vec![refused.clone()],
        Lookup::Destination => vec![entries(vec![op.source()]), refused.clone()],
        Lookup::Classification => vec![entries(vec![op.source()]), entries(parents())],
    };
    let mut classifications = earlier_classifications;
    classifications.push(match lookup {
        Lookup::Classification => refused,
        _ => classified(DST, head),
    });
    vec![
        Route::sequence("GET", REVISION, heads),
        lookup_answers(head, lookups_at_head),
        preupload_answers(classifications),
    ]
}

/// A lookup the Hub answers with a status the status table reads as
/// `Unsupported` is `Internal` for a copy and for a rename, in a fixed
/// sentence around the table's own: the head read, the source lookup, the
/// destination lookup and the classification alike. `Unsupported` would
/// tell a layer that emulates copies and renames that the operation is not
/// performed here. It holds at the first judgement, where no commit is
/// sent, and at the judgement that follows a `412`, where the one commit
/// sent was judged at the first head; the refused lookup is the last
/// request.
#[tokio::test]
async fn a_lookup_the_hub_refuses_with_an_unexpected_status_is_internal_never_unsupported() {
    let (hub, layer) = connected().await;
    for op in Op::BOTH {
        for lookup in Lookup::ALL {
            for (status, said) in UNSUPPORTED_BY_THE_TABLE {
                // The first judgement.
                let what = format!("{op:?}, {lookup:?} answered {status}");
                hub.script_hub(routes(
                    judgement_with_a_refused_lookup(
                        op,
                        HEAD_1,
                        lookup,
                        status,
                        Vec::new(),
                        Vec::new(),
                    ),
                    [commit_answers(vec![landed()]), read_back()],
                ));
                let err = op.transfer(&layer, overwrite()).await.unwrap_err();
                assert_error(
                    &err,
                    ErrorCode::Internal,
                    &lookup_refused_text(op, said),
                    &what,
                );
                assert_eq!(err.next_action(), None, "{what}");
                let captures = hub.hub_captures();
                assert!(
                    commits(&captures).is_empty(),
                    "{what}: {:?}",
                    wire(&captures)
                );
                assert_eq!(
                    wire(&captures).last(),
                    Some(&lookup.on_the_wire(HEAD_1)),
                    "{what}: nothing follows the refused lookup"
                );

                // The judgement at the head a `412` re-arms on.
                let what = format!("{what} after a 412");
                hub.script_hub(routes(
                    judgement_with_a_refused_lookup(
                        op,
                        HEAD_2,
                        lookup,
                        status,
                        vec![json_response(200, &json!({ "sha": HEAD_1 }))],
                        vec![classified(DST, HEAD_1)],
                    ),
                    [
                        lookups(HEAD_1, vec![vec![op.source()], parents()]),
                        commit_answers(vec![stale_parent(), landed()]),
                        read_back(),
                    ],
                ));
                let err = op.transfer(&layer, overwrite()).await.unwrap_err();
                assert_error(
                    &err,
                    ErrorCode::Internal,
                    &lookup_refused_text(op, said),
                    &what,
                );
                assert_ne!(err.code(), ErrorCode::Unsupported, "{what}");
                let captures = hub.hub_captures();
                let sent = commits(&captures);
                assert_eq!(sent.len(), 1, "{what}: {:?}", wire(&captures));
                assert_commit(sent[0], op, HEAD_1, false, &what);
                assert_eq!(
                    wire(&captures).last(),
                    Some(&lookup.on_the_wire(HEAD_2)),
                    "{what}: nothing follows the refused lookup"
                );
            }
        }
    }
}

/// The head read that follows an occupied-path `409` or an `EntryNotFound`
/// `404` is a lookup like those of a judgement: answered with a status the
/// status table reads as `Unsupported`, it is `Internal`, with one commit
/// sent and nothing after the read.
#[tokio::test]
async fn a_head_read_after_a_409_or_404_the_hub_refuses_is_internal_never_unsupported() {
    let (hub, layer) = connected().await;
    for op in Op::BOTH {
        for (answer_name, answer) in [("409", occupied(DST)), ("404", missing(SRC))] {
            for (status, said) in UNSUPPORTED_BY_THE_TABLE {
                let what = format!("{op:?}, a {answer_name}, then the head read answered {status}");
                hub.script_hub(vec![
                    Route::sequence(
                        "GET",
                        REVISION,
                        vec![
                            json_response(200, &json!({ "sha": HEAD_1 })),
                            status_response(status),
                        ],
                    ),
                    lookups(HEAD_1, vec![vec![op.source()], parents()]),
                    preupload_answers(vec![classified(DST, HEAD_1)]),
                    commit_answers(vec![answer.clone(), landed()]),
                    read_back(),
                ]);
                let err = op.transfer(&layer, overwrite()).await.unwrap_err();
                assert_error(
                    &err,
                    ErrorCode::Internal,
                    &lookup_refused_text(op, said),
                    &what,
                );
                assert_no_hub_text(
                    &err,
                    &["A file or folder with the name", "A file with the name"],
                    &what,
                );
                let captures = hub.hub_captures();
                assert_eq!(commits(&captures).len(), 1, "{what}: {:?}", wire(&captures));
                assert_eq!(
                    wire(&captures)[4..],
                    [format!("POST {COMMIT}"), format!("GET {REVISION}")],
                    "{what}: the head read follows the commit, and nothing follows it"
                );
            }
        }
    }
}

/// A commit answered `408` is a lost answer, not the retryable
/// `DeadlineExceeded` the status table gives a `408`: nothing says the Hub
/// answers it before applying the commit, and a replayed rename that
/// landed would report its own source as missing. Without a precondition
/// the head settles it; under one it is `CommitAmbiguous` with no read. A
/// `429` keeps the status table's retryable code and is not reconciled.
#[tokio::test]
async fn a_rename_commit_answered_408_is_a_lost_answer_not_a_retryable_code() {
    let (hub, layer) = connected().await;
    let timed_out = || commit_answers(vec![status_response(408), landed()]);

    // The head shows the rename: the source gone, the destination carrying
    // the source's etag.
    hub.script_hub(vec![
        moving_head(&[HEAD_1, HEAD_2]),
        lookups(HEAD_1, vec![vec![regular_source()], parents()]),
        lookups(
            HEAD_2,
            vec![Vec::new(), vec![file_entry(DST, REGULAR_OID, REGULAR_SIZE)]],
        ),
        preupload_answers(vec![classified(DST, HEAD_1)]),
        timed_out(),
    ]);
    Op::Rename
        .transfer(&layer, overwrite())
        .await
        .expect("the head shows the rename");
    assert_eq!(commits(&hub.hub_captures()).len(), 1);

    // The head does not show it.
    hub.script_hub(vec![
        moving_head(&[HEAD_1, HEAD_2]),
        lookups(HEAD_1, vec![vec![regular_source()], parents()]),
        lookups(HEAD_2, vec![vec![regular_source()], Vec::new()]),
        preupload_answers(vec![classified(DST, HEAD_1)]),
        timed_out(),
    ]);
    let err = Op::Rename.transfer(&layer, overwrite()).await.unwrap_err();
    assert_error(
        &err,
        ErrorCode::CommitAmbiguous,
        &lost_text(Op::Rename, TIMED_OUT_TEXT),
        "the head does not show it",
    );
    assert_eq!(
        err.next_action(),
        Some(lost_next_action(Op::Rename).as_str())
    );
    assert!(!err.code().retryable());
    assert_eq!(commits(&hub.hub_captures()).len(), 1);

    // Under a precondition nothing is read.
    hub.script_hub(routes(
        judgement(regular_source(), parents()),
        [timed_out()],
    ));
    let err = Op::Rename.transfer(&layer, fail()).await.unwrap_err();
    assert_error(
        &err,
        ErrorCode::CommitAmbiguous,
        &guarded_lost_text(Op::Rename, TIMED_OUT_TEXT),
        "under a precondition",
    );
    assert_eq!(
        err.next_action(),
        Some(guarded_lost_next_action(Op::Rename).as_str())
    );
    assert!(!err.code().retryable());
    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1);
    assert_eq!(
        wire(&captures).last().map(String::as_str),
        Some(format!("POST {COMMIT}").as_str()),
        "no request follows the commit"
    );

    // A rate limit is the status table's answer, and nothing is read.
    hub.script_hub(routes(
        judgement(regular_source(), parents()),
        [commit_answers(vec![status_response(429), landed()])],
    ));
    let err = Op::Rename.transfer(&layer, overwrite()).await.unwrap_err();
    assert_error(
        &err,
        ErrorCode::ResourceExhausted,
        "Hugging Face reported rate limiting (HTTP 429)",
        "a rate limit",
    );
    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1);
    assert_eq!(
        wire(&captures).last().map(String::as_str),
        Some(format!("POST {COMMIT}").as_str()),
        "no request follows the commit"
    );
}

/// The commit answers this plugin reads as lost: no answer at all, a `5xx`
/// from the Hub or a gateway, and a success whose body it cannot read.
fn lost_answers() -> [(&'static str, ScriptedResponse); 4] {
    [
        ("no answer", unreadable_answer()),
        ("HTTP 502", status_response(502)),
        ("HTTP 504", status_response(504)),
        (
            "a success that does not decode",
            ScriptedResponse::ok(b"not a commit answer"),
        ),
    ]
}

/// A rename without a precondition whose commit answer is lost reads the
/// branch head once and looks both ends up there, the source then the
/// destination. The source gone and the destination carrying the source's
/// etag is the rename's post-condition, and the rename succeeds on it,
/// having sent one commit.
#[tokio::test]
async fn a_lost_rename_answer_is_settled_by_the_source_gone_and_the_destination_etag() {
    let (hub, layer) = connected().await;
    for (what, answer) in lost_answers() {
        hub.script_hub(vec![
            moving_head(&[HEAD_1, HEAD_2]),
            lookups(HEAD_1, vec![vec![regular_source()], parents()]),
            lookups(
                HEAD_2,
                vec![Vec::new(), vec![file_entry(DST, REGULAR_OID, REGULAR_SIZE)]],
            ),
            preupload_answers(vec![classified(DST, HEAD_1)]),
            commit_answers(vec![answer, landed()]),
        ]);

        Op::Rename
            .transfer(&layer, overwrite())
            .await
            .unwrap_or_else(|err| panic!("{what}: {err}"));

        let captures = hub.hub_captures();
        assert_eq!(commits(&captures).len(), 1, "{what}: {:?}", wire(&captures));
        let lookup = format!("POST {}", paths_info_at(HEAD_2));
        assert_eq!(
            wire(&captures)[4..],
            [
                format!("POST {COMMIT}"),
                format!("GET {REVISION}"),
                lookup.clone(),
                lookup,
            ],
            "{what}"
        );
        assert_eq!(lookup_paths(&captures, HEAD_2), [[SRC], [DST]], "{what}");
    }
}

/// A lost answer the head does not show is `CommitAmbiguous`, naming both
/// paths and the etag a landed rename leaves at the destination, and never
/// retryable. Each leg fixes both ends, so a reconciliation that checks
/// half of the post-condition passes one of them wrongly: the source still
/// there beside a destination carrying its etag, both gone, the source gone
/// and other content at the destination, the source gone and a directory at
/// the destination whose tree id equals the source's etag, and a head that
/// cannot be read.
#[tokio::test]
async fn a_lost_rename_answer_the_head_does_not_show_is_commit_ambiguous() {
    let (hub, layer) = connected().await;
    let copy_of_the_source = || vec![file_entry(DST, REGULAR_OID, REGULAR_SIZE)];
    let legs = [
        (
            "the source is still there",
            vec![vec![regular_source()], copy_of_the_source()],
        ),
        ("both ends are absent", vec![Vec::new(), Vec::new()]),
        (
            "the destination holds other content",
            vec![Vec::new(), vec![regular_destination()]],
        ),
        (
            "the destination is a directory whose id is the source's",
            vec![
                Vec::new(),
                vec![json!({ "type": "directory", "oid": REGULAR_OID, "size": 0, "path": DST })],
            ],
        ),
    ];
    for (what, at_the_reconciled_head) in legs {
        hub.script_hub(vec![
            moving_head(&[HEAD_1, HEAD_2]),
            lookups(HEAD_1, vec![vec![regular_source()], parents()]),
            lookups(HEAD_2, at_the_reconciled_head),
            preupload_answers(vec![classified(DST, HEAD_1)]),
            commit_answers(vec![status_response(502), landed()]),
        ]);

        let err = Op::Rename.transfer(&layer, overwrite()).await.unwrap_err();
        assert_error(
            &err,
            ErrorCode::CommitAmbiguous,
            &lost_text(Op::Rename, "Hugging Face returned transient status 502"),
            what,
        );
        assert_eq!(
            err.next_action(),
            Some(lost_next_action(Op::Rename).as_str()),
            "{what}"
        );
        assert!(!err.code().retryable(), "{what}");

        let captures = hub.hub_captures();
        assert_eq!(commits(&captures).len(), 1, "{what}: {:?}", wire(&captures));
        assert_eq!(
            lookup_paths(&captures, HEAD_2),
            [[SRC], [DST]],
            "{what}: both ends are looked up at the reconciled head, and nothing else"
        );
    }

    // The head read of the reconciliation fails.
    hub.script_hub(vec![
        Route::sequence(
            "GET",
            REVISION,
            vec![
                json_response(200, &json!({ "sha": HEAD_1 })),
                status_response(500),
            ],
        ),
        lookups(HEAD_1, vec![vec![regular_source()], parents()]),
        preupload_answers(vec![classified(DST, HEAD_1)]),
        commit_answers(vec![status_response(502), landed()]),
    ]);
    let err = Op::Rename.transfer(&layer, overwrite()).await.unwrap_err();
    assert_error(
        &err,
        ErrorCode::CommitAmbiguous,
        &lost_text(Op::Rename, "Hugging Face returned transient status 502"),
        "the head cannot be read",
    );
    assert!(!err.code().retryable());
    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "{:?}", wire(&captures));
    assert_eq!(head_reads(&captures), 2);
}

/// Under `if_source`, `Fail` or `MatchEtag` a lost answer is
/// `CommitAmbiguous` with no request after the commit: a head that shows
/// the rename is equally the work of a concurrent rename under the same
/// precondition, whose commit won while this one's `412` was lost.
#[tokio::test]
async fn a_lost_guarded_rename_answer_is_commit_ambiguous_without_a_read() {
    assert_a_lost_guarded_answer_is_ambiguous_without_a_read(
        Op::Rename,
        vec![
            ("if_source", if_source(REGULAR_OID), parents()),
            ("Fail", fail(), parents()),
            (
                "MatchEtag",
                match_etag(OTHER_OID),
                at_destination(regular_destination()),
            ),
        ],
    )
    .await;
}

async fn assert_a_lost_guarded_answer_is_ambiguous_without_a_read(
    op: Op,
    legs: Vec<(&str, Options, Vec<Value>)>,
) {
    let (hub, layer) = connected().await;
    for (what, options, destination) in legs {
        // The head would show the transfer: a reconciliation that read it
        // would report a success.
        let shows_the_transfer = match op {
            Op::Copy => vec![vec![lfs_destination(SHA)]],
            Op::Rename => vec![Vec::new(), vec![file_entry(DST, REGULAR_OID, REGULAR_SIZE)]],
        };
        hub.script_hub(vec![
            moving_head(&[HEAD_1, HEAD_2]),
            lookups(HEAD_1, vec![vec![op.source()], destination]),
            lookups(HEAD_2, shows_the_transfer),
            preupload_answers(vec![classified(DST, HEAD_1)]),
            commit_answers(vec![status_response(502), landed()]),
        ]);

        let err = op.transfer(&layer, options).await.unwrap_err();
        assert_error(
            &err,
            ErrorCode::CommitAmbiguous,
            &guarded_lost_text(op, "Hugging Face returned transient status 502"),
            what,
        );
        assert_eq!(
            err.next_action(),
            Some(guarded_lost_next_action(op).as_str()),
            "{what}"
        );
        assert!(!err.code().retryable(), "{what}");

        let captures = hub.hub_captures();
        assert_eq!(commits(&captures).len(), 1, "{what}: {:?}", wire(&captures));
        assert_eq!(captures.len(), 5, "{what}: {:?}", wire(&captures));
        assert_eq!(
            wire(&captures)[4],
            format!("POST {COMMIT}"),
            "{what}: no request follows the commit"
        );
    }
}

/// A rename's message is its commit message: the first line is the
/// summary and the rest the description. A message whose first line is
/// blank takes the default summary.
#[tokio::test]
async fn a_rename_message_is_the_commit_summary_and_description() {
    assert_the_message_is_the_commit_message(Op::Rename).await;
}

async fn assert_the_message_is_the_commit_message(op: Op) {
    let (hub, layer) = connected().await;
    let script = || {
        routes(
            judgement(op.source(), parents()),
            [commit_answers(vec![landed()]), read_back()],
        )
    };

    hub.script_hub(script());
    op.transfer(&layer, with_message("Move weights\n\nbecause\n"))
        .await
        .expect("the transfer lands");
    let captures = hub.hub_captures();
    let sent = commits(&captures);
    assert_eq!(sent.len(), 1);
    let mut expected = vec![json!({
        "key": "header",
        "value": {
            "summary": "Move weights",
            "description": "because",
            "parentCommit": HEAD_1,
        },
    })];
    expected.extend(op.lines(false));
    assert_eq!(ndjson_lines(sent[0]), expected);

    hub.script_hub(script());
    op.transfer(&layer, with_message("  \n"))
        .await
        .expect("the transfer lands");
    let captures = hub.hub_captures();
    let sent = commits(&captures);
    assert_eq!(sent.len(), 1);
    assert_commit(sent[0], op, HEAD_1, false, "a blank message");
}

/// A rename cancelled while its source lookup is unanswered returns
/// `Cancelled` without waiting for the Hub and sends no commit, then or
/// once the Hub answers. A token that has already fired refuses the rename
/// before any request.
#[tokio::test]
async fn a_rename_cancelled_during_the_lookup_sends_no_commit() {
    assert_cancel_during_the_lookup_sends_no_commit(Op::Rename).await;
}

async fn assert_cancel_during_the_lookup_sends_no_commit(op: Op) {
    let (hub, layer) = connected().await;
    let gate = ResponseGate::new();
    hub.script_hub(vec![
        head(HEAD_1),
        Route::held(
            "POST",
            &paths_info_at(HEAD_1),
            json_response(200, &json!([op.source()])),
            &gate,
        ),
        preupload_answers(vec![classified(DST, HEAD_1)]),
        commit_answers(vec![landed()]),
    ]);
    let cancel = CancellationToken::new();

    let running = spawned(op, &layer, overwrite(), &cancel);
    held_request_arrived(&gate).await;
    cancel.cancel();
    let err = outcome_of(running, "a cancelled lookup").await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::Cancelled, "{op:?}: {err}");

    gate.release();
    assert_eq!(
        wire(&hub.hub_captures()),
        [
            format!("GET {REVISION}"),
            format!("POST {}", paths_info_at(HEAD_1)),
        ],
        "{op:?}: the head and the held lookup; no commit"
    );

    hub.script_hub(routes(
        judgement(op.source(), parents()),
        [commit_answers(vec![landed()])],
    ));
    let fired = CancellationToken::new();
    fired.cancel();
    let err = outcome_of(spawned(op, &layer, overwrite(), &fired), "a fired token")
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Cancelled, "{op:?}: {err}");
    assert_eq!(hub.hub_hits(), 0, "{op:?}: a fired token sends nothing");
}

/// Cancellation stops at the send. A rename whose commit is in flight when
/// the caller cancels is settled all the same: a commit the Hub applied is
/// a success, and one whose answer is lost is reconciled against the head,
/// to a success when the head shows it and to `CommitAmbiguous` when it
/// does not. It is never `Cancelled`, and one commit is sent. The Hub's
/// answer is held until the token has fired.
#[tokio::test]
async fn a_rename_commit_in_flight_is_settled_even_when_the_caller_cancels() {
    let (hub, layer) = connected().await;

    // The commit landed.
    let gate = ResponseGate::new();
    hub.script_hub(routes(
        judgement(regular_source(), parents()),
        [Route::held("POST", COMMIT, landed(), &gate)],
    ));
    let cancel = CancellationToken::new();
    let running = spawned(Op::Rename, &layer, overwrite(), &cancel);
    held_request_arrived(&gate).await;
    cancel.cancel();
    gate.release();
    outcome_of(running, "a landed commit")
        .await
        .expect("a sent commit is settled, not cancelled");
    assert_eq!(commits(&hub.hub_captures()).len(), 1);

    // The answer was lost, and the head shows or does not show the rename.
    for (what, at_the_reconciled_head, lands) in [
        (
            "the head shows the rename",
            vec![Vec::new(), vec![file_entry(DST, REGULAR_OID, REGULAR_SIZE)]],
            true,
        ),
        (
            "the head does not show it",
            vec![vec![regular_source()], Vec::new()],
            false,
        ),
    ] {
        let gate = ResponseGate::new();
        hub.script_hub(vec![
            moving_head(&[HEAD_1, HEAD_2]),
            lookups(HEAD_1, vec![vec![regular_source()], parents()]),
            lookups(HEAD_2, at_the_reconciled_head),
            preupload_answers(vec![classified(DST, HEAD_1)]),
            Route::held("POST", COMMIT, unreadable_answer(), &gate),
        ]);
        let cancel = CancellationToken::new();
        let running = spawned(Op::Rename, &layer, overwrite(), &cancel);
        held_request_arrived(&gate).await;
        cancel.cancel();
        gate.release();
        let outcome = outcome_of(running, what).await;
        if lands {
            outcome.unwrap_or_else(|err| panic!("{what}: {err}"));
        } else {
            let err = outcome.unwrap_err();
            assert_eq!(err.code(), ErrorCode::CommitAmbiguous, "{what}: {err}");
        }
        let captures = hub.hub_captures();
        assert_eq!(commits(&captures).len(), 1, "{what}: {:?}", wire(&captures));
        assert_eq!(lookup_paths(&captures, HEAD_2), [[SRC], [DST]], "{what}");
    }
}

/// A rename cancelled while its classification, the last request of the
/// judgement, is unanswered returns `Cancelled` and sends no commit. A
/// rename cancelled while its first commit is in flight, which the Hub then
/// answers `412`, judges again and stops before the second send with
/// `cancelled before the commit was sent`, having sent one commit.
#[tokio::test]
async fn a_rename_cancelled_after_its_lookups_sends_no_commit() {
    assert_cancel_after_the_lookups_sends_no_commit(Op::Rename).await;

    let (hub, layer) = connected().await;
    let gate = ResponseGate::new();
    hub.script_hub(vec![
        moving_head(&[HEAD_1, HEAD_2]),
        lookups(HEAD_1, vec![vec![regular_source()], parents()]),
        lookups(HEAD_2, vec![vec![regular_source()], parents()]),
        preupload_answers(vec![classified(DST, HEAD_1)]),
        Route::held("POST", COMMIT, stale_parent(), &gate),
    ]);
    let cancel = CancellationToken::new();
    let running = spawned(Op::Rename, &layer, overwrite(), &cancel);
    held_request_arrived(&gate).await;
    cancel.cancel();
    gate.release();
    let err = outcome_of(running, "a stale parent behind a cancellation")
        .await
        .unwrap_err();
    assert_error(
        &err,
        ErrorCode::Cancelled,
        "cancelled before the commit was sent",
        "a stale parent behind a cancellation",
    );
    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "{:?}", wire(&captures));
    assert_judgement(&captures, 5, HEAD_2, REGULAR_SIZE, "the second judgement");
    assert_eq!(captures.len(), 9, "{:?}", wire(&captures));
}

async fn assert_cancel_after_the_lookups_sends_no_commit(op: Op) {
    let (hub, layer) = connected().await;
    let gate = ResponseGate::new();
    hub.script_hub(vec![
        head(HEAD_1),
        lookups(HEAD_1, vec![vec![op.source()], parents()]),
        Route::held("POST", PREUPLOAD, classified(DST, HEAD_1), &gate),
        commit_answers(vec![landed()]),
        read_back(),
    ]);
    let cancel = CancellationToken::new();

    let running = spawned(op, &layer, overwrite(), &cancel);
    held_request_arrived(&gate).await;
    cancel.cancel();
    let err = outcome_of(running, "a cancelled classification")
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Cancelled, "{op:?}: {err}");

    gate.release();
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 4, "{op:?}: {:?}", wire(&captures));
    assert_judgement(&captures, 0, HEAD_1, op.source_size(), "the judgement");
    assert!(commits(&captures).is_empty(), "{op:?}");
}

/// A lookup the Hub answers wrongly fails closed with a fixed sentence,
/// before any classification or commit: an entry for another path, an
/// entry of an unknown type at either end or above the destination, a
/// source file entry without an object id, and a destination lookup that
/// answers a path it was not asked or one path twice.
#[tokio::test]
async fn a_rename_lookup_the_hub_answers_wrongly_fails_closed() {
    let (hub, layer) = connected().await;
    let source_type = "rename source has an entry type this plugin does not recognise";
    let destination_type = "rename destination has an entry type this plugin does not recognise";
    let of_type = |entry_type: &str, path: &str| json!({ "type": entry_type, "oid": OTHER_OID, "size": 0, "path": path });
    let legs = [
        (
            "the source lookup answers another path",
            vec![vec![file_entry(
                "data/other.bin",
                REGULAR_OID,
                REGULAR_SIZE,
            )]],
            WRONG_PATH_TEXT,
        ),
        (
            "the source has an unknown type",
            vec![vec![of_type("symlink", SRC)]],
            source_type,
        ),
        (
            "the source has no object id",
            vec![vec![
                json!({ "type": "file", "size": REGULAR_SIZE, "path": SRC }),
            ]],
            "Hugging Face paths-info named the rename source without an object id",
        ),
        (
            "the destination has an unknown type",
            vec![
                vec![regular_source()],
                at_destination(of_type("symlink", DST)),
            ],
            destination_type,
        ),
        (
            "the destination lookup answers a path it was not asked",
            vec![
                vec![regular_source()],
                vec![directory_entry("out"), directory_entry("elsewhere")],
            ],
            WRONG_PATH_TEXT,
        ),
        (
            "the destination lookup answers one path twice",
            vec![
                vec![regular_source()],
                vec![directory_entry("out"), directory_entry("out")],
            ],
            WRONG_PATH_TEXT,
        ),
        (
            "a path above the destination has an unknown type",
            vec![
                vec![regular_source()],
                vec![directory_entry("out"), of_type("commit", "out/sub")],
            ],
            destination_type,
        ),
    ];
    for (what, answers, message) in legs {
        let expected_lookups = answers.len();
        hub.script_hub(vec![
            head(HEAD_1),
            lookups(HEAD_1, answers),
            preupload_answers(vec![classified(DST, HEAD_1)]),
            commit_answers(vec![landed()]),
        ]);

        let err = Op::Rename.transfer(&layer, overwrite()).await.unwrap_err();
        assert_error(&err, ErrorCode::Internal, message, what);

        let captures = hub.hub_captures();
        assert_eq!(
            lookup_paths(&captures, HEAD_1).len(),
            expected_lookups,
            "{what}: {:?}",
            wire(&captures)
        );
        assert!(preuploads(&captures).is_empty(), "{what}");
        assert!(commits(&captures).is_empty(), "{what}");
    }
}

/// A destination one of whose parent paths is a file is `InvalidArgument`
/// under every `if_dest`, answered by the destination lookup: no
/// classification and no commit. The Hub answers such a lookup with the
/// file and nothing below it.
#[tokio::test]
async fn a_rename_onto_a_path_under_a_file_is_refused_without_a_commit() {
    assert_a_destination_under_a_file_is_refused(Op::Rename).await;
}

async fn assert_a_destination_under_a_file_is_refused(op: Op) {
    let (hub, layer) = connected().await;
    let under = [
        (
            "the first path above is a file",
            vec![file_entry("out", OTHER_OID, OTHER_SIZE)],
        ),
        (
            "the second path above is a file",
            vec![
                directory_entry("out"),
                file_entry("out/sub", OTHER_OID, OTHER_SIZE),
            ],
        ),
    ];
    for (shape, destination) in under {
        for options in [fail(), overwrite(), match_etag(OTHER_OID)] {
            let what = format!("{shape}, {:?}", options.if_dest);
            hub.script_hub(routes(
                judgement(op.source(), destination.clone()),
                [commit_answers(vec![landed()]), read_back()],
            ));

            let err = op.transfer(&layer, options).await.unwrap_err();
            assert_error(
                &err,
                ErrorCode::InvalidArgument,
                &format!("{} destination lies under a file", op.name()),
                &what,
            );
            assert_refused_at_the_destination(&hub, &what);
        }
    }
}

/// A destination the repository's ignore rules exclude is `InvalidArgument`
/// with no commit, the refusal a write to that path answers; nothing is
/// sent after the classification, so the source is not touched. A
/// classification that does not state the ignore verdict, or names no file,
/// is `Internal`, and one the Hub refuses is its mapped error. The
/// classification is asked once per judgement: a destination excluded at a
/// re-armed head is refused there, after one commit and two
/// classifications.
#[tokio::test]
async fn a_rename_onto_a_destination_the_ignore_rules_exclude_is_refused_without_a_commit() {
    assert_an_ignored_destination_is_refused(Op::Rename).await;
}

async fn assert_an_ignored_destination_is_refused(op: Op) {
    let (hub, layer) = connected().await;
    let ignored_text = format!(
        "the repository's ignore rules exclude the {} destination",
        op.name()
    );
    let unclassified = json_response(
        200,
        &json!({ "files": [{ "path": DST, "uploadMode": "lfs" }], "commitOid": HEAD_1 }),
    );
    let unnamed = json_response(200, &json!({ "files": [], "commitOid": HEAD_1 }));
    let legs = [
        (
            "an excluded destination",
            ignored(DST, HEAD_1),
            ErrorCode::InvalidArgument,
            ignored_text.as_str(),
        ),
        (
            "no ignore verdict",
            unclassified,
            ErrorCode::Internal,
            "Hugging Face preupload answered without an ignore classification",
        ),
        (
            "no classified file",
            unnamed,
            ErrorCode::Internal,
            "Hugging Face preupload answer names no classification for the path",
        ),
        (
            "a refused classification",
            status_response(500),
            ErrorCode::Transient,
            "Hugging Face returned transient status 500",
        ),
    ];
    for (what, answer, code, message) in legs {
        hub.script_hub(vec![
            head(HEAD_1),
            lookups(HEAD_1, vec![vec![op.source()], parents()]),
            preupload_answers(vec![answer]),
            commit_answers(vec![landed()]),
            read_back(),
        ]);

        let err = op.transfer(&layer, overwrite()).await.unwrap_err();
        assert_error(&err, code, message, what);

        let captures = hub.hub_captures();
        assert_eq!(captures.len(), 4, "{what}: {:?}", wire(&captures));
        assert_judgement(&captures, 0, HEAD_1, op.source_size(), what);
    }

    hub.script_hub(vec![
        moving_head(&[HEAD_1, HEAD_2]),
        lookups(HEAD_1, vec![vec![op.source()], parents()]),
        lookups(HEAD_2, vec![vec![op.source()], parents()]),
        preupload_answers(vec![classified(DST, HEAD_1), ignored(DST, HEAD_2)]),
        commit_answers(vec![stale_parent(), landed()]),
        read_back(),
    ]);
    let err = op.transfer(&layer, overwrite()).await.unwrap_err();
    assert_error(
        &err,
        ErrorCode::InvalidArgument,
        &ignored_text,
        "excluded at the re-armed head",
    );
    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "{:?}", wire(&captures));
    assert_eq!(preuploads(&captures).len(), 2, "{:?}", wire(&captures));
    assert_eq!(captures.len(), 9, "{:?}", wire(&captures));
}

// === The copy ===

/// The decline of a copy whose source is a regular file.
const REGULAR_COPY_TEXT: &str = "a huggingface repository copy is native for an LFS file only; \
     the source is a regular file, whose bytes a commit would have to carry";
const REGULAR_COPY_NEXT_ACTION: &str = "copy through a stack that carries copy_rename_fallback, \
     or read the source and write the destination";

/// `result` describes the object [`SHA`] at `path` as of `version`.
fn assert_copied_object(result: &WriteResult, path: &str, version: &str, what: &str) {
    let info = &result.info;
    assert_eq!(info.address, repo_address(path), "{what}");
    assert_eq!(info.kind, ObjectKind::File, "{what}");
    assert_eq!(info.etag.as_deref(), Some(SHA), "{what}");
    assert_eq!(info.etag_strength, EtagStrength::Strong, "{what}");
    assert_eq!(info.size, Some(SIZE), "{what}");
    assert_eq!(info.version.as_deref(), Some(version), "{what}");
    assert_eq!(info.versioned_address, None, "{what}");
    assert_eq!(
        info.checksums
            .get(&ChecksumAlgorithm::sha256())
            .map(|sha256| sha256.to_vec()),
        Some(sha256_bytes(SHA)),
        "{what}"
    );
}

/// A copy of an LFS file is the head read, the two lookups, one
/// classification, one commit and the read-back at that commit. The commit
/// names the judged head as `parentCommit`, with no precondition at all,
/// under the default summary, and carries one `lfsFile` line naming the
/// destination path and the source's sha256 and size: no batch call, no
/// upload, and no `deletedFile` line when a file is at the destination,
/// which the line replaces by itself. The result is the destination's
/// entry at the commit, with its commit facts.
#[tokio::test]
async fn a_copy_of_an_lfs_file_is_one_commit_naming_the_source_object() {
    let (hub, layer) = connected().await;
    let legs = [
        ("an absent destination", parents()),
        (
            "a regular file at the destination",
            at_destination(regular_destination()),
        ),
        (
            "an LFS file with another object at the destination",
            at_destination(lfs_destination(OTHER_SHA)),
        ),
    ];
    for (what, destination) in legs {
        hub.script_hub(routes(
            judgement(lfs_source(), destination),
            [commit_answers(vec![landed()]), read_back()],
        ));

        let result = Op::Copy
            .transfer(&layer, overwrite())
            .await
            .unwrap_or_else(|err| panic!("{what}: {err}"))
            .expect("a copy answers a result");

        let captures = hub.hub_captures();
        assert_eq!(captures.len(), 6, "{what}: {:?}", wire(&captures));
        assert_judgement(&captures, 0, HEAD_1, SIZE, what);
        assert_eq!(
            wire(&captures)[4..],
            [
                format!("POST {COMMIT}"),
                format!("POST {}", paths_info_at(COMMIT_OID)),
            ],
            "{what}"
        );
        assert_commit(&captures[4], Op::Copy, HEAD_1, true, what);
        assert_eq!(
            json_body(&captures[5]),
            json!({ "paths": [DST], "expand": true }),
            "{what}: the read-back asks for the entry's commit facts"
        );
        assert_eq!(preuploads(&captures).len(), 1, "{what}");
        assert_no_upload(&hub, what);

        assert_copied_object(&result, DST, COMMIT_OID, what);
        assert_eq!(
            result.info.mtime,
            Some(timestamp(COMMIT_DATE)),
            "{what}: the result is dated by the commit"
        );
        assert_eq!(
            system_metadata(&result, "hf.last-commit.id"),
            Some(COMMIT_OID),
            "{what}"
        );
        assert_eq!(
            system_metadata(&result, "hf.last-commit.title"),
            Some(Op::Copy.default_summary().as_str()),
            "{what}"
        );
    }
}

/// A copy of a regular file is declined with `Unsupported`, naming where
/// to copy instead, after the head read and the source lookup and nothing
/// else: no destination lookup, no classification, no commit. A commit can
/// place a regular file at a second path only by carrying its bytes.
#[tokio::test]
async fn a_copy_of_a_regular_file_is_unsupported_after_two_reads_and_no_commit() {
    let (hub, layer) = connected().await;
    for options in [overwrite(), fail(), match_etag(OTHER_OID)] {
        let what = format!("{:?}", options.if_dest);
        hub.script_hub(routes(
            judgement(regular_source(), at_destination(regular_destination())),
            [commit_answers(vec![landed()]), read_back()],
        ));

        let err = Op::Copy.transfer(&layer, options).await.unwrap_err();
        assert_error(&err, ErrorCode::Unsupported, REGULAR_COPY_TEXT, &what);
        assert_eq!(err.next_action(), Some(REGULAR_COPY_NEXT_ACTION), "{what}");
        assert_refused_at_the_source(&hub, &what);
        assert_no_upload(&hub, &what);
    }
}

/// A landed copy whose read-back cannot be made or used, refused by the
/// Hub, answered with a body that does not decode, or answered with an
/// entry of a type this plugin cannot describe, still succeeds: the result
/// carries what the plugin holds about the object it committed, its sha256
/// as etag and checksum, the source's size and the commit as version, and
/// no date or last-commit facts, which are the Hub's to state.
#[tokio::test]
async fn a_copy_whose_read_back_cannot_be_made_reports_the_committed_facts() {
    let (hub, layer) = connected().await;
    let answers = [
        ("a refused read-back", status_response(500)),
        (
            "a read-back that does not decode",
            ScriptedResponse::ok(b"not a paths-info answer"),
        ),
        (
            "a read-back naming the destination with a type this plugin cannot describe",
            entries(vec![with_last_commit(
                json!({ "type": "symlink", "oid": OTHER_POINTER_OID, "size": SIZE, "path": DST }),
                COMMIT_OID,
                &Op::Copy.default_summary(),
                COMMIT_DATE,
            )]),
        ),
    ];
    for (what, answer) in answers {
        hub.script_hub(routes(
            judgement(lfs_source(), parents()),
            [
                commit_answers(vec![landed()]),
                Route::new("POST", &paths_info_at(COMMIT_OID), answer),
            ],
        ));

        let result = Op::Copy
            .transfer(&layer, overwrite())
            .await
            .unwrap_or_else(|err| panic!("{what}: {err}"))
            .expect("a copy answers a result");

        assert_copied_object(&result, DST, COMMIT_OID, what);
        assert_eq!(result.info.mtime, None, "{what}");
        assert_eq!(
            system_metadata(&result, "hf.last-commit.id"),
            None,
            "{what}"
        );
        let captures = hub.hub_captures();
        assert_eq!(commits(&captures).len(), 1, "{what}: {:?}", wire(&captures));
        assert_eq!(captures.len(), 6, "{what}: {:?}", wire(&captures));
    }
}

/// A read-back the Hub answers with no entry is not a read-back that could
/// not be made: the Hub states that the commit it accepted does not hold
/// the destination. The copy is `Internal`, not retryable and not a
/// success on facts the plugin assembled itself, and the next action says
/// the source is unchanged.
#[tokio::test]
async fn a_copy_whose_commit_does_not_hold_the_destination_is_not_a_success() {
    let (hub, layer) = connected().await;
    hub.script_hub(routes(
        judgement(lfs_source(), parents()),
        [
            commit_answers(vec![landed()]),
            lookups(COMMIT_OID, vec![Vec::new()]),
        ],
    ));

    let err = Op::Copy.transfer(&layer, overwrite()).await.unwrap_err();
    assert_error(
        &err,
        ErrorCode::Internal,
        "Hugging Face accepted the copy's commit, but that commit does not hold the destination",
        "an empty read-back",
    );
    assert_eq!(
        err.next_action(),
        Some("stat the destination on the branch; the source is unchanged")
    );
    assert!(!err.code().retryable());
    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "{:?}", wire(&captures));
    assert_eq!(captures.len(), 6, "{:?}", wire(&captures));
}

/// A copy onto a destination that already holds the object commits
/// nothing, under `Overwrite` and under a `MatchEtag` naming that object:
/// the result is the destination's entry at the judged head, and neither a
/// classification nor a commit is sent. `Fail` is judged first, so the
/// same destination is `AlreadyExists` under it.
#[tokio::test]
async fn a_copy_onto_a_destination_already_holding_the_object_commits_nothing() {
    let (hub, layer) = connected().await;
    let script = || {
        routes(
            judgement(lfs_source(), at_destination(lfs_destination(SHA))),
            [commit_answers(vec![landed()]), read_back()],
        )
    };
    let lookup = format!("POST {}", paths_info_at(HEAD_1));

    for (what, options) in [("Overwrite", overwrite()), ("MatchEtag", match_etag(SHA))] {
        hub.script_hub(script());
        let result = Op::Copy
            .transfer(&layer, options)
            .await
            .unwrap_or_else(|err| panic!("{what}: {err}"))
            .expect("a copy answers a result");
        assert_copied_object(&result, DST, HEAD_1, what);
        assert_eq!(
            wire(&hub.hub_captures()),
            [format!("GET {REVISION}"), lookup.clone(), lookup.clone()],
            "{what}: the head and the two lookups; no preupload, no commit"
        );
    }

    hub.script_hub(script());
    let err = Op::Copy.transfer(&layer, fail()).await.unwrap_err();
    assert_error(
        &err,
        ErrorCode::AlreadyExists,
        &fresh_object_text(Op::Copy),
        "Fail",
    );
    assert_refused_at_the_destination(&hub, "Fail");
}

/// Every copy names the head it judged as `parentCommit`: under
/// `Overwrite`, under `Fail` onto an absent destination and under
/// `MatchEtag`, with and without `if_source`. `Fail` onto a destination
/// that exists is `AlreadyExists` with no commit.
#[tokio::test]
async fn every_copy_names_the_head_it_judged() {
    let (hub, layer) = connected().await;
    let guarded_by_source = |mut options: Options| {
        options.if_source = Some(SHA.to_string());
        options
    };
    let legs = [
        ("Overwrite", overwrite(), parents()),
        ("Fail", fail(), parents()),
        (
            "MatchEtag",
            match_etag(OTHER_OID),
            at_destination(regular_destination()),
        ),
    ];
    for (name, options, destination) in legs {
        for (what, options) in [
            (name.to_string(), options.clone()),
            (format!("{name} with if_source"), guarded_by_source(options)),
        ] {
            hub.script_hub(routes(
                judgement(lfs_source(), destination.clone()),
                [commit_answers(vec![landed()]), read_back()],
            ));
            Op::Copy
                .transfer(&layer, options)
                .await
                .unwrap_or_else(|err| panic!("{what}: {err}"));
            let captures = hub.hub_captures();
            let sent = commits(&captures);
            assert_eq!(sent.len(), 1, "{what}: {:?}", wire(&captures));
            assert_eq!(parent_commit(sent[0]).as_deref(), Some(HEAD_1), "{what}");
            assert_commit(sent[0], Op::Copy, HEAD_1, false, &what);
        }
    }

    for options in [fail(), guarded_by_source(fail())] {
        hub.script_hub(routes(
            judgement(lfs_source(), at_destination(regular_destination())),
            [commit_answers(vec![landed()]), read_back()],
        ));
        let err = Op::Copy.transfer(&layer, options).await.unwrap_err();
        assert_error(
            &err,
            ErrorCode::AlreadyExists,
            &fresh_object_text(Op::Copy),
            "Fail onto a file",
        );
        assert_refused_at_the_destination(&hub, "Fail onto a file");
    }
}

/// `IfDestExists::Fail` is judged before the destination's kind for a copy
/// as for a rename: a file and a directory at the destination are both
/// `AlreadyExists`, and an absent destination is one commit naming the
/// head.
#[tokio::test]
async fn a_copy_under_fail_judges_the_destination_before_its_kind() {
    assert_fail_is_judged_before_the_kind(Op::Copy).await;
}

/// `IfDestExists::MatchEtag` is judged against the destination's entry at
/// the head for a copy as for a rename: an equal etag commits the `lfsFile`
/// line naming the head, another etag is `PreconditionFailed` carrying the
/// etag found, an absent destination is `NotFound`, and an empty etag is
/// `InvalidArgument` before any request.
#[tokio::test]
async fn a_copy_under_match_etag_judges_the_destination_at_the_head() {
    assert_match_etag_is_judged_at_the_head(Op::Copy).await;
}

/// `if_source` is compared with the source's etag, the sha256 of an LFS
/// file and the blob id of a regular one. A stale etag is
/// `PreconditionFailed` carrying the etag found, for a regular source too:
/// the compare precedes the decline, so a stale `if_source` is never
/// `Unsupported`. An equal etag commits, naming the head.
#[tokio::test]
async fn a_copy_honours_if_source_against_the_sources_etag() {
    let (hub, layer) = connected().await;
    for (what, source, etag) in [
        ("an LFS source", lfs_source(), SHA),
        ("a regular source", regular_source(), REGULAR_OID),
    ] {
        hub.script_hub(routes(
            judgement(source, parents()),
            [commit_answers(vec![landed()]), read_back()],
        ));
        let err = Op::Copy
            .transfer(&layer, if_source(STALE))
            .await
            .unwrap_err();
        assert_error(
            &err,
            ErrorCode::PreconditionFailed,
            "Hugging Face copy source etag changed",
            what,
        );
        assert_identity(&err, etag, what);
        assert_refused_at_the_source(&hub, what);
    }

    hub.script_hub(routes(
        judgement(lfs_source(), parents()),
        [commit_answers(vec![landed()]), read_back()],
    ));
    Op::Copy
        .transfer(&layer, if_source(SHA))
        .await
        .expect("an equal etag takes the copy");
    let captures = hub.hub_captures();
    let sent = commits(&captures);
    assert_eq!(sent.len(), 1, "{:?}", wire(&captures));
    assert_commit(sent[0], Op::Copy, HEAD_1, false, "an equal etag");
}

/// A copy of a source the head does not hold is `NotFound`, and one whose
/// source or destination is a directory is `InvalidArgument` naming the
/// end; none sends a commit.
#[tokio::test]
async fn a_copy_of_a_missing_source_or_a_directory_sends_no_commit() {
    assert_a_missing_source_is_not_found(Op::Copy).await;
    assert_directories_are_refused(Op::Copy).await;
}

/// A copy whose two addresses name one object, the source unpinned, is
/// `Conflict` before any request, with and without `Fail`.
#[tokio::test]
async fn a_copy_onto_itself_is_a_conflict_before_any_request() {
    let (hub, layer) = connected().await;
    hub.script_hub(routes(
        judgement(lfs_source(), parents()),
        [commit_answers(vec![landed()]), read_back()],
    ));

    for (what, options) in [("plain", overwrite()), ("Fail", fail())] {
        let err = Op::Copy
            .run(&layer, repo_address(SRC), repo_address(SRC), options, None)
            .await
            .unwrap_err();
        assert_error(
            &err,
            ErrorCode::Conflict,
            "copy source and destination are the same object",
            what,
        );
    }
    assert_eq!(hub.hub_hits(), 0, "the refusal precedes any request");
}

/// A copy source may carry a revision pin, and is then looked up at that
/// revision while the destination is judged at the branch head: the commit
/// names the object the pinned entry carries. With the same path at both
/// ends that is not a copy onto itself: the pinned revision's object is
/// committed at the path, over what the head holds there. `if_source` is
/// compared with the entry at the pin, and a pinned regular file is
/// declined like any regular source.
#[tokio::test]
async fn a_copy_from_a_pinned_revision_reads_the_source_there() {
    let (hub, layer) = connected().await;
    let pinned = repo_address(&format!("{SRC}?revision={PIN}"));
    let at_the_pin = format!("POST {}", paths_info_at(PIN));
    let at_the_head = format!("POST {}", paths_info_at(HEAD_1));

    // Another destination path.
    hub.script_hub(vec![
        head(HEAD_1),
        lookups(PIN, vec![vec![lfs_source()]]),
        lookups(HEAD_1, vec![parents()]),
        preupload_answers(vec![classified(DST, HEAD_1)]),
        commit_answers(vec![landed()]),
        read_back(),
    ]);
    let result = Op::Copy
        .run(&layer, pinned.clone(), repo_address(DST), overwrite(), None)
        .await
        .expect("the pinned copy lands")
        .expect("a copy answers a result");
    assert_copied_object(&result, DST, COMMIT_OID, "another destination path");
    let captures = hub.hub_captures();
    assert_eq!(
        wire(&captures),
        [
            format!("GET {REVISION}"),
            at_the_pin.clone(),
            at_the_head.clone(),
            format!("POST {PREUPLOAD}"),
            format!("POST {COMMIT}"),
            format!("POST {}", paths_info_at(COMMIT_OID)),
        ]
    );
    assert_eq!(lookup_paths(&captures, PIN), [[SRC]]);
    assert_eq!(lookup_paths(&captures, HEAD_1), [[DST, "out", "out/sub"]]);
    assert_commit(&captures[4], Op::Copy, HEAD_1, false, "a pinned source");

    // The same path at both ends, where the head holds another object.
    let at_the_path = || {
        vec![
            lfs_file_entry(SRC, OTHER_POINTER_OID, OTHER_SHA, SIZE),
            directory_entry("data"),
        ]
    };
    let restore = || {
        vec![
            head(HEAD_1),
            lookups(PIN, vec![vec![lfs_source()]]),
            lookups(HEAD_1, vec![at_the_path()]),
            preupload_answers(vec![classified(SRC, HEAD_1)]),
            commit_answers(vec![landed()]),
            lookups(COMMIT_OID, vec![vec![copied_entry(SRC)]]),
        ]
    };
    hub.script_hub(restore());
    let result = Op::Copy
        .run(
            &layer,
            pinned.clone(),
            repo_address(SRC),
            if_source(SHA),
            None,
        )
        .await
        .expect("a pinned source at the destination's path is not a copy onto itself")
        .expect("a copy answers a result");
    assert_copied_object(&result, SRC, COMMIT_OID, "the same path");
    let captures = hub.hub_captures();
    assert_eq!(lookup_paths(&captures, PIN), [[SRC]]);
    assert_eq!(lookup_paths(&captures, HEAD_1), [[SRC, "data"]]);
    assert_eq!(
        preuploads(&captures),
        [json!({ "files": [{ "path": SRC, "size": SIZE, "sample": "" }] })]
    );
    let sent = commits(&captures);
    assert_eq!(sent.len(), 1, "{:?}", wire(&captures));
    assert_commit_lines(
        sent[0],
        &format!("Copy {SRC} to {SRC} with ovstorage"),
        HEAD_1,
        vec![json!({
            "key": "lfsFile",
            "value": { "path": SRC, "algo": "sha256", "oid": SHA, "size": SIZE },
        })],
        "the same path",
    );

    // `if_source` names what the head holds, not what the pin holds.
    hub.script_hub(restore());
    let err = Op::Copy
        .run(
            &layer,
            pinned.clone(),
            repo_address(SRC),
            if_source(OTHER_SHA),
            None,
        )
        .await
        .unwrap_err();
    assert_error(
        &err,
        ErrorCode::PreconditionFailed,
        "Hugging Face copy source etag changed",
        "if_source against the pin",
    );
    assert_identity(&err, SHA, "if_source against the pin");
    assert_eq!(
        wire(&hub.hub_captures()),
        [format!("GET {REVISION}"), at_the_pin.clone()]
    );

    // A pinned regular file.
    hub.script_hub(vec![
        head(HEAD_1),
        lookups(PIN, vec![vec![regular_source()]]),
        lookups(HEAD_1, vec![parents()]),
        preupload_answers(vec![classified(DST, HEAD_1)]),
        commit_answers(vec![landed()]),
        read_back(),
    ]);
    let err = Op::Copy
        .run(&layer, pinned, repo_address(DST), overwrite(), None)
        .await
        .unwrap_err();
    assert_error(
        &err,
        ErrorCode::Unsupported,
        REGULAR_COPY_TEXT,
        "a pinned regular source",
    );
    assert_eq!(
        wire(&hub.hub_captures()),
        [format!("GET {REVISION}"), at_the_pin]
    );
}

/// A copy onto a pinned destination is `InvalidArgument` before any
/// request: a commit lands on the branch, not on a revision.
#[tokio::test]
async fn a_copy_onto_a_pinned_destination_is_invalid_argument() {
    let (hub, layer) = connected().await;
    hub.script_hub(routes(
        judgement(lfs_source(), parents()),
        [commit_answers(vec![landed()]), read_back()],
    ));

    for revision in ["main", PIN] {
        let destination = repo_address(&format!("{DST}?revision={revision}"));
        let err = Op::Copy
            .plain(&layer, repo_address(SRC), destination)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{revision}: {err}");
        assert!(
            err.message().starts_with("copy(dst): "),
            "{revision}: a pinned address is refused as one: {}",
            err.message()
        );
    }
    assert_eq!(hub.hub_hits(), 0, "the refusal precedes any request");
}

/// How a copy that drew one `412` ends at the new head.
enum Rearmed {
    /// A second commit, naming the new head.
    Commits,
    /// No second commit: the destination holds the object there.
    Elided,
    /// No second commit: the judgement's own refusal, and the etag a
    /// `PreconditionFailed` carries.
    Refused(ErrorCode, String, Option<&'static str>),
}

/// A `412` to a copy's commit runs the whole judgement again at the new
/// head. Where it still holds, a second commit names the new head. A
/// destination that became a directory is `InvalidArgument`, one that
/// appeared under `Fail` is `AlreadyExists`, and one whose etag changed
/// under `MatchEtag` is `PreconditionFailed` carrying it, each after the
/// one commit judged at the first head; a destination that already holds
/// the object there ends the copy with no second commit, reported at the
/// new head. A head that moves under every commit is `Conflict` after
/// three.
#[tokio::test]
async fn a_copy_rearms_on_a_moved_head() {
    let (hub, layer) = connected().await;
    let legs = [
        (
            "Overwrite, the judgement still holds",
            overwrite(),
            parents(),
            parents(),
            Rearmed::Commits,
        ),
        (
            "Overwrite, the destination became a directory",
            overwrite(),
            parents(),
            at_destination(directory_entry(DST)),
            Rearmed::Refused(
                ErrorCode::InvalidArgument,
                "copy destination is a directory".to_string(),
                None,
            ),
        ),
        (
            "Overwrite, the destination holds the object",
            overwrite(),
            parents(),
            at_destination(lfs_destination(SHA)),
            Rearmed::Elided,
        ),
        (
            "Fail, the destination is still absent",
            fail(),
            parents(),
            parents(),
            Rearmed::Commits,
        ),
        (
            "Fail, the destination appeared",
            fail(),
            parents(),
            at_destination(regular_destination()),
            Rearmed::Refused(ErrorCode::AlreadyExists, fresh_object_text(Op::Copy), None),
        ),
        (
            "MatchEtag, the destination's etag changed",
            match_etag(OTHER_OID),
            at_destination(regular_destination()),
            at_destination(file_entry(DST, REGULAR_OID, REGULAR_SIZE)),
            Rearmed::Refused(
                ErrorCode::PreconditionFailed,
                "Hugging Face copy destination etag changed".to_string(),
                Some(REGULAR_OID),
            ),
        ),
    ];
    for (what, options, first, second, rearmed) in legs {
        hub.script_hub(vec![
            moving_head(&[HEAD_1, HEAD_2]),
            lookups(HEAD_1, vec![vec![lfs_source()], first]),
            lookups(HEAD_2, vec![vec![lfs_source()], second]),
            preupload_answers(vec![classified(DST, HEAD_1), classified(DST, HEAD_2)]),
            commit_answers(vec![stale_parent(), landed()]),
            read_back(),
        ]);

        let outcome = Op::Copy.transfer(&layer, options).await;
        let captures = hub.hub_captures();
        let parents_named: Vec<_> = commits(&captures)
            .into_iter()
            .map(|commit| parent_commit(commit).expect("every commit names a parent"))
            .collect();
        match rearmed {
            Rearmed::Commits => {
                let result = outcome
                    .unwrap_or_else(|err| panic!("{what}: {err}"))
                    .expect("a copy answers a result");
                assert_copied_object(&result, DST, COMMIT_OID, what);
                assert_eq!(parents_named, [HEAD_1, HEAD_2], "{what}");
                assert_eq!(preuploads(&captures).len(), 2, "{what}");
            }
            Rearmed::Elided => {
                let result = outcome
                    .unwrap_or_else(|err| panic!("{what}: {err}"))
                    .expect("a copy answers a result");
                assert_copied_object(&result, DST, HEAD_2, what);
                assert_eq!(parents_named, [HEAD_1], "{what}");
                assert_eq!(preuploads(&captures).len(), 1, "{what}");
            }
            Rearmed::Refused(code, message, etag) => {
                let err = outcome.unwrap_err();
                assert_error(&err, code, &message, what);
                if let Some(etag) = etag {
                    assert_identity(&err, etag, what);
                }
                assert_eq!(
                    parents_named,
                    [HEAD_1],
                    "{what}: the one commit was judged at the first head"
                );
                assert_eq!(preuploads(&captures).len(), 1, "{what}");
            }
        }
        assert_eq!(
            lookup_paths(&captures, HEAD_2),
            [vec![SRC], vec![DST, "out", "out/sub"]],
            "{what}: both ends are judged again at the new head"
        );
        assert_no_upload(&hub, what);
    }

    assert_three_stale_parents_are_a_conflict(Op::Copy).await;
}

/// A copy whose commit applied nothing and whose source is a regular file
/// at the new head is declined there as a copy of a regular file is at the
/// first: `Unsupported`, naming where to copy instead. The refused commit
/// changed nothing on the branch, so a layer that emulates the copy from
/// that answer performs the whole of it. The commit is the one judged at
/// the first head, and the source lookup at the new head is the last
/// request: no destination lookup, no classification, no second commit. It
/// holds after a `412` and after a `409` or `404` on a moved head.
#[tokio::test]
async fn a_copy_whose_source_became_a_regular_file_at_the_new_head_is_declined() {
    let (hub, layer) = connected().await;
    for (what, answer, head_reads_expected) in [
        ("a 412", stale_parent(), 2),
        ("a 409 on a moved head", occupied(DST), 3),
        ("a 404 on a moved head", missing(DST), 3),
    ] {
        for options in [overwrite(), fail(), if_source(SHA)] {
            let what = format!(
                "{what}, {:?}, if_source {:?}",
                options.if_dest, options.if_source
            );
            hub.script_hub(vec![
                moving_head(&[HEAD_1, HEAD_2]),
                lookups(HEAD_1, vec![vec![lfs_source()], parents()]),
                lookups(HEAD_2, vec![vec![regular_source()], parents()]),
                preupload_answers(vec![classified(DST, HEAD_1), classified(DST, HEAD_2)]),
                commit_answers(vec![answer.clone(), landed()]),
                read_back(),
            ]);

            let err = Op::Copy
                .transfer(&layer, options.clone())
                .await
                .unwrap_err();
            if options.if_source.is_some() {
                // The compare with the source's etag comes first, for either
                // kind of source.
                assert_error(
                    &err,
                    ErrorCode::PreconditionFailed,
                    "Hugging Face copy source etag changed",
                    &what,
                );
                assert_identity(&err, REGULAR_OID, &what);
            } else {
                assert_error(&err, ErrorCode::Unsupported, REGULAR_COPY_TEXT, &what);
                assert_eq!(err.next_action(), Some(REGULAR_COPY_NEXT_ACTION), "{what}");
            }

            let captures = hub.hub_captures();
            let sent = commits(&captures);
            assert_eq!(sent.len(), 1, "{what}: {:?}", wire(&captures));
            assert_commit(sent[0], Op::Copy, HEAD_1, false, &what);
            assert_eq!(head_reads(&captures), head_reads_expected, "{what}");
            assert_eq!(
                lookup_paths(&captures, HEAD_2),
                [[SRC]],
                "{what}: the decline follows the source lookup at the new head"
            );
            assert_eq!(preuploads(&captures).len(), 1, "{what}");
            assert_eq!(
                wire(&captures).last(),
                Some(&format!("POST {}", paths_info_at(HEAD_2))),
                "{what}: nothing follows the source lookup"
            );
            assert_no_upload(&hub, &what);
        }
    }
}

/// The Hub's refusal of an `lfsFile` line whose object its LFS store does
/// not hold is `NotFound` with a fixed sentence and next action, whether
/// its words arrive in the header, in the body or in both, and never
/// carries them. Each refusal records one event naming the source's object
/// as `copied`, at `debug`: a `NotFound` is the caller's to act on. A `400`
/// with other words is the status table's `InvalidArgument` and records
/// none.
#[tokio::test]
async fn a_copy_the_hub_refuses_for_a_missing_lfs_object_is_not_found_without_its_text() {
    let capture = ProcessLogs::start();
    // Tests running in parallel record into the same capture, so an event
    // is read by the request id its answer carried.
    let refused_commit_events = |request_id: &str| -> Vec<_> {
        capture
            .recording()
            .events_with("lfs.source")
            .into_iter()
            .filter(|event| event.field_text("commit.request_id") == Some(request_id))
            .collect()
    };
    let (hub, layer) = connected().await;
    let text = no_object_text(DST);
    let answers = [
        ("the header and the body", no_object(DST)),
        ("the header alone", refusal(400, &text, "Bad request")),
        ("the body alone", refusal(400, "Bad request", &text)),
    ];
    for (case, (what, answer)) in answers.into_iter().enumerate() {
        let request_id = format!("Root=1-6b0f41ac-copy-{case}");
        let answer = with_header(answer, "x-request-id", &request_id);
        hub.script_hub(routes(
            judgement(lfs_source(), parents()),
            [commit_answers(vec![answer, landed()]), read_back()],
        ));
        let err = Op::Copy.transfer(&layer, overwrite()).await.unwrap_err();
        assert_error(
            &err,
            ErrorCode::NotFound,
            &object_missing_text(Op::Copy),
            what,
        );
        assert_eq!(
            err.next_action(),
            Some(object_missing_next_action(Op::Copy).as_str()),
            "{what}"
        );
        assert_no_hub_text(&err, &["Your push", "Offending", "Bad request"], what);
        assert_eq!(commits(&hub.hub_captures()).len(), 1, "{what}");

        let events = refused_commit_events(&request_id);
        assert_eq!(events.len(), 1, "{what}: {events:?}");
        let event = &events[0];
        assert_eq!(event.level(), tracing::Level::DEBUG, "{what}");
        assert_eq!(event.target(), "ovstorage.huggingface.backend", "{what}");
        assert_eq!(event.field_text("commit.op"), Some("copy"), "{what}");
        assert_eq!(event.field_text("commit.status"), Some("400"), "{what}");
        assert_eq!(event.field_text("lfs.path"), Some(DST), "{what}");
        assert_eq!(event.field_text("lfs.oid"), Some(SHA), "{what}");
        assert_eq!(
            event.field_text("lfs.size"),
            Some(SIZE.to_string().as_str()),
            "{what}"
        );
        assert_eq!(event.field_text("lfs.source"), Some("copied"), "{what}");
        assert_eq!(
            event.field_text("lfs.reason"),
            Some(text.chars().take(200).collect::<String>().as_str()),
            "{what}: the text that opens with the refusal's words"
        );
    }

    const OTHER_WORDS_ID: &str = "Root=1-6b0f41ac-copy-other";
    hub.script_hub(routes(
        judgement(lfs_source(), parents()),
        [
            commit_answers(vec![
                with_header(
                    refusal(400, "Bad request", "Bad request"),
                    "x-request-id",
                    OTHER_WORDS_ID,
                ),
                landed(),
            ]),
            read_back(),
        ],
    ));
    let err = Op::Copy.transfer(&layer, overwrite()).await.unwrap_err();
    assert_error(
        &err,
        ErrorCode::InvalidArgument,
        MALFORMED_TEXT,
        "other words",
    );
    assert_eq!(commits(&hub.hub_captures()).len(), 1);
    assert!(refused_commit_events(OTHER_WORDS_ID).is_empty());
}

/// A rename refused the same way records the same `debug` event. A rename
/// line names no object, so the event carries the source entry's: the
/// sha256 and size of an LFS source as `copied`, and for a regular source,
/// whose etag is a git blob id the LFS store never held, `none` with no
/// object id and no size. An LFS source whose object id is not a sha256,
/// one holding a format character, at 64 characters or at 64 bytes, or one
/// too short, is logged as `none` too, so the event never carries the
/// Hub's text as an object id; the rename answers as it does for any other
/// source.
#[tokio::test]
async fn a_rename_refused_for_a_missing_lfs_object_logs_the_object_of_an_lfs_source_only() {
    let capture = ProcessLogs::start();
    let (hub, layer) = connected().await;
    let size = SIZE.to_string();
    let reordering_oid = format!("\u{202e}{}", &SHA[1..]);
    assert_eq!(reordering_oid.chars().count(), SHA.len());
    // U+061C is two bytes: 64 bytes that spell 63 characters.
    let marked_oid = format!("{}\u{61c}", &SHA[..62]);
    assert_eq!(marked_oid.len(), SHA.len());
    let legs = [
        (
            "an LFS source",
            lfs_source(),
            "copied",
            SHA,
            Some(size.as_str()),
        ),
        ("a regular source", regular_source(), "none", "", None),
        (
            "an object id holding a format character",
            lfs_file_entry(SRC, POINTER_OID, &reordering_oid, SIZE),
            "none",
            "",
            None,
        ),
        (
            "an object id of 64 bytes ending in a format character",
            lfs_file_entry(SRC, POINTER_OID, &marked_oid, SIZE),
            "none",
            "",
            None,
        ),
        (
            "an object id that is too short",
            lfs_file_entry(SRC, POINTER_OID, &SHA[..40], SIZE),
            "none",
            "",
            None,
        ),
    ];
    for (case, (what, source, arrival, oid, size)) in legs.into_iter().enumerate() {
        let request_id = format!("Root=1-6b0f41ad-rename-{case}");
        hub.script_hub(routes(
            judgement(source, parents()),
            [commit_answers(vec![
                with_header(no_object(DST), "x-request-id", &request_id),
                landed(),
            ])],
        ));
        let err = Op::Rename.transfer(&layer, overwrite()).await.unwrap_err();
        assert_error(
            &err,
            ErrorCode::NotFound,
            &object_missing_text(Op::Rename),
            what,
        );

        let events: Vec<_> = capture
            .recording()
            .events_with("lfs.source")
            .into_iter()
            .filter(|event| event.field_text("commit.request_id") == Some(request_id.as_str()))
            .collect();
        assert_eq!(events.len(), 1, "{what}: {events:?}");
        let event = &events[0];
        assert_eq!(event.level(), tracing::Level::DEBUG, "{what}");
        assert_eq!(event.field_text("commit.op"), Some("rename"), "{what}");
        assert_eq!(event.field_text("lfs.path"), Some(DST), "{what}");
        assert_eq!(event.field_text("lfs.source"), Some(arrival), "{what}");
        assert_eq!(event.field_text("lfs.oid"), Some(oid), "{what}");
        assert_eq!(event.field_text("lfs.size"), size, "{what}");
    }
}

/// A copy's commit the Hub refuses is never `Unsupported` and never
/// retryable, as a rename's. An occupied-path `409` on an unmoved head is
/// `Conflict` under every `if_dest`, never `AlreadyExists`: a copy's
/// `AlreadyExists` comes from its lookup alone. A `409` with other words is
/// the generic `Conflict`, with no head read. A `408` is a lost answer:
/// settled by the destination's etag at the head without a precondition,
/// `CommitAmbiguous` with no read under one.
#[tokio::test]
async fn a_copy_commit_the_hub_refuses_is_never_unsupported_and_a_409_is_never_already_exists() {
    assert_refused_commits_are_never_unsupported(Op::Copy).await;

    let (hub, layer) = connected().await;
    for (what, options, destination) in [
        ("Fail", fail(), parents()),
        ("Overwrite", overwrite(), parents()),
        (
            "MatchEtag",
            match_etag(OTHER_OID),
            at_destination(regular_destination()),
        ),
    ] {
        hub.script_hub(routes(
            judgement(lfs_source(), destination),
            [commit_answers(vec![occupied(DST), landed()]), read_back()],
        ));
        let err = Op::Copy.transfer(&layer, options).await.unwrap_err();
        assert_error(&err, ErrorCode::Conflict, &occupied_text(Op::Copy), what);
        assert_eq!(
            err.next_action(),
            Some(occupied_next_action(Op::Copy).as_str()),
            "{what}"
        );
        assert_no_hub_text(
            &err,
            &["A file or folder with the name", &format!("\"{DST}\"")],
            what,
        );
        let captures = hub.hub_captures();
        assert_eq!(commits(&captures).len(), 1, "{what}: {:?}", wire(&captures));
        assert_eq!(
            wire(&captures)[4..],
            [format!("POST {COMMIT}"), format!("GET {REVISION}")],
            "{what}: one head read follows the commit, and nothing follows it"
        );
    }

    hub.script_hub(routes(
        judgement(lfs_source(), parents()),
        [
            commit_answers(vec![
                refusal(409, "Conflict: something else", "Conflict: something else"),
                landed(),
            ]),
            read_back(),
        ],
    ));
    let err = Op::Copy.transfer(&layer, fail()).await.unwrap_err();
    assert_error(
        &err,
        ErrorCode::Conflict,
        PLAIN_CONFLICT_TEXT,
        "other words",
    );
    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "{:?}", wire(&captures));
    assert_eq!(head_reads(&captures), 1, "no head read follows");

    // A `408` without a precondition is settled by the head.
    hub.script_hub(vec![
        moving_head(&[HEAD_1, HEAD_2]),
        lookups(HEAD_1, vec![vec![lfs_source()], parents()]),
        lookups(HEAD_2, vec![vec![lfs_destination(SHA)]]),
        preupload_answers(vec![classified(DST, HEAD_1)]),
        commit_answers(vec![status_response(408), landed()]),
        read_back(),
    ]);
    let result = Op::Copy
        .transfer(&layer, overwrite())
        .await
        .expect("the head shows the copy")
        .expect("a copy answers a result");
    assert_copied_object(&result, DST, HEAD_2, "a 408 the head settles");
    assert_eq!(commits(&hub.hub_captures()).len(), 1);

    // A `408` under a precondition is reported without a read.
    hub.script_hub(routes(
        judgement(lfs_source(), parents()),
        [
            commit_answers(vec![status_response(408), landed()]),
            read_back(),
        ],
    ));
    let err = Op::Copy.transfer(&layer, fail()).await.unwrap_err();
    assert_error(
        &err,
        ErrorCode::CommitAmbiguous,
        &guarded_lost_text(Op::Copy, TIMED_OUT_TEXT),
        "a 408 under a precondition",
    );
    assert!(!err.code().retryable());
    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1);
    assert_eq!(
        wire(&captures).last().map(String::as_str),
        Some(format!("POST {COMMIT}").as_str()),
        "no request follows the commit"
    );
}

/// A copy's destination under a file, and one the repository's ignore
/// rules exclude, are refused as a rename's are, with no commit.
#[tokio::test]
async fn a_copy_onto_a_path_under_a_file_or_an_ignored_path_is_refused_without_a_commit() {
    assert_a_destination_under_a_file_is_refused(Op::Copy).await;
    assert_an_ignored_destination_is_refused(Op::Copy).await;
}

/// A copy whose commit is in flight when the caller cancels is settled all
/// the same: a commit the Hub applied is a success and its read-back is
/// still made, and one whose answer is lost is reconciled against the
/// head. It is never `Cancelled`, and one commit is sent. A copy cancelled
/// while its classification is unanswered sends no commit.
#[tokio::test]
async fn a_copy_commit_in_flight_is_settled_even_when_the_caller_cancels() {
    let (hub, layer) = connected().await;

    // The commit landed.
    let gate = ResponseGate::new();
    hub.script_hub(routes(
        judgement(lfs_source(), parents()),
        [Route::held("POST", COMMIT, landed(), &gate), read_back()],
    ));
    let cancel = CancellationToken::new();
    let running = spawned(Op::Copy, &layer, overwrite(), &cancel);
    held_request_arrived(&gate).await;
    cancel.cancel();
    gate.release();
    let result = outcome_of(running, "a landed commit")
        .await
        .expect("a sent commit is settled, not cancelled")
        .expect("a copy answers a result");
    assert_copied_object(&result, DST, COMMIT_OID, "a landed commit");
    assert_eq!(result.info.mtime, Some(timestamp(COMMIT_DATE)));
    let captures = hub.hub_captures();
    assert_eq!(commits(&captures).len(), 1, "{:?}", wire(&captures));
    assert_eq!(
        wire(&captures).last().map(String::as_str),
        Some(format!("POST {}", paths_info_at(COMMIT_OID)).as_str()),
        "the read-back is made after the cancellation"
    );

    // The answer was lost, and the head shows or does not show the copy.
    for (what, at_the_reconciled_head, lands) in [
        ("the head shows the copy", vec![lfs_destination(SHA)], true),
        ("the head does not show it", Vec::new(), false),
    ] {
        let gate = ResponseGate::new();
        hub.script_hub(vec![
            moving_head(&[HEAD_1, HEAD_2]),
            lookups(HEAD_1, vec![vec![lfs_source()], parents()]),
            lookups(HEAD_2, vec![at_the_reconciled_head]),
            preupload_answers(vec![classified(DST, HEAD_1)]),
            Route::held("POST", COMMIT, unreadable_answer(), &gate),
        ]);
        let cancel = CancellationToken::new();
        let running = spawned(Op::Copy, &layer, overwrite(), &cancel);
        held_request_arrived(&gate).await;
        cancel.cancel();
        gate.release();
        let outcome = outcome_of(running, what).await;
        if lands {
            let result = outcome
                .unwrap_or_else(|err| panic!("{what}: {err}"))
                .expect("a copy answers a result");
            assert_copied_object(&result, DST, HEAD_2, what);
        } else {
            let err = outcome.unwrap_err();
            assert_eq!(err.code(), ErrorCode::CommitAmbiguous, "{what}: {err}");
        }
        let captures = hub.hub_captures();
        assert_eq!(commits(&captures).len(), 1, "{what}: {:?}", wire(&captures));
        assert_eq!(lookup_paths(&captures, HEAD_2), [[DST]], "{what}");
    }

    assert_cancel_after_the_lookups_sends_no_commit(Op::Copy).await;
}

/// A copy without a destination precondition whose commit answer is lost
/// reads the branch head once and looks the destination up there. The
/// destination carrying the copied object is the copy's post-condition:
/// the copy succeeds, reported at that head, having sent one commit. A
/// copy's `if_source` does not change that: its line names the content
/// that was compared. Anything else at the destination, a directory whose
/// tree id equals the object's id included, is `CommitAmbiguous`, never
/// retryable, and so is a reconciliation whose head read or lookup fails.
#[tokio::test]
async fn a_lost_copy_answer_is_settled_by_the_destination_etag() {
    let (hub, layer) = connected().await;
    let lost_at = |at_the_reconciled_head: Vec<Value>, answer: ScriptedResponse| {
        vec![
            moving_head(&[HEAD_1, HEAD_2]),
            lookups(HEAD_1, vec![vec![lfs_source()], parents()]),
            lookups(HEAD_2, vec![at_the_reconciled_head]),
            preupload_answers(vec![classified(DST, HEAD_1)]),
            commit_answers(vec![answer, landed()]),
            read_back(),
        ]
    };

    for (what, answer) in lost_answers() {
        for options in [overwrite(), if_source(SHA)] {
            let what = format!("{what}, if_source {:?}", options.if_source);
            hub.script_hub(lost_at(vec![lfs_destination(SHA)], answer.clone()));

            let result = Op::Copy
                .transfer(&layer, options)
                .await
                .unwrap_or_else(|err| panic!("{what}: {err}"))
                .expect("a copy answers a result");
            assert_copied_object(&result, DST, HEAD_2, &what);

            let captures = hub.hub_captures();
            assert_eq!(commits(&captures).len(), 1, "{what}: {:?}", wire(&captures));
            assert_eq!(
                wire(&captures)[4..],
                [
                    format!("POST {COMMIT}"),
                    format!("GET {REVISION}"),
                    format!("POST {}", paths_info_at(HEAD_2)),
                ],
                "{what}"
            );
            assert_eq!(lookup_paths(&captures, HEAD_2), [[DST]], "{what}");
        }
    }

    for (what, at_the_reconciled_head) in [
        ("the destination is absent", Vec::new()),
        (
            "the destination holds a regular file",
            vec![regular_destination()],
        ),
        (
            "the destination holds another object",
            vec![lfs_destination(OTHER_SHA)],
        ),
        (
            "the destination is a directory whose id is the object's",
            vec![json!({ "type": "directory", "oid": SHA, "size": 0, "path": DST })],
        ),
    ] {
        hub.script_hub(lost_at(at_the_reconciled_head, status_response(502)));
        let err = Op::Copy.transfer(&layer, overwrite()).await.unwrap_err();
        assert_error(
            &err,
            ErrorCode::CommitAmbiguous,
            &lost_text(Op::Copy, "Hugging Face returned transient status 502"),
            what,
        );
        assert_eq!(
            err.next_action(),
            Some(lost_next_action(Op::Copy).as_str()),
            "{what}"
        );
        assert!(!err.code().retryable(), "{what}");
        let captures = hub.hub_captures();
        assert_eq!(commits(&captures).len(), 1, "{what}: {:?}", wire(&captures));
        assert_eq!(lookup_paths(&captures, HEAD_2), [[DST]], "{what}");
    }

    // A reconciliation read the Hub fails is not the copy's answer: the
    // commit's fate is still unknown, so the retryable code of the failed
    // read is not reported.
    let failing_head = Route::sequence(
        "GET",
        REVISION,
        vec![
            json_response(200, &json!({ "sha": HEAD_1 })),
            status_response(500),
        ],
    );
    for (what, reconciliation, head_reads_expected, lookups_expected) in [
        (
            "the head cannot be read",
            vec![
                failing_head,
                lookups(HEAD_2, vec![vec![lfs_destination(SHA)]]),
            ],
            2,
            0,
        ),
        (
            "the destination cannot be looked up",
            vec![
                moving_head(&[HEAD_1, HEAD_2]),
                lookup_answers(HEAD_2, vec![status_response(500)]),
            ],
            2,
            1,
        ),
    ] {
        hub.script_hub(routes(
            reconciliation,
            [
                lookups(HEAD_1, vec![vec![lfs_source()], parents()]),
                preupload_answers(vec![classified(DST, HEAD_1)]),
                commit_answers(vec![status_response(502), landed()]),
                read_back(),
            ],
        ));
        let err = Op::Copy.transfer(&layer, overwrite()).await.unwrap_err();
        assert_error(
            &err,
            ErrorCode::CommitAmbiguous,
            &lost_text(Op::Copy, "Hugging Face returned transient status 502"),
            what,
        );
        assert_eq!(
            err.next_action(),
            Some(lost_next_action(Op::Copy).as_str()),
            "{what}"
        );
        assert!(!err.code().retryable(), "{what}");
        let captures = hub.hub_captures();
        assert_eq!(commits(&captures).len(), 1, "{what}: {:?}", wire(&captures));
        assert_eq!(head_reads(&captures), head_reads_expected, "{what}");
        assert_eq!(
            lookup_paths(&captures, HEAD_2).len(),
            lookups_expected,
            "{what}: {:?}",
            wire(&captures)
        );
    }
}

/// Under `Fail` or `MatchEtag` a copy's lost answer is `CommitAmbiguous`
/// with no request after the commit: a head that shows the object at the
/// destination is equally the work of a concurrent copy under the same
/// precondition.
#[tokio::test]
async fn a_lost_guarded_copy_answer_is_commit_ambiguous_without_a_read() {
    assert_a_lost_guarded_answer_is_ambiguous_without_a_read(
        Op::Copy,
        vec![
            ("Fail", fail(), parents()),
            (
                "MatchEtag",
                match_etag(OTHER_OID),
                at_destination(regular_destination()),
            ),
        ],
    )
    .await;
}

/// A copy's message is its commit message, split as a rename's.
#[tokio::test]
async fn a_copy_message_is_the_commit_summary_and_description() {
    assert_the_message_is_the_commit_message(Op::Copy).await;
}

/// A copy source the Hub describes without what the `lfsFile` line must
/// declare fails closed after the source lookup: an LFS entry without a
/// size, which the Hub would not check and the plugin does not guess, and
/// an LFS object id that is not a sha256, whether too short or 64 bytes
/// that are not all hex digits. No commit is sent, so the Hub's text never
/// reaches an `lfsFile` line, and it is not part of the error.
#[tokio::test]
async fn a_copy_source_the_hub_describes_wrongly_fails_closed() {
    let (hub, layer) = connected().await;
    // U+061C is two bytes and U+1F600 is four: each spells 64 bytes with
    // an odd number of characters.
    let marked_oid = format!("{}\u{61c}", &SHA[..62]);
    let wide_oid = format!("{}\u{1f600}", &SHA[..60]);
    let lettered_oid = format!("{}g", &SHA[..63]);
    for oid in [&marked_oid, &wide_oid, &lettered_oid] {
        assert_eq!(oid.len(), SHA.len());
    }
    const NOT_A_SHA256: &str = "Hugging Face paths-info named the copy source with an LFS object \
                                id that is not a sha256";
    let legs = [
        (
            "an LFS entry without a size",
            json!({
                "type": "file",
                "oid": POINTER_OID,
                "path": SRC,
                "lfs": { "oid": SHA, "size": SIZE, "pointerSize": 131 },
            }),
            "Hugging Face paths-info named the copy source without a size",
        ),
        (
            "an LFS object id that is not a sha256",
            lfs_file_entry(SRC, POINTER_OID, "bdbaf41c85703a8f", SIZE),
            NOT_A_SHA256,
        ),
        (
            "an object id of 64 bytes ending in a two-byte character",
            lfs_file_entry(SRC, POINTER_OID, &marked_oid, SIZE),
            NOT_A_SHA256,
        ),
        (
            "an object id of 64 bytes ending in a four-byte character",
            lfs_file_entry(SRC, POINTER_OID, &wide_oid, SIZE),
            NOT_A_SHA256,
        ),
        (
            "an object id of 64 bytes holding a letter that is not a hex digit",
            lfs_file_entry(SRC, POINTER_OID, &lettered_oid, SIZE),
            NOT_A_SHA256,
        ),
    ];
    for (what, source, message) in legs {
        hub.script_hub(routes(
            judgement(source, parents()),
            [commit_answers(vec![landed()]), read_back()],
        ));
        let err = Op::Copy.transfer(&layer, overwrite()).await.unwrap_err();
        assert_error(&err, ErrorCode::Internal, message, what);
        assert_no_hub_text(&err, &["\u{61c}", "\u{1f600}", &SHA[..60]], what);
        assert_refused_at_the_source(&hub, what);
    }
}

/// A copy cancelled while its source lookup is unanswered returns
/// `Cancelled` without waiting for the Hub and sends no commit; a token
/// that has already fired refuses it before any request.
#[tokio::test]
async fn a_copy_cancelled_during_the_lookup_sends_no_commit() {
    assert_cancel_during_the_lookup_sends_no_commit(Op::Copy).await;
}

// === Storage Buckets beside a repository ===

/// A Storage Bucket connection on a layer that also serves a repository
/// keeps its own copy and rename: the bucket's paths-info lookup and its
/// batch endpoint, one batch for a copy and two for a rename, and no
/// request to the repository's API.
#[tokio::test]
async fn a_bucket_copy_and_rename_beside_a_repository_stay_on_the_batch_endpoint() {
    let hub = MockHub::start();
    let layer = empty_layer().await;
    for config in [REPO_CONFIG, BUCKET_CONFIG] {
        add_connection(
            &layer,
            connection_request(&hub, config, token_bundle(TOKEN)),
        )
        .await
        .expect("a tokened connection adds");
    }
    let entry = |path: &str| json_response(200, &json!([bucket_file_entry(path, SIZE, SHA)]));

    for (op, batches) in [(Op::Copy, 1), (Op::Rename, 2)] {
        hub.script_hub(vec![
            Route::sequence("POST", BUCKET_PATHS_INFO, vec![entry(SRC), entry(DST)]),
            route_json(
                "POST",
                BUCKET_BATCH,
                200,
                &batch_result_json(true, 1, 1, &[]),
            ),
        ]);
        op.plain(&layer, bucket_address(SRC), bucket_address(DST))
            .await
            .unwrap_or_else(|err| panic!("{op:?}: {err}"));

        let captures = hub.hub_captures();
        assert_eq!(
            captures
                .iter()
                .filter(|capture| capture.path == BUCKET_BATCH)
                .count(),
            batches,
            "{op:?}: {:?}",
            wire(&captures)
        );
        assert!(
            captures
                .iter()
                .all(|capture| capture.path.starts_with("/api/buckets/")),
            "{op:?}: a bucket transfer sends nothing to a repository endpoint: {:?}",
            wire(&captures)
        );
    }
}
