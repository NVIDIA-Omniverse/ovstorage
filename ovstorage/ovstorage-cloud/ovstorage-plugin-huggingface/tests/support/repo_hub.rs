// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Repository routes, Hub answers and capture queries for the suites that
//! drive a commit-backed operation on the `acme/demo` model repository
//! through [`super::mock_hub::MockHub`].
//!
//! The answers are spelled as the Hub was observed to give them: a refusal
//! carries `content-type: application/json; charset=utf-8`, its sentence in
//! `x-error-message` and the same sentence as the `error` string of its
//! body, and no `x-error-code` except the `404` that names `EntryNotFound`.
//! A paths-info answer lists one entry for each asked path that exists, in
//! the order the request named them, each echoing the asked spelling. The
//! Xet write-token route answers its three facts twice, as a JSON body and
//! as `X-Xet-*` headers.

use ovstorage_plugin_test::{CapturedRequest, Route, ScriptedResponse};
use serde_json::{Value, json};

use super::mock_hub::{MockHub, json_body, json_response, ndjson_lines, now_secs};

/// The token every connection of these suites is added with, and the bearer
/// each request it sends must carry.
pub const TOKEN: &str = "hf_tok";
pub const BEARER: &str = "Bearer hf_tok";

/// The `acme/demo` model repository's API family and its endpoints on the
/// `main` branch.
pub const API: &str = "/api/models/acme/demo";
pub const PREUPLOAD: &str = "/api/models/acme/demo/preupload/main";
pub const COMMIT: &str = "/api/models/acme/demo/commit/main";
pub const REVISION: &str = "/api/models/acme/demo/revision/main";
/// `GET` — the repository's Xet write token at `main`.
pub const XET_WRITE_TOKEN: &str = "/api/models/acme/demo/xet-write-token/main";
/// `POST` — the repository's Git LFS batch: a stream past the read-ahead
/// never sends one.
pub const LFS_BATCH: &str = "/acme/demo.git/info/lfs/objects/batch";

/// Branch heads a script walks through, and the commit a landed commit
/// answers with.
pub const HEAD_1: &str = "1111111111111111111111111111111111111111";
pub const HEAD_2: &str = "2222222222222222222222222222222222222222";
pub const HEAD_3: &str = "3333333333333333333333333333333333333333";
pub const COMMIT_OID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// The date the Hub reports for the commit an operation lands as.
pub const COMMIT_DATE: &str = "2026-11-13T00:30:32.000Z";
/// The tree id a directory entry carries.
const TREE_OID: &str = "70e422190005b9cde9552025bbce3d5701b0cb0e";
/// The git blob id of the pointer file an LFS entry carries as its `oid`.
pub const POINTER_OID: &str = "9999999999999999999999999999999999999999";

// === Entries ===

/// `POST paths-info/{revision}`.
pub fn paths_info_at(revision: &str) -> String {
    format!("{API}/paths-info/{revision}")
}

/// One paths-info entry as the Hub spells a regular file: `oid` is its git
/// blob id.
pub fn file_entry(path: &str, oid: &str, size: u64) -> Value {
    json!({ "type": "file", "oid": oid, "size": size, "path": path })
}

/// One paths-info entry as the Hub spells a directory: a tree id and a size
/// of `0`.
pub fn directory_entry(path: &str) -> Value {
    directory_entry_sized(path, 0)
}

/// [`directory_entry`] with the `size` the Hub was seen to answer for a
/// directory right after a commit touched it, which is not `0`.
pub fn directory_entry_sized(path: &str, size: u64) -> Value {
    json!({ "type": "directory", "oid": TREE_OID, "size": size, "path": path })
}

/// One paths-info entry as the Hub spells a file committed from the Xet
/// store: the pointer blob's `oid`, `size`, `lfs: {oid, size, pointerSize}`
/// and `xetHash`. `pointerSize` is the length of the pointer text: 125
/// plus the number of digits in `size`.
pub fn xet_file_entry(path: &str, sha256: &str, size: u64, xet_hash: &str) -> Value {
    let pointer_size = 125 + size.to_string().len();
    json!({
        "type": "file",
        "oid": POINTER_OID,
        "size": size,
        "lfs": { "oid": sha256, "size": size, "pointerSize": pointer_size },
        "xetHash": xet_hash,
        "path": path,
    })
}

// === Routes ===

/// `GET revision/main` answering head `sha` on every read.
pub fn head(sha: &str) -> Route {
    moving_head(&[sha])
}

/// `GET revision/main` whose answers walk through `shas`, one per read, the
/// last repeating: a branch other writers keep moving.
pub fn moving_head(shas: &[&str]) -> Route {
    Route::sequence(
        "GET",
        REVISION,
        shas.iter()
            .map(|sha| json_response(200, &json!({ "sha": sha })))
            .collect(),
    )
}

/// `POST paths-info/{revision}` answering `answers` in order, one list of
/// entries per lookup, the last repeating. Every lookup at one revision
/// reaches the same path, so a script lists them in the order the plugin
/// asks and the test counts them: a lookup past the script would be served
/// the last answer again.
pub fn lookups(revision: &str, answers: Vec<Vec<Value>>) -> Route {
    Route::sequence(
        "POST",
        &paths_info_at(revision),
        answers
            .into_iter()
            .map(|entries| json_response(200, &Value::Array(entries)))
            .collect(),
    )
}

/// `POST paths-info/{revision}` answering an empty array on every lookup:
/// no asked path exists there.
pub fn absent_at(revision: &str) -> Route {
    lookups(revision, vec![Vec::new()])
}

/// `POST preupload/main` answering `answers` in order, the last repeating.
pub fn preupload_answers(answers: Vec<ScriptedResponse>) -> Route {
    Route::sequence("POST", PREUPLOAD, answers)
}

/// `POST commit/main` answering `answers` in order, the last repeating.
pub fn commit_answers(answers: Vec<ScriptedResponse>) -> Route {
    Route::sequence("POST", COMMIT, answers)
}

/// `GET xet-write-token/main` answering `answers` in order, the last
/// repeating.
pub fn xet_token_answers(answers: Vec<ScriptedResponse>) -> Route {
    Route::sequence("GET", XET_WRITE_TOKEN, answers)
}

// === Hub answers ===

/// A refusal in the Hub's shape: `status`, the JSON content type the Hub
/// names, `header_text` as `x-error-message` and `body_text` as the body's
/// `error` string. The two texts of one refusal differ in whitespace for
/// some refusals, so each is given.
pub fn refusal(status: u16, header_text: &str, body_text: &str) -> ScriptedResponse {
    ScriptedResponse {
        status,
        headers: vec![
            (
                "content-type".into(),
                "application/json; charset=utf-8".into(),
            ),
            ("x-error-message".into(), header_text.into()),
        ],
        body: serde_json::to_vec(&json!({ "error": body_text })).expect("JSON serializes"),
    }
}

/// A commit the Hub applied as [`COMMIT_OID`].
pub fn landed() -> ScriptedResponse {
    ScriptedResponse {
        status: 200,
        headers: vec![(
            "content-type".into(),
            "application/json; charset=utf-8".into(),
        )],
        body: serde_json::to_vec(&json!({
            "success": true,
            "commitOid": COMMIT_OID,
            "commitUrl": format!("https://huggingface.co/acme/demo/commit/{COMMIT_OID}"),
            "hookOutput": "",
        }))
        .expect("JSON serializes"),
    }
}

/// `412`: the branch moved past the `parentCommit` the commit named.
pub fn stale_parent() -> ScriptedResponse {
    let text = "The branch was updated since you opened this page. Please refresh and try again.";
    refusal(412, text, text)
}

/// `409`: a rename line's destination is an existing file and no
/// `deletedFile` line precedes it.
pub fn occupied(path: &str) -> ScriptedResponse {
    let text = format!("A file or folder with the name \"{path}\" already exists");
    refusal(409, &text, &text)
}

/// `404` naming `EntryNotFound`: the path a rename line's `oldPath` or a
/// `deletedFile` line names is not in the tree the commit was checked
/// against.
pub fn missing(path: &str) -> ScriptedResponse {
    let text = format!("A file with the name \"{path}\" does not exist");
    let mut response = refusal(404, &text, &text);
    response
        .headers
        .push(("x-error-code".into(), "EntryNotFound".into()));
    response
}

/// The sentence of the `400` an `lfsFile` line draws when the repository's
/// LFS store does not hold the object it names.
pub fn no_object_text(path: &str) -> String {
    format!(
        "Your push was rejected because an LFS pointer pointed to a file that does not exist. \
         For instance, this can happen if you used git push --no-verify to push your changes. \
         Offending file: - {path}"
    )
}

/// `400`: [`no_object_text`] in the header and in the body.
pub fn no_object(path: &str) -> ScriptedResponse {
    let text = no_object_text(path);
    refusal(400, &text, &text)
}

/// `400`: the commit would store binary content as a regular file. The
/// header spells the sentence with single spaces; the body keeps two before
/// `Offending files:` and three before the path.
pub fn binary(path: &str) -> ScriptedResponse {
    let opening = "Your push was rejected because it contains binary files. Please use \
                   https://huggingface.co/docs/hub/xet to store binary files. See also: \
                   https://huggingface.co/docs/hub/xet/using-xet-storage#git";
    refusal(
        400,
        &format!("{opening} Offending files: - {path} (ref: refs/heads/main)"),
        &format!("{opening}  Offending files:   - {path} (ref: refs/heads/main)"),
    )
}

/// `400`: a path with a `.git` segment below the top level, or a path under
/// an existing file.
pub fn invalid_change() -> ScriptedResponse {
    refusal(400, "Invalid file change", "Invalid file change")
}

/// `422`: a path under a top-level `.git/`.
pub fn invalid_name(path: &str) -> ScriptedResponse {
    let text = format!("Invalid file name: {path}");
    refusal(422, &text, &text)
}

/// `400`: the connection's revision names a tag.
pub fn tag_refused() -> ScriptedResponse {
    let text = "You cannot commit to this branch because a tag with the same name exists";
    refusal(400, text, text)
}

/// `400`: a push hook crashed. The body carries the hook's text with its
/// terminal escapes and newlines; the header carries it with the escape
/// characters dropped and the newlines as spaces.
pub fn hook_crashed() -> ScriptedResponse {
    let rule = "-".repeat(73);
    let said = "Unexpected internal error hook: check-file-count. (Request ID: Root=1-0-0)";
    refusal(
        400,
        &format!("[31m{rule} {said} {rule} [0m"),
        &format!("\u{1b}[31m{rule}\n{said}\n{rule}\u{1b}[0m\n"),
    )
}

/// The `preupload` answer for `path`, read at branch head `head`, saying
/// whether the repository's ignore rules exclude it. `uploadMode` is `lfs`
/// here whatever the rules say: the Hub derives it from the path and the
/// declared size, and a transfer does not read it.
fn preupload_answer(path: &str, head: &str, should_ignore: bool) -> ScriptedResponse {
    json_response(
        200,
        &json!({
            "files": [{ "path": path, "uploadMode": "lfs", "shouldIgnore": should_ignore }],
            "commitOid": head,
        }),
    )
}

/// `preupload`: the ignore rules do not exclude `path`.
pub fn classified(path: &str, head: &str) -> ScriptedResponse {
    preupload_answer(path, head, false)
}

/// `preupload`: the ignore rules exclude `path`.
pub fn ignored(path: &str, head: &str) -> ScriptedResponse {
    preupload_answer(path, head, true)
}

/// `preupload`: `path` is `lfs`, not ignored, and already holds `oid`. The
/// Hub reports the content SHA-256 of an LFS file at the path, and the git
/// blob id of a regular one.
pub fn classified_holding(path: &str, head: &str, oid: &str) -> ScriptedResponse {
    json_response(
        200,
        &json!({
            "files": [{
                "path": path, "uploadMode": "lfs", "shouldIgnore": false, "oid": oid,
            }],
            "commitOid": head,
        }),
    )
}

/// `preupload`: `path` classed `mode` (`regular`, or a value the plugin
/// does not know), not ignored.
pub fn classified_as(path: &str, head: &str, mode: &str) -> ScriptedResponse {
    json_response(
        200,
        &json!({
            "files": [{ "path": path, "uploadMode": mode, "shouldIgnore": false }],
            "commitOid": head,
        }),
    )
}

/// The token route's answer as the Hub gives it: the JSON body
/// `{casUrl, exp, accessToken}`, `content-type: application/json;
/// charset=utf-8`, and the same three facts as `X-Xet-Cas-Url`,
/// `X-Xet-Token-Expiration` and `X-Xet-Access-Token`.
pub fn xet_token(cas_url: &str, exp: u64, access_token: &str) -> ScriptedResponse {
    ScriptedResponse {
        status: 200,
        headers: vec![
            (
                "content-type".into(),
                "application/json; charset=utf-8".into(),
            ),
            ("x-xet-cas-url".into(), cas_url.into()),
            ("x-xet-token-expiration".into(), exp.to_string()),
            ("x-xet-access-token".into(), access_token.into()),
        ],
        body: serde_json::to_vec(
            &json!({ "casUrl": cas_url, "exp": exp, "accessToken": access_token }),
        )
        .expect("JSON serializes"),
    }
}

/// The `exp` the Hub gives a fresh token: 900 seconds ahead.
pub fn fresh_exp() -> u64 {
    now_secs() + 900
}

/// The Hub's answer for a revision that resolves to nothing, on `preupload`
/// and on the revision route alike: `404`, `X-Error-Code: RevisionNotFound`,
/// `X-Error-Message` and the body `{"error": "Invalid rev id: <rev>"}`.
pub fn revision_not_found(rev: &str) -> ScriptedResponse {
    let text = format!("Invalid rev id: {rev}");
    let mut response = refusal(404, &text, &text);
    response
        .headers
        .push(("x-error-code".into(), "RevisionNotFound".into()));
    response
}

/// A status line no HTTP client reads as an answer. The request reached the
/// listener in full and nothing usable came back: the shape a reset or a
/// dropped connection has from the commit engine's side.
pub fn unreadable_answer() -> ScriptedResponse {
    ScriptedResponse {
        status: 1000,
        headers: Vec::new(),
        body: Vec::new(),
    }
}

// === Capture queries ===

/// Every captured request as `METHOD path`, in wire order.
pub fn wire(captures: &[CapturedRequest]) -> Vec<String> {
    captures
        .iter()
        .map(|capture| format!("{} {}", capture.method, capture.path))
        .collect()
}

/// The captured requests of `method` to exactly `path`, in wire order.
pub fn requests<'a>(
    captures: &'a [CapturedRequest],
    method: &str,
    path: &str,
) -> Vec<&'a CapturedRequest> {
    captures
        .iter()
        .filter(|capture| capture.method == method && capture.path == path)
        .collect()
}

/// The captured commit POSTs, in wire order.
pub fn commits(captures: &[CapturedRequest]) -> Vec<&CapturedRequest> {
    requests(captures, "POST", COMMIT)
}

/// The captured `GET`s of the repository's Xet write token, in wire order.
pub fn token_gets(captures: &[CapturedRequest]) -> Vec<&CapturedRequest> {
    requests(captures, "GET", XET_WRITE_TOKEN)
}

/// The captured Git LFS batch POSTs, in wire order.
pub fn lfs_batches(captures: &[CapturedRequest]) -> Vec<&CapturedRequest> {
    requests(captures, "POST", LFS_BATCH)
}

/// How many times the branch head was read.
pub fn head_reads(captures: &[CapturedRequest]) -> usize {
    requests(captures, "GET", REVISION).len()
}

/// The `paths` each captured lookup at `revision` named, one list per
/// lookup, in wire order.
pub fn lookup_paths(captures: &[CapturedRequest], revision: &str) -> Vec<Vec<String>> {
    requests(captures, "POST", &paths_info_at(revision))
        .into_iter()
        .map(|capture| {
            json_body(capture)["paths"]
                .as_array()
                .expect("a lookup names its paths as an array")
                .iter()
                .map(|path| {
                    path.as_str()
                        .expect("a lookup path is a string")
                        .to_string()
                })
                .collect()
        })
        .collect()
}

/// The bodies of the captured `preupload` POSTs, in wire order.
pub fn preuploads(captures: &[CapturedRequest]) -> Vec<Value> {
    requests(captures, "POST", PREUPLOAD)
        .into_iter()
        .map(json_body)
        .collect()
}

/// The `value` of a commit's `header` line.
pub fn commit_header(commit: &CapturedRequest) -> Value {
    let lines = ndjson_lines(commit);
    assert_eq!(lines[0]["key"], "header", "{lines:?}");
    lines[0]["value"].clone()
}

/// The `parentCommit` a commit's header names.
pub fn parent_commit(commit: &CapturedRequest) -> Option<String> {
    commit_header(commit)["parentCommit"]
        .as_str()
        .map(str::to_string)
}

/// Every request carries the connection's bearer and lands on the Hub
/// origin; the store never sees one.
pub fn assert_bearer_on_every_request(hub: &MockHub) {
    for capture in hub.hub_captures() {
        assert_eq!(
            capture.header("authorization"),
            Some(BEARER),
            "{} {}",
            capture.method,
            capture.path
        );
    }
    assert_eq!(hub.store_hits(), 0, "no request leaves the Hub origin");
}
