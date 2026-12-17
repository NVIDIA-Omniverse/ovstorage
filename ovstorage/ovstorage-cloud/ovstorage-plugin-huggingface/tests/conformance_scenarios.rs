// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Registry-as-spec conformance pass for the ABI-v2 Hugging Face layer:
//! iterate every named scenario in
//! `ovstorage_plugin_test::ScenarioRegistry::with_defaults()` and either
//! DRIVE it against the layer (scripted local loopback hub, no real network)
//! or SKIP it with a concrete reason.
//!
//! Each scenario is driven on the connection [`Shape`]s that advertise what
//! it needs: an anonymous repository connection for the read slots and for
//! the refusals an anonymous connection answers itself, an anonymous Storage
//! Bucket connection for the list-versions gate, a tokened repository
//! connection on a branch for the commit-backed write family, and a tokened
//! Storage Bucket connection for the batch-backed one. A scenario with two
//! driving shapes is reported once: it passes when both pass, and a failure
//! on either fails it naming the shape. Applicability is decided per shape
//! from the registry's own gating metadata against the set that shape's
//! root advertises: a scenario whose `required_capabilities` or
//! `required_profile` floor demands a capability the shape does not
//! advertise SKIPs there with the missing bit named, so the no-overwrite
//! write and the stale-etag write, which the bucket cannot guard, are driven
//! on the repository and skipped on the bucket. The missing-target delete is
//! driven on both: with and without `if_match` on the repository, and
//! without on the bucket, whose root does not advertise
//! `supports_if_match_delete`. The copy-onto-itself scenario rides both
//! tokened shapes; the anonymous shapes do not advertise `supports_copy`.
//! The no-overwrite rename is driven on the tokened repository and skipped
//! on the tokened bucket, which advertises no precondition.
//! The two watch scenarios ride the tokened bucket, the one shape whose root
//! advertises `supports_watch_directory`: an anonymous bucket root and a
//! repository root do not, and the watch gate is observed on the anonymous
//! repository.
//! The `capability-gate-*-unsupported` family DRIVES instead (the typed
//! `Unsupported` refusal is the shipped contract); the list-versions gate
//! rides the bucket shape because a repository root always advertises
//! version listing, while a bucket keeps no history and refuses it.
//!
//! The read drivers answer the anonymous repository from a canned
//! `ScriptedHttpServer`. Every other fixture is the route-scripted
//! [`support::mock_hub::MockHub`]: an anonymous add never reaches it, a
//! tokened add spends exactly one whoami verify there, and a driver scripts
//! its routes after the add, so the captures it reads start at its own first
//! request. The bucket drivers add the [`support::mock_cas::MockCas`] the
//! scripted write token names, since a bucket write uploads its bytes there
//! through hf-xet before the Hub sees a batch. The watch drivers connect to
//! a [`support::mock_events::EventsHub`], which serves the bucket's change
//! feed as a response it keeps open.

use std::collections::HashMap;
use std::time::Duration;

use ovstorage_plugin::{
    AccessOps, BackendFactory, Body, CancellationToken, Capabilities, ChangeEvent, ChangeStream,
    CheckAccessRequest, ConfigValue, ConnectionAuthState, ConnectionRequest, CopyOptions,
    CopyRequest, CreateDirectoryOptions, CreateDirectoryRequest, DeleteDirectoryOptions,
    DeleteDirectoryRequest, DeleteOptions, DeleteRequest, ErrorCode, ErrorContext, Extensions,
    IfDestExists, LayerConfig, LayerConnectionRequest, LayerHandle, ListOptions, ListRequest,
    ListVersionsOptions, ListVersionsRequest, ObjectKind, ReadOptions, ReadRequest, ReadResult,
    RenameOptions, RenameRequest, Request, Result, SecretBundle, StatOptions, StatRequest,
    UpdateMetadataOptions, UpdateMetadataRequest, Url, WatchDirectoryOptions,
    WatchDirectoryRequest, WriteOptions, WriteRequest, WriteResult, address,
};
use ovstorage_plugin_huggingface::HfLayerFactory;
use ovstorage_plugin_test::{
    CAPABILITY_GATE_SCENARIOS, CannedHttpResponse, CapturedRequest, ConformanceReport,
    FailureContract, OutcomePin, Route, Scenario, ScenarioOutcome, ScenarioOutcomeMap,
    ScenarioRegistry, ScenarioReport, ScenarioRunner, ScriptedHttpServer, request_has_header,
    request_target,
};
use serde_json::json;

mod support;
use support::mock_cas::{MockCas, RECONSTRUCTION_PREFIX};
use support::mock_events::{EVENTS_PATH, EventsConn, EventsHub, add as added};
use support::mock_hub::{
    BUCKET_BATCH, BUCKET_CONFIG, BUCKET_PATHS_INFO, BUCKET_TREE, BUCKET_WRITE_TOKEN, MockHub,
    REPO_CONFIG, add_connection, batch_accepted_route, bucket_file_entry, bucket_layer,
    far_future_exp, json_body, json_response, ndjson_lines, repo_layer, request_path, route_json,
    timestamp, token_bundle, with_last_commit, write_token_route,
};

// === Layer / connection helpers ===

const PATHS_INFO_FILE: &str = r#"[{"type":"file","oid":"f1","size":5,"path":"obj.txt"}]"#;
const TREE_FLAT: &str = r#"[
    {"type":"directory","oid":"d1","size":0,"path":"team"},
    {"type":"file","oid":"t1","size":5,"path":"top.txt"}
]"#;
const TREE_RECURSIVE: &str = r#"[
    {"type":"directory","oid":"d1","size":0,"path":"team"},
    {"type":"file","oid":"t1","size":5,"path":"top.txt"},
    {"type":"file","oid":"f1","size":5,"path":"team/file.txt"}
]"#;

/// The token the tokened shapes connect with, and the bearer every request
/// they send to the Hub must carry.
const TOKEN: &str = "hf_conformance-token";
const BEARER: &str = "Bearer hf_conformance-token";
/// The CAS token the scripted write-token answers hand the tokened bucket,
/// and the bearer every CAS request must carry.
const CAS_TOKEN: &str = "cas-conformance-token";
const CAS_BEARER: &str = "Bearer cas-conformance-token";

/// The commit endpoints of the `acme/demo` model repository on `main`.
const PREUPLOAD: &str = "/api/models/acme/demo/preupload/main";
const COMMIT: &str = "/api/models/acme/demo/commit/main";
const REVISION: &str = "/api/models/acme/demo/revision/main";

/// The branch head and the commit ids the scripted Hub hands out.
const HEAD_BEFORE: &str = "1111111111111111111111111111111111111111";
const COMMIT_OID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DELETE_COMMIT_OID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// The bytes every driven write commits; their standard base64, which the
/// preupload `sample` and the commit's `file` line carry; and their git blob
/// id (`printf 'hello\n' | git hash-object --stdin`), which the Hub reports
/// as the committed entry's `oid` and the layer as its etag.
const HELLO: &[u8] = b"hello\n";
const HELLO_BASE64: &str = "aGVsbG8K";
const HELLO_OID: &str = "ce013625030ba8dba906f756967f9e9ca394464a";

async fn empty_layer() -> LayerHandle {
    HfLayerFactory::default()
        .create_backend("huggingface", &LayerConfig::new(), None)
        .await
        .unwrap()
}

/// The connection a scenario is driven on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    /// The `acme/demo` model repository without a token, rooted at
    /// `hf://models/acme/demo/`: the read set, every mutation refused.
    AnonymousRepo,
    /// The `acme/demo` Storage Bucket without a token, rooted at
    /// `hf://buckets/acme/demo/`: the list set, every mutation refused.
    AnonymousBucket,
    /// The `acme/demo` model repository with a token, on the `main` branch:
    /// the shape whose root advertises the commit-backed write set,
    /// preconditions included.
    TokenedRepo,
    /// The `acme/demo` Storage Bucket with a token: the shape whose root
    /// advertises the batch-backed write set, which takes no precondition.
    TokenedBucket,
}

impl Shape {
    /// The shapes that drive `scenario`, in the order they run. The write
    /// family rides the tokened repository and the tokened bucket, the two
    /// shapes that advertise the mutations it needs; the no-overwrite write
    /// and the stale-etag write are listed on both and the gate skips them
    /// on the bucket, which advertises no precondition. The missing-target
    /// delete is gated on the delete slot alone, so it drives on both and
    /// each driver runs the legs its root admits. The copy-onto-itself
    /// scenario rides both tokened shapes: the anonymous shapes do not
    /// advertise `supports_copy`, the bit the registry gates it on, and
    /// would only skip it. The no-overwrite rename is listed on both
    /// tokened shapes too, and the gate skips it on the bucket for the
    /// precondition it does not advertise. The type-mismatch probes ride
    /// the tokened repository alone. The two watch scenarios ride the
    /// tokened bucket alone, the one shape that advertises the watch. The
    /// list-versions gate rides the anonymous bucket: a repository root
    /// always advertises version listing, so only
    /// the bucket root — which keeps no history — has an unsupported
    /// configuration whose self-gate can be observed. Everything else, the
    /// anonymous connection's own mutation refusals included, rides the
    /// anonymous repository.
    fn driving(scenario: &str) -> &'static [Self] {
        match scenario {
            "capability-gate-list-versions-unsupported" => &[Self::AnonymousBucket],
            "pinned-read" | "byte-cache-outcome" | "strong-etag-content" => {
                &[Self::TokenedRepo, Self::TokenedBucket]
            }
            "copy-to-self-preserves-content"
            | "rename-no-overwrite-existing"
            | "write-done-inline"
            | "write-creates-missing-ancestors"
            | "write-no-overwrite-existing"
            | "write-if-match-stale"
            | "delete-existing-object"
            | "delete-missing-is-ok" => &[Self::TokenedRepo, Self::TokenedBucket],
            "delete-on-directory-type-mismatch"
            | "delete-directory-on-file-type-mismatch"
            | "read-on-directory-type-mismatch"
            | "list-on-file-type-mismatch" => &[Self::TokenedRepo],
            "watch-directory-option-superset" | "watch-concurrent-cross-prefix-no-split" => {
                &[Self::TokenedBucket]
            }
            _ => &[Self::AnonymousRepo],
        }
    }

    fn root(self) -> &'static str {
        match self {
            Self::AnonymousRepo | Self::TokenedRepo => "hf://models/acme/demo/",
            Self::AnonymousBucket | Self::TokenedBucket => "hf://buckets/acme/demo/",
        }
    }

    /// How a skip reason names the shape.
    fn describe(self) -> &'static str {
        match self {
            Self::AnonymousRepo => "an anonymous repository connection",
            Self::AnonymousBucket => "an anonymous bucket connection",
            Self::TokenedRepo => "a tokened repository connection",
            Self::TokenedBucket => "a tokened bucket connection",
        }
    }

    fn object_address(self, key: &str) -> Url {
        address::parse(&format!("{}{key}", self.root())).unwrap()
    }

    /// The requests the shape's add spends on the wire: a tokened add
    /// verifies its token with one whoami GET, an anonymous add sends
    /// nothing.
    fn add_requests(self) -> &'static [&'static str] {
        match self {
            Self::AnonymousRepo | Self::AnonymousBucket => &[],
            Self::TokenedRepo | Self::TokenedBucket => &["GET /api/whoami-v2"],
        }
    }

    /// Layer + one connection of this shape against `hub`, asserting the add
    /// spent exactly the requests `add_requests` names.
    async fn connect(self, hub: &MockHub) -> LayerHandle {
        let layer = match self {
            Self::AnonymousRepo => repo_layer(hub, None).await,
            Self::AnonymousBucket => bucket_layer(hub, None).await,
            Self::TokenedRepo => repo_layer(hub, Some(TOKEN)).await,
            Self::TokenedBucket => bucket_layer(hub, Some(TOKEN)).await,
        };
        assert_eq!(
            wire(&hub.hub_captures()),
            self.add_requests(),
            "{} spends exactly its add-time verify on the wire",
            self.describe()
        );
        layer
    }
}

/// Layer + one connection of `shape` against a fresh mock Hub, scripted with
/// `routes` after the add, so the captures a driver reads start at its own
/// first request.
async fn scripted(shape: Shape, routes: Vec<Route>) -> (MockHub, LayerHandle) {
    let hub = MockHub::start();
    let layer = shape.connect(&hub).await;
    hub.script_hub(routes);
    (hub, layer)
}

/// Layer + one anonymous connection serving the `acme/demo` model repository
/// against a canned loopback hub, asserting the add spent no wire hit: the
/// fixture of the read drivers, whose answers need no routing by path.
/// `a_tokened_add_probes_whoami_exactly_once` below pins the other half of
/// that split.
async fn connected_layer(server: &ScriptedHttpServer) -> LayerHandle {
    let layer = empty_layer().await;
    let mut config = HashMap::new();
    config.insert(
        "repo_id".to_string(),
        ConfigValue::String("acme/demo".into()),
    );
    config.insert(
        "endpoint".to_string(),
        ConfigValue::String(server.endpoint().into()),
    );
    let connection = layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "huggingface".into(),
                connection: ConnectionRequest {
                    backend_kind: "huggingface".into(),
                    config,
                    credentials: SecretBundle::default(),
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .unwrap();
    assert!(
        matches!(connection.auth_state, ConnectionAuthState::Anonymous),
        "a huggingface connection with no credentials must connect Anonymous, got {:?}",
        connection.auth_state
    );
    assert_eq!(
        connection.current_addresses[0].as_str(),
        Shape::AnonymousRepo.root(),
        "the connection roots where its shape says"
    );
    assert_eq!(
        server.hits(),
        0,
        "an anonymous connection add must not reach the wire"
    );
    layer
}

/// An address under the anonymous repository shape, which every read driver
/// below addresses.
fn object_address(key: &str) -> Url {
    Shape::AnonymousRepo.object_address(key)
}

fn pass(scenario: &Scenario) -> ScenarioReport {
    ScenarioReport::passed(scenario, Vec::new())
}

fn fail(scenario: &Scenario, reason: String) -> ScenarioReport {
    ScenarioReport::failed(scenario, reason, Vec::new())
}

/// The slot and code of the refusal the scenario's contract names: the one
/// an `Errors` contract demands, or the one a `SuccessOrRefusal` contract
/// accepts in place of success.
fn contract_error(scenario: &Scenario) -> (&'static str, ErrorCode) {
    match &scenario.failure_contract {
        FailureContract::Errors { method, code }
        | FailureContract::SuccessOrRefusal { method, code } => (method, *code),
        other => panic!("`{}` names no refusal to drive: {other:?}", scenario.name),
    }
}

/// Why `outcome` is not the refusal the scenario's contract demands, or
/// `None` when it is.
fn refusal_mismatch<T: std::fmt::Debug>(
    scenario: &Scenario,
    outcome: &Result<T>,
) -> Option<String> {
    let (method, code) = contract_error(scenario);
    match outcome {
        Err(err) if err.code() == code => None,
        Err(err) => Some(format!(
            "expected {code:?} on `{method}`, got {:?}: {err}",
            err.code()
        )),
        Ok(value) => Some(format!(
            "expected {code:?} on `{method}`, but it succeeded: {value:?}"
        )),
    }
}

// === Scripted Hub answers ===

/// `POST paths-info/{revision}`.
fn paths_info_at(revision: &str) -> String {
    format!("/api/models/acme/demo/paths-info/{revision}")
}

/// `POST preupload/main` classing `path` as a regular blob the repository's
/// ignore rules do not exclude.
fn regular_preupload(path: &str) -> Route {
    route_json(
        "POST",
        PREUPLOAD,
        200,
        &json!({ "files": [{ "path": path, "uploadMode": "regular", "shouldIgnore": false }] }),
    )
}

/// `POST commit/main` whose answers land the commits `oids`, one per POST,
/// the last repeating.
fn commits_land(oids: &[&str]) -> Route {
    Route::sequence(
        "POST",
        COMMIT,
        oids.iter()
            .map(|oid| json_response(200, &json!({ "commitOid": oid })))
            .collect(),
    )
}

/// `GET revision/main` whose answers walk through `shas`, one per read, the
/// last repeating: the branch head as commits move it.
fn head_walks(shas: &[&str]) -> Route {
    Route::sequence(
        "GET",
        REVISION,
        shas.iter()
            .map(|sha| json_response(200, &json!({ "sha": sha })))
            .collect(),
    )
}

/// `POST paths-info/{revision}` answering the committed bytes as one regular
/// file entry at `path`.
fn file_at(revision: &str, path: &str) -> Route {
    route_json(
        "POST",
        &paths_info_at(revision),
        200,
        &json!([{ "type": "file", "path": path, "oid": HELLO_OID, "size": HELLO.len() }]),
    )
}

/// The date the Hub reports for the commit a write lands as.
const COMMIT_DATE: &str = "2026-11-13T00:30:32.000Z";

/// `POST paths-info/{commit}` answering the committed bytes at `path` the
/// way the Hub answers `expand: true` at the commit that wrote them: the
/// entry plus that commit as its `lastCommit`.
fn committed_file_at(commit: &str, path: &str) -> Route {
    route_json(
        "POST",
        &paths_info_at(commit),
        200,
        &json!([with_last_commit(
            json!({ "type": "file", "path": path, "oid": HELLO_OID, "size": HELLO.len() }),
            commit,
            &format!("Upload {path} with ovstorage"),
            COMMIT_DATE,
        )]),
    )
}

/// `POST paths-info/{revision}` answering one directory entry at `path`.
fn directory_at(revision: &str, path: &str) -> Route {
    route_json(
        "POST",
        &paths_info_at(revision),
        200,
        &json!([{ "type": "directory", "path": path, "oid": HEAD_BEFORE }]),
    )
}

/// `POST paths-info/{revision}` answering an empty array: the path is absent.
fn absent_at(revision: &str) -> Route {
    route_json("POST", &paths_info_at(revision), 200, &json!([]))
}

// === Captured wire ===

/// Every captured request as `METHOD path`, in wire order.
fn wire(captures: &[CapturedRequest]) -> Vec<String> {
    captures
        .iter()
        .map(|capture| format!("{} {}", capture.method, request_path(capture)))
        .collect()
}

fn posted(path: &str) -> String {
    format!("POST {path}")
}

/// How many of `captures` are commit POSTs.
fn commit_posts(captures: &[CapturedRequest]) -> usize {
    captures
        .iter()
        .filter(|capture| capture.method == "POST" && request_path(capture) == COMMIT)
        .count()
}

/// The first captured request that does not carry the tokened shape's
/// bearer, as `METHOD path`, or `None` when every request carries it.
fn first_without_bearer(captures: &[CapturedRequest]) -> Option<String> {
    captures
        .iter()
        .find(|capture| capture.header("authorization") != Some(BEARER))
        .map(|capture| format!("{} {}", capture.method, request_path(capture)))
}

/// The commit `file` line carrying [`HELLO`] inline at `path`.
fn file_line(path: &str) -> serde_json::Value {
    json!({
        "key": "file",
        "value": { "path": path, "content": HELLO_BASE64, "encoding": "base64" }
    })
}

/// Why `commit` is not an NDJSON commit whose header carries exactly
/// `summary` (and `parent_commit`, when given) and whose one operation line
/// is `operation`, or `None` when it is.
fn commit_mismatch(
    commit: &CapturedRequest,
    summary: &str,
    parent_commit: Option<&str>,
    operation: serde_json::Value,
) -> Option<String> {
    if commit.header("content-type") != Some("application/x-ndjson") {
        return Some(format!(
            "a commit must be sent as application/x-ndjson, got {:?}",
            commit.header("content-type")
        ));
    }
    let mut header = json!({ "summary": summary });
    if let Some(parent) = parent_commit {
        header["parentCommit"] = json!(parent);
    }
    let expected = vec![json!({ "key": "header", "value": header }), operation];
    let lines = ndjson_lines(commit);
    (lines != expected).then(|| format!("unexpected commit lines {lines:?}, expected {expected:?}"))
}

/// Why `result` is not the [`HELLO`] entry the Hub reports at `commit_oid`
/// for `address`, with that commit as its `version`, or `None` when it is.
fn committed_entry_mismatch(
    result: &WriteResult,
    address: &Url,
    commit_oid: &str,
) -> Option<String> {
    let info = &result.info;
    if info.address != *address {
        return Some(format!(
            "expected the written address {address}, got {}",
            info.address
        ));
    }
    if info.kind != ObjectKind::File {
        return Some(format!("expected File kind, got {:?}", info.kind));
    }
    if info.etag.as_deref() != Some(HELLO_OID) {
        return Some(format!(
            "expected the blob oid as etag, got {:?}",
            info.etag
        ));
    }
    if info.size != Some(HELLO.len() as u64) {
        return Some(format!(
            "expected size {} from the entry, got {:?}",
            HELLO.len(),
            info.size
        ));
    }
    if info.version.as_deref() != Some(commit_oid) {
        return Some(format!(
            "expected the commit as version, got {:?}",
            info.version
        ));
    }
    if info.versioned_address.is_some() {
        return Some(format!(
            "a write reports no versioned address, got {:?}",
            info.versioned_address
        ));
    }
    None
}

// === Layer calls ===

async fn write_bytes(
    layer: &LayerHandle,
    address: Url,
    bytes: &[u8],
    options: WriteOptions,
) -> Result<WriteResult> {
    layer
        .write(
            Request::new(WriteRequest {
                address,
                body: Body::Bytes(bytes.to_vec()),
                options,
            }),
            None,
        )
        .await
}

async fn delete_object(layer: &LayerHandle, address: Url, options: DeleteOptions) -> Result<()> {
    layer
        .delete(Request::new(DeleteRequest { address, options }), None)
        .await
}

fn fail_if_exists() -> WriteOptions {
    WriteOptions {
        if_dest: IfDestExists::Fail,
        ..WriteOptions::default()
    }
}

// === Applicability gate (required_profile / required_capabilities) ===

/// Whether `caps` advertises the registry requirement named `requirement`.
/// Unknown names are conservatively unmet, so a future registry capability
/// produces a visible SKIP instead of a failure.
fn advertises(caps: &Capabilities, requirement: &str) -> bool {
    match requirement {
        "supports_if_match_write" => caps.supports_if_match_write,
        "supports_no_overwrite_write" => caps.supports_no_overwrite_write,
        "supports_native_metadata_patch" => caps.supports_native_metadata_patch,
        "supports_copy" => caps.supports_copy,
        "supports_rename" => caps.supports_rename,
        "supports_atomic_rename" => caps.supports_atomic_rename,
        "has_real_directories" => caps.has_real_directories,
        "supports_write" => caps.supports_write,
        "supports_write_stream" => caps.supports_write_stream,
        "supports_write_redirect" => caps.supports_write_redirect,
        "supports_delete" => caps.supports_delete,
        "supports_if_match_delete" => caps.supports_if_match_delete,
        "supports_list" => caps.supports_list,
        "supports_recursive_list" => caps.supports_recursive_list,
        "supports_create_directory" => caps.supports_create_directory,
        "supports_delete_directory" => caps.supports_delete_directory,
        "supports_version_listing" => caps.supports_version_listing,
        "supports_access_check" => caps.supports_access_check,
        "supports_watch_directory" => caps.supports_watch_directory,
        _ => false,
    }
}

/// The capability bit a driven vtable slot needs. `stat` / `read` are the
/// ungated floor every layer implements.
fn slot_requirement(slot: &str) -> Option<&'static str> {
    match slot {
        "write" => Some("supports_write"),
        "write_stream" => Some("supports_write_stream"),
        "write_redirect" | "continue_write" => Some("supports_write_redirect"),
        "delete" => Some("supports_delete"),
        "list" | "list_stream" => Some("supports_list"),
        "copy" => Some("supports_copy"),
        "rename" => Some("supports_rename"),
        "create_directory" => Some("supports_create_directory"),
        "delete_directory" => Some("supports_delete_directory"),
        "list_versions" => Some("supports_version_listing"),
        "update_metadata" => Some("supports_native_metadata_patch"),
        "check_access" => Some("supports_access_check"),
        "watch_directory" => Some("supports_watch_directory"),
        _ => None,
    }
}

/// The slot the scenario's failure contract expects to refuse with a typed
/// `Unsupported`. Such a slot is exercised by NOT supporting the operation,
/// so the gate must not demand its capability bit.
fn unsupported_refusal_slot(scenario: &Scenario) -> Option<&'static str> {
    match &scenario.failure_contract {
        FailureContract::Errors {
            method,
            code: ErrorCode::Unsupported,
        } => Some(method),
        _ => None,
    }
}

/// A setup slot the registry lists that the scripted Hub stands in for: the
/// scenario's probe needs the object to exist, not the slot a stateful
/// backend would create it with. The `read-if-match-stale` setup write seeds
/// a read-only probe on the anonymous shape, and the two directory probes
/// list `create_directory`, which this layer has no slot for (the Hub
/// materialises directories from committed paths), so their directory is
/// the scripted Hub's. `list-on-file-type-mismatch` needs no carve-out: its
/// setup `write` is a slot the tokened shape advertises.
fn scripted_setup_slot(scenario: &Scenario, slot: &str) -> bool {
    matches!(
        (scenario.name, slot),
        ("read-if-match-stale", "write")
            | ("delete-on-directory-type-mismatch", "create_directory")
            | ("read-on-directory-type-mismatch", "create_directory")
    )
}

/// First registry requirement the connection does not advertise, or `None`
/// when the scenario is applicable. `advertised` is the set the layer installs
/// on the connection's root.
fn unmet_requirement(scenario: &Scenario, advertised: &Capabilities) -> Option<&'static str> {
    for &requirement in scenario.required_capabilities {
        if !advertises(advertised, requirement) {
            return Some(requirement);
        }
    }
    let profile_floor = scenario.required_profile.capabilities();
    for &slot in scenario.vtable_slots {
        if scripted_setup_slot(scenario, slot) {
            continue;
        }
        if unsupported_refusal_slot(scenario) == Some(slot) {
            continue;
        }
        let Some(requirement) = slot_requirement(slot) else {
            continue;
        };
        if advertises(&profile_floor, requirement) && !advertises(advertised, requirement) {
            return Some(requirement);
        }
    }
    None
}

// === Driven scenarios: reads on the anonymous repository ===

/// stat → exactly one paths-info POST, materializing an ObjectInfo from the
/// entry facts (blob oid as etag, entry size).
async fn drive_stat_basic_objectinfo(scenario: &Scenario) -> ScenarioReport {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", PATHS_INFO_FILE));
    let layer = connected_layer(&server).await;
    let info = match layer
        .stat(
            Request::new(StatRequest {
                address: object_address("obj.txt"),
                options: StatOptions::default(),
            }),
            None,
        )
        .await
    {
        Ok(info) => info,
        Err(err) => return fail(scenario, format!("stat failed: {err}")),
    };
    if info.kind != ObjectKind::File {
        return fail(scenario, format!("expected File kind, got {:?}", info.kind));
    }
    if info.etag.as_deref() != Some("f1") {
        return fail(
            scenario,
            format!("expected the blob oid as etag, got {:?}", info.etag),
        );
    }
    if info.size != Some(5) {
        return fail(
            scenario,
            format!("expected size 5 from the entry, got {:?}", info.size),
        );
    }
    if server.hits() != 1 {
        return fail(scenario, "stat must be exactly one paths-info POST".into());
    }
    let raw = server.requests();
    if !raw[0].starts_with("POST ") || !raw[0].contains("/api/models/acme/demo/paths-info/main") {
        return fail(
            scenario,
            format!("stat must POST the paths-info endpoint: {}", raw[0]),
        );
    }
    pass(scenario)
}

/// stat on a missing path surfaces exactly `NotFound`. The Hub reports the
/// miss as `200` with an EMPTY ARRAY, so this drives the HF-specific mapping
/// through the registry contract.
async fn drive_stat_not_found(scenario: &Scenario) -> ScenarioReport {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", "[]"));
    let layer = connected_layer(&server).await;
    match layer
        .stat(
            Request::new(StatRequest {
                address: object_address("missing.txt"),
                options: StatOptions::default(),
            }),
            None,
        )
        .await
    {
        Err(err) if err.code() == ErrorCode::NotFound => pass(scenario),
        Err(err) => fail(
            scenario,
            format!("expected NotFound on stat, got {:?}: {err}", err.code()),
        ),
        Ok(info) => fail(scenario, format!("stat unexpectedly succeeded: {info:?}")),
    }
}

/// The Hub's linked identity rejects a stale precondition before any CDN GET.
async fn drive_read_if_match_stale(scenario: &Scenario) -> ScenarioReport {
    const LFS_ETAG: &str = "b43f4c2ea569da1d66ca74e26ca8ea4430dfc29195e97144b2d0b4f3f6cafa1c";
    let cdn = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "lfs payload"));
    let hub = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("302 Found", "")
            .with_header("Location", format!("{}/repos/ab/cd/blob", cdn.endpoint()))
            .with_header("x-linked-etag", format!("\"{LFS_ETAG}\""))
            .with_header("x-linked-size", "11")
            .with_header("x-repo-commit", "deadbeef"),
    );
    let layer = connected_layer(&hub).await;
    let result = layer
        .read(
            Request::new(ReadRequest {
                address: object_address("weights/model.bin"),
                options: ReadOptions {
                    if_match: Some("stale".into()),
                    ..ReadOptions::default()
                },
            }),
            None,
        )
        .await;
    if cdn.hits() != 0 {
        return fail(
            scenario,
            "a refused precondition must not fetch CDN bytes".into(),
        );
    }
    match result {
        Err(err) if err.code() == ErrorCode::PreconditionFailed => {
            if err.context()
                != Some(&ovstorage_plugin::ErrorContext::Identity {
                    new_etag: Some(LFS_ETAG.into()),
                })
            {
                return fail(
                    scenario,
                    format!("expected linked identity context, got {err:?}"),
                );
            }
            pass(scenario)
        }
        Err(err) => fail(
            scenario,
            format!(
                "expected PreconditionFailed on read, got {:?}: {err}",
                err.code()
            ),
        ),
        Ok(result) => fail(
            scenario,
            format!("stale read unexpectedly succeeded: {result:?}"),
        ),
    }
}

/// Open-ended read returns `ReadResult::Stream`; an empty non-LFS object
/// (resolve answers 200 directly) drains to zero bytes in exactly one GET.
async fn drive_read_streamed_empty(scenario: &Scenario) -> ScenarioReport {
    use futures::StreamExt;
    let server = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("200 OK", "").with_header("ETag", "\"e0\""),
    );
    let layer = connected_layer(&server).await;
    let result = match layer
        .read(
            Request::new(ReadRequest {
                address: object_address("empty.bin"),
                options: ReadOptions::default(),
            }),
            None,
        )
        .await
    {
        Ok(result) => result,
        Err(err) => return fail(scenario, format!("read failed: {err}")),
    };
    let (mut stream, info) = match result {
        ReadResult::Stream { stream, info } => (stream, info),
        other => {
            return fail(
                scenario,
                format!("open-ended read must stream, got {other:?}"),
            );
        }
    };
    let mut drained = 0usize;
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(bytes) => drained += bytes.len(),
            Err(err) => return fail(scenario, format!("stream chunk failed: {err}")),
        }
    }
    if drained != 0 {
        return fail(scenario, format!("empty object drained {drained} bytes"));
    }
    if info.size != Some(0) {
        return fail(scenario, format!("expected size 0, got {:?}", info.size));
    }
    if server.hits() != 1 {
        return fail(scenario, "read must be exactly one GET request".into());
    }
    let raw = server.requests();
    if !raw[0].starts_with("GET /acme/demo/resolve/main/empty.bin") {
        return fail(
            scenario,
            format!("read must GET the resolve endpoint: {}", raw[0]),
        );
    }
    pass(scenario)
}

/// One-level vs recursive listing over the tree API: the recursive flag is
/// forwarded verbatim to the wire, real directory entries keep their
/// `Directory` kind, and every emitted address stays inside the prefix.
async fn drive_list_one_level_vs_recursive(scenario: &Scenario) -> ScenarioReport {
    let server = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::json("200 OK", TREE_FLAT)),
        Some(CannedHttpResponse::json("200 OK", TREE_RECURSIVE)),
    ]);
    let layer = connected_layer(&server).await;
    let root = address::parse("hf://models/acme/demo/").unwrap();
    let flat = match layer_list(&layer, root.clone(), ListOptions::default()).await {
        Ok(items) => items,
        Err(err) => return fail(scenario, format!("one-level list failed: {err}")),
    };
    let flat_kinds: Vec<(String, ObjectKind)> = flat
        .iter()
        .map(|item| (item.address.as_str().to_string(), item.kind))
        .collect();
    if flat_kinds
        != vec![
            (
                "hf://models/acme/demo/team/".to_string(),
                ObjectKind::Directory,
            ),
            (
                "hf://models/acme/demo/top.txt".to_string(),
                ObjectKind::File,
            ),
        ]
    {
        return fail(
            scenario,
            format!("unexpected one-level listing: {flat_kinds:?}"),
        );
    }
    let recursive = match layer_list(
        &layer,
        root,
        ListOptions {
            recursive: true,
            ..ListOptions::default()
        },
    )
    .await
    {
        Ok(items) => items,
        Err(err) => return fail(scenario, format!("recursive list failed: {err}")),
    };
    if !recursive
        .iter()
        .any(|item| item.address.as_str() == "hf://models/acme/demo/team/file.txt")
    {
        return fail(
            scenario,
            format!(
                "recursive listing must surface the nested file, got {:?}",
                recursive
                    .iter()
                    .map(|item| item.address.as_str())
                    .collect::<Vec<_>>()
            ),
        );
    }
    let raw = server.requests();
    if raw.len() != 2 {
        return fail(scenario, format!("expected 2 tree requests, got {raw:?}"));
    }
    if raw[0].contains("recursive=true") {
        return fail(
            scenario,
            "a one-level list must not send recursive=true".into(),
        );
    }
    if !raw[1].contains("recursive=true") {
        return fail(scenario, "a recursive list must send recursive=true".into());
    }
    pass(scenario)
}

/// Stream parity and open-time cancellation use three independent walks per
/// mode: buffered oracle, full stream, and cancellable stream.
async fn drive_list_stream_parity_and_cancel(scenario: &Scenario) -> ScenarioReport {
    let server = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::json("200 OK", TREE_FLAT)),
        Some(CannedHttpResponse::json("200 OK", TREE_FLAT)),
        Some(CannedHttpResponse::json("200 OK", TREE_FLAT)),
        Some(CannedHttpResponse::json("200 OK", TREE_RECURSIVE)),
        Some(CannedHttpResponse::json("200 OK", TREE_RECURSIVE)),
        Some(CannedHttpResponse::json("200 OK", TREE_RECURSIVE)),
    ]);
    let layer = connected_layer(&server).await;
    scenario
        .drive_list_stream_parity_and_cancel(
            layer.as_ref(),
            address::parse("hf://models/acme/demo/").unwrap(),
        )
        .await
}

// === Driven scenarios: commits on the tokened repository ===

/// A `Body::Bytes` write is one commit: `preupload` classifies the path from
/// its size and a base64 sample, one NDJSON `commit` carries the bytes
/// inline under the default summary with no `parentCommit`, and
/// `paths-info` at the new commit, asking for the entry's commit facts,
/// materialises the result, whose `version` is that commit and whose
/// `mtime` is its date. Every request carries the bearer and none reaches
/// the off-origin store.
async fn drive_write_done_inline(scenario: &Scenario) -> ScenarioReport {
    let shape = Shape::TokenedRepo;
    let (hub, layer) = scripted(
        shape,
        vec![
            regular_preupload("obj.txt"),
            commits_land(&[COMMIT_OID]),
            committed_file_at(COMMIT_OID, "obj.txt"),
        ],
    )
    .await;
    let address = shape.object_address("obj.txt");
    let result = match write_bytes(&layer, address.clone(), HELLO, WriteOptions::default()).await {
        Ok(result) => result,
        Err(err) => return fail(scenario, format!("write failed: {err}")),
    };
    if let Some(reason) = committed_entry_mismatch(&result, &address, COMMIT_OID) {
        return fail(scenario, reason);
    }
    if result.info.mtime != Some(timestamp(COMMIT_DATE)) {
        return fail(
            scenario,
            format!(
                "a committed write is dated by its commit, got {:?}",
                result.info.mtime
            ),
        );
    }
    let captures = hub.hub_captures();
    let expected = vec![
        posted(PREUPLOAD),
        posted(COMMIT),
        posted(&paths_info_at(COMMIT_OID)),
    ];
    if wire(&captures) != expected {
        return fail(
            scenario,
            format!(
                "a write is preupload, commit, then paths-info at the commit; got {:?}",
                wire(&captures)
            ),
        );
    }
    let preupload = json_body(&captures[0]);
    if preupload
        != json!({ "files": [{ "path": "obj.txt", "size": HELLO.len(), "sample": HELLO_BASE64 }] })
    {
        return fail(
            scenario,
            format!("preupload must name the path, its size and a base64 sample: {preupload}"),
        );
    }
    if let Some(reason) = commit_mismatch(
        &captures[1],
        "Upload obj.txt with ovstorage",
        None,
        file_line("obj.txt"),
    ) {
        return fail(scenario, reason);
    }
    let lookup = json_body(&captures[2]);
    if lookup != json!({ "paths": ["obj.txt"], "expand": true }) {
        return fail(
            scenario,
            format!(
                "the result is read back with paths-info at the commit, asking for its commit \
                 facts: {lookup}"
            ),
        );
    }
    if let Some(request) = first_without_bearer(&captures) {
        return fail(
            scenario,
            format!("every Hub request of a write carries the bearer; {request} does not"),
        );
    }
    if hub.store_hits() != 0 {
        return fail(
            scenario,
            "a write never reaches the off-origin store".into(),
        );
    }
    pass(scenario)
}

/// A write into a path whose ancestors do not exist is the same single
/// commit: the Hub materialises directories from committed paths, so no
/// request creates them, the commit's `file` line names the leaf, and the
/// result is the leaf's entry at the new commit.
async fn drive_write_creates_missing_ancestors(scenario: &Scenario) -> ScenarioReport {
    const LEAF: &str = "fresh/nested/tree/leaf.txt";
    let shape = Shape::TokenedRepo;
    let (hub, layer) = scripted(
        shape,
        vec![
            regular_preupload(LEAF),
            commits_land(&[COMMIT_OID]),
            committed_file_at(COMMIT_OID, LEAF),
        ],
    )
    .await;
    let address = shape.object_address(LEAF);
    let result = match write_bytes(&layer, address.clone(), HELLO, WriteOptions::default()).await {
        Ok(result) => result,
        Err(err) => {
            return fail(
                scenario,
                format!("write into a fresh nested path failed: {err}"),
            );
        }
    };
    if let Some(reason) = committed_entry_mismatch(&result, &address, COMMIT_OID) {
        return fail(scenario, reason);
    }
    let captures = hub.hub_captures();
    let expected = vec![
        posted(PREUPLOAD),
        posted(COMMIT),
        posted(&paths_info_at(COMMIT_OID)),
    ];
    if wire(&captures) != expected {
        return fail(
            scenario,
            format!(
                "a nested write is the same single commit with no ancestor requests; got {:?}",
                wire(&captures)
            ),
        );
    }
    if let Some(reason) = commit_mismatch(
        &captures[1],
        "Upload fresh/nested/tree/leaf.txt with ovstorage",
        None,
        file_line(LEAF),
    ) {
        return fail(scenario, reason);
    }
    pass(scenario)
}

/// `IfDestExists::Fail` is judged at the branch head the commit then names:
/// the first write finds the path absent at the head and commits with that
/// head as `parentCommit`; the second finds the path present at the moved
/// head and is refused with the contract's `AlreadyExists` and no commit
/// request.
async fn drive_write_no_overwrite_existing(scenario: &Scenario) -> ScenarioReport {
    let shape = Shape::TokenedRepo;
    let (hub, layer) = scripted(
        shape,
        vec![
            regular_preupload("obj.txt"),
            head_walks(&[HEAD_BEFORE, COMMIT_OID]),
            absent_at(HEAD_BEFORE),
            file_at(COMMIT_OID, "obj.txt"),
            commits_land(&[COMMIT_OID]),
        ],
    )
    .await;
    let address = shape.object_address("obj.txt");
    let first = match write_bytes(&layer, address.clone(), HELLO, fail_if_exists()).await {
        Ok(result) => result,
        Err(err) => return fail(scenario, format!("the first write failed: {err}")),
    };
    if let Some(reason) = committed_entry_mismatch(&first, &address, COMMIT_OID) {
        return fail(scenario, reason);
    }
    let captures = hub.hub_captures();
    let expected = vec![
        posted(PREUPLOAD),
        format!("GET {REVISION}"),
        posted(&paths_info_at(HEAD_BEFORE)),
        posted(COMMIT),
        posted(&paths_info_at(COMMIT_OID)),
    ];
    if wire(&captures) != expected {
        return fail(
            scenario,
            format!(
                "a guarded write reads the head and judges the path there before committing; \
                 got {:?}",
                wire(&captures)
            ),
        );
    }
    if let Some(reason) = commit_mismatch(
        &captures[3],
        "Upload obj.txt with ovstorage",
        Some(HEAD_BEFORE),
        file_line("obj.txt"),
    ) {
        return fail(scenario, reason);
    }
    let seen = captures.len();
    let second = write_bytes(&layer, address, b"second\n", fail_if_exists())
        .await
        .map(|result| result.info);
    if let Some(reason) = refusal_mismatch(scenario, &second) {
        return fail(scenario, reason);
    }
    let captures = hub.hub_captures();
    let second_wire = wire(&captures[seen..]);
    if commit_posts(&captures[seen..]) != 0 {
        return fail(
            scenario,
            format!("a refused no-overwrite write must not commit: {second_wire:?}"),
        );
    }
    let expected = vec![
        posted(PREUPLOAD),
        format!("GET {REVISION}"),
        posted(&paths_info_at(COMMIT_OID)),
    ];
    if second_wire != expected {
        return fail(
            scenario,
            format!("the refusal is judged at the moved head; got {second_wire:?}"),
        );
    }
    pass(scenario)
}

/// `IfDestExists::MatchEtag` is judged at the branch head against the etag
/// the Hub reports for the entry there. The first write seeds the path with
/// one commit; the second names an etag the entry does not have, reads the
/// head that commit moved, finds the seeded blob there and is refused with
/// the contract's `PreconditionFailed`, carrying the entry's own etag as
/// `ErrorContext::Identity`. Nothing is committed: the refused write sends
/// no commit request, while the scripted Hub would have landed one.
async fn drive_write_if_match_stale(scenario: &Scenario) -> ScenarioReport {
    /// A well-formed blob id the seeded entry does not carry.
    const STALE_OID: &str = "0000000000000000000000000000000000000000";
    let shape = Shape::TokenedRepo;
    let (hub, layer) = scripted(
        shape,
        vec![
            regular_preupload("obj.txt"),
            commits_land(&[COMMIT_OID]),
            head_walks(&[COMMIT_OID]),
            file_at(COMMIT_OID, "obj.txt"),
        ],
    )
    .await;
    let address = shape.object_address("obj.txt");
    let seeded = match write_bytes(&layer, address.clone(), HELLO, WriteOptions::default()).await {
        Ok(result) => result,
        Err(err) => return fail(scenario, format!("seed write failed: {err}")),
    };
    if let Some(reason) = committed_entry_mismatch(&seeded, &address, COMMIT_OID) {
        return fail(scenario, reason);
    }
    let seen = hub.hub_hits();
    let stale = write_bytes(
        &layer,
        address,
        b"second\n",
        WriteOptions {
            if_dest: IfDestExists::MatchEtag(STALE_OID.into()),
            ..WriteOptions::default()
        },
    )
    .await
    .map(|result| result.info);
    if let Some(reason) = refusal_mismatch(scenario, &stale) {
        return fail(scenario, reason);
    }
    let context = stale.as_ref().err().and_then(|err| err.context());
    if context
        != Some(&ErrorContext::Identity {
            new_etag: seeded.info.etag.clone(),
        })
    {
        return fail(
            scenario,
            format!(
                "a stale etag is refused with the entry's own etag as identity context, got \
                 {context:?}"
            ),
        );
    }
    let captures = hub.hub_captures();
    let refused = &captures[seen..];
    if commit_posts(refused) != 0 {
        return fail(
            scenario,
            format!(
                "a refused stale-etag write must not commit: {:?}",
                wire(refused)
            ),
        );
    }
    let expected = vec![
        posted(PREUPLOAD),
        format!("GET {REVISION}"),
        posted(&paths_info_at(COMMIT_OID)),
    ];
    if wire(refused) != expected {
        return fail(
            scenario,
            format!(
                "the etag is judged at the head the seed moved; got {:?}",
                wire(refused)
            ),
        );
    }
    let lookup = json_body(&refused[2]);
    if lookup != json!({ "paths": ["obj.txt"], "expand": false }) {
        return fail(
            scenario,
            format!("the etag is judged against exactly the written path: {lookup}"),
        );
    }
    if let Some(request) = first_without_bearer(&captures) {
        return fail(
            scenario,
            format!("every Hub request of a guarded write carries the bearer; {request} does not"),
        );
    }
    pass(scenario)
}

/// A delete reads the branch head, inspects the destination there and then
/// commits one `deletedFile` line naming that head as `parentCommit`: the
/// write's commit is the head the delete reads, the delete's `paths-info`
/// at that head finds the file, and the delete's commit — under the default
/// summary — removes it.
async fn drive_delete_existing_object(scenario: &Scenario) -> ScenarioReport {
    let shape = Shape::TokenedRepo;
    let (hub, layer) = scripted(
        shape,
        vec![
            regular_preupload("victim.txt"),
            commits_land(&[COMMIT_OID, DELETE_COMMIT_OID]),
            file_at(COMMIT_OID, "victim.txt"),
            head_walks(&[COMMIT_OID]),
        ],
    )
    .await;
    let address = shape.object_address("victim.txt");
    if let Err(err) = write_bytes(&layer, address.clone(), HELLO, WriteOptions::default()).await {
        return fail(scenario, format!("seed write failed: {err}"));
    }
    let seen = hub.hub_hits();
    if let Err(err) = delete_object(&layer, address, DeleteOptions::default()).await {
        return fail(scenario, format!("delete failed: {err}"));
    }
    let captures = hub.hub_captures();
    let delete = &captures[seen..];
    let expected = vec![
        format!("GET {REVISION}"),
        posted(&paths_info_at(COMMIT_OID)),
        posted(COMMIT),
    ];
    if wire(delete) != expected {
        return fail(
            scenario,
            format!(
                "a delete is the head read, paths-info at that head, then one commit; got {:?}",
                wire(delete)
            ),
        );
    }
    let lookup = json_body(&delete[1]);
    if lookup != json!({ "paths": ["victim.txt"], "expand": false }) {
        return fail(
            scenario,
            format!("the delete inspects exactly its path: {lookup}"),
        );
    }
    if let Some(reason) = commit_mismatch(
        &delete[2],
        "Delete victim.txt with ovstorage",
        Some(COMMIT_OID),
        json!({ "key": "deletedFile", "value": { "path": "victim.txt" } }),
    ) {
        return fail(scenario, reason);
    }
    if let Some(request) = first_without_bearer(&captures) {
        return fail(
            scenario,
            format!("every Hub request of a delete carries the bearer; {request} does not"),
        );
    }
    pass(scenario)
}

/// A delete of a path the branch does not hold is the head read and one
/// `paths-info` lookup at that head, which the Hub answers with an empty
/// array for a miss, and then nothing: `Ok(())` with no commit, while the
/// scripted Hub would have landed one. The guarded leg, which this root's
/// `supports_if_match_delete` admits, succeeds on the same two requests: an
/// `if_match` has no entry to be judged against.
async fn drive_delete_missing_is_ok(scenario: &Scenario) -> ScenarioReport {
    let shape = Shape::TokenedRepo;
    let (hub, layer) = scripted(
        shape,
        vec![
            head_walks(&[HEAD_BEFORE]),
            absent_at(HEAD_BEFORE),
            commits_land(&[DELETE_COMMIT_OID]),
        ],
    )
    .await;
    let address = shape.object_address("missing.txt");
    let legs = [
        ("unguarded", DeleteOptions::default()),
        (
            "guarded",
            DeleteOptions {
                if_match: Some(HELLO_OID.into()),
            },
        ),
    ];
    for (leg, options) in legs {
        let seen = hub.hub_hits();
        if let Err(err) = delete_object(&layer, address.clone(), options).await {
            return fail(
                scenario,
                format!(
                    "the {leg} delete of a missing path must succeed, got {:?}: {err}",
                    err.code()
                ),
            );
        }
        let captures = hub.hub_captures();
        let sent = &captures[seen..];
        let expected = vec![
            format!("GET {REVISION}"),
            posted(&paths_info_at(HEAD_BEFORE)),
        ];
        if wire(sent) != expected {
            return fail(
                scenario,
                format!(
                    "the {leg} delete of a missing path is the head read and one paths-info \
                     lookup at it, with no commit; got {:?}",
                    wire(sent)
                ),
            );
        }
        let lookup = json_body(&sent[1]);
        if lookup != json!({ "paths": ["missing.txt"], "expand": false }) {
            return fail(
                scenario,
                format!("the {leg} delete inspects exactly its path: {lookup}"),
            );
        }
    }
    if let Some(request) = first_without_bearer(&hub.hub_captures()) {
        return fail(
            scenario,
            format!("every Hub request of a delete carries the bearer; {request} does not"),
        );
    }
    pass(scenario)
}

/// `delete` on a directory is a type mismatch judged from the Hub's own kind
/// verdict: `paths-info` at the head reports the leaf as a directory and the
/// delete refuses with the contract's `InvalidArgument` and no commit. The
/// slash-terminated spelling of the same directory is refused before any
/// request. The directory is the scripted Hub's, standing in for the
/// registry's `create_directory` setup, which this layer has no slot for.
async fn drive_delete_on_directory_type_mismatch(scenario: &Scenario) -> ScenarioReport {
    let shape = Shape::TokenedRepo;
    let (hub, layer) = scripted(
        shape,
        vec![
            head_walks(&[HEAD_BEFORE]),
            directory_at(HEAD_BEFORE, "team"),
        ],
    )
    .await;
    let judged = delete_object(
        &layer,
        shape.object_address("team"),
        DeleteOptions::default(),
    )
    .await;
    if let Some(reason) = refusal_mismatch(scenario, &judged) {
        return fail(scenario, reason);
    }
    let captures = hub.hub_captures();
    if wire(&captures)
        != vec![
            format!("GET {REVISION}"),
            posted(&paths_info_at(HEAD_BEFORE)),
        ]
    {
        return fail(
            scenario,
            format!(
                "the verdict is the head read, one paths-info lookup at it and no commit; got {:?}",
                wire(&captures)
            ),
        );
    }
    let spelled = delete_object(
        &layer,
        shape.object_address("team/"),
        DeleteOptions::default(),
    )
    .await;
    if let Some(reason) = refusal_mismatch(scenario, &spelled) {
        return fail(scenario, reason);
    }
    if hub.hub_hits() != captures.len() {
        return fail(
            scenario,
            "a directory address is refused before any request".into(),
        );
    }
    pass(scenario)
}

/// `list` on a file is a type mismatch the Hub does not spell out: its tree
/// lookup answers a file path with the same `404` as a missing path, so the
/// layer settles the kind with one `paths-info` lookup of the prefix and
/// refuses the file with `InvalidArgument`. The file is written first, as
/// the registry's setup asks, so the refusal is a refusal of a file that
/// exists.
async fn drive_list_on_file_type_mismatch(scenario: &Scenario) -> ScenarioReport {
    let shape = Shape::TokenedRepo;
    let (hub, layer) = scripted(
        shape,
        vec![
            regular_preupload("obj.txt"),
            commits_land(&[COMMIT_OID]),
            file_at(COMMIT_OID, "obj.txt"),
            Route::new(
                "GET",
                "/api/models/acme/demo/tree/main/obj.txt",
                ovstorage_plugin_test::ScriptedResponse {
                    status: 404,
                    headers: vec![("x-error-code".into(), "EntryNotFound".into())],
                    body: Vec::new(),
                },
            ),
            file_at("main", "obj.txt"),
        ],
    )
    .await;
    let address = shape.object_address("obj.txt");
    if let Err(err) = write_bytes(&layer, address.clone(), HELLO, WriteOptions::default()).await {
        return fail(scenario, format!("setup write failed: {err}"));
    }
    let listed = layer_list(&layer, address, ListOptions::default()).await;
    if let Some(reason) = refusal_mismatch(scenario, &listed) {
        return fail(scenario, reason);
    }
    let captures = hub.hub_captures();
    let expected = vec![
        posted(PREUPLOAD),
        posted(COMMIT),
        posted(&paths_info_at(COMMIT_OID)),
        "GET /api/models/acme/demo/tree/main/obj.txt".to_string(),
        posted(&paths_info_at("main")),
    ];
    if wire(&captures) != expected {
        return fail(
            scenario,
            format!(
                "the verdict is the tree lookup then one paths-info; got {:?}",
                wire(&captures)
            ),
        );
    }
    pass(scenario)
}

/// `read` on a directory is a type mismatch answered from the address: a
/// repository directory is spelled with a trailing slash and `resolve`
/// serves files only, so the refusal needs no request. A `stat` of the same
/// address first shows the scripted Hub reports the leaf as a directory —
/// the registry's `create_directory` setup, which this layer has no slot for
/// — so the refused read is a read of a directory that exists.
async fn drive_read_on_directory_type_mismatch(scenario: &Scenario) -> ScenarioReport {
    let shape = Shape::TokenedRepo;
    let (hub, layer) = scripted(shape, vec![directory_at("main", "team")]).await;
    let directory = shape.object_address("team/");
    match layer
        .stat(
            Request::new(StatRequest {
                address: directory.clone(),
                options: StatOptions::default(),
            }),
            None,
        )
        .await
    {
        Ok(info) if info.kind == ObjectKind::Directory => {}
        Ok(info) => {
            return fail(
                scenario,
                format!("the fixture must stat as a directory, got {:?}", info.kind),
            );
        }
        Err(err) => {
            return fail(
                scenario,
                format!("stat of the fixture directory failed: {err}"),
            );
        }
    }
    let seen = hub.hub_hits();
    let outcome = layer
        .read(
            Request::new(ReadRequest {
                address: directory,
                options: ReadOptions::default(),
            }),
            None,
        )
        .await
        .map(|_| ());
    if let Some(reason) = refusal_mismatch(scenario, &outcome) {
        return fail(scenario, reason);
    }
    if hub.hub_hits() != seen {
        return fail(
            scenario,
            "a directory read is refused before any request".into(),
        );
    }
    pass(scenario)
}

// === Driven scenarios: copy and rename on the tokened repository ===

/// `copy-to-self-preserves-content` on the tokened repository: a copy
/// whose two addresses name one object is refused with the code the
/// scenario's contract accepts in place of success, before any request. The
/// driver seeds the object with a write, copies it onto itself, and
/// requires that refusal and that the copy sent nothing, to the Hub or to
/// the off-origin store. The refusal is the plugin's own and reaches no
/// wire, so the object cannot have changed; a read-back through the mock
/// would return the script's bytes whatever the plugin had done.
async fn drive_repo_copy_to_self(scenario: &Scenario) -> ScenarioReport {
    let shape = Shape::TokenedRepo;
    let (hub, layer) = scripted(
        shape,
        vec![
            regular_preupload("self.txt"),
            commits_land(&[COMMIT_OID]),
            committed_file_at(COMMIT_OID, "self.txt"),
        ],
    )
    .await;
    let address = shape.object_address("self.txt");
    if let Err(err) = write_bytes(&layer, address.clone(), HELLO, WriteOptions::default()).await {
        return fail(scenario, format!("seed write failed: {err}"));
    }
    let seen = hub.hub_hits();
    let outcome = layer
        .copy(
            Request::new(CopyRequest {
                source: address.clone(),
                destination: address,
                options: CopyOptions::default(),
            }),
            None,
        )
        .await;
    if let Some(reason) = refusal_mismatch(scenario, &outcome) {
        return fail(scenario, reason);
    }
    let captures = hub.hub_captures();
    if captures.len() != seen {
        return fail(
            scenario,
            format!(
                "a copy onto itself must be refused before any request; the Hub saw {:?}",
                wire(&captures[seen..])
            ),
        );
    }
    if hub.store_hits() != 0 {
        return fail(
            scenario,
            "a refused copy never reaches the off-origin store".into(),
        );
    }
    pass(scenario)
}

/// `rename-no-overwrite-existing` on the tokened repository: two writes
/// seed the source and the destination, then a rename under
/// `IfDestExists::Fail` is refused with the contract's `AlreadyExists`.
/// The refusal is judged at the branch head: the rename reads the head and
/// looks both paths up there, and sends nothing else, neither the ignore
/// classification that precedes a commit nor a commit. The destination
/// survives because no request that could change it is sent, while the
/// scripted Hub would have landed one.
async fn drive_rename_no_overwrite_existing(scenario: &Scenario) -> ScenarioReport {
    const SOURCE: &str = "from.txt";
    const DESTINATION: &str = "to.txt";
    let entry =
        |path: &str| json!({ "type": "file", "path": path, "oid": HELLO_OID, "size": HELLO.len() });
    let seeded = |path: &str, commit: &str| {
        with_last_commit(
            entry(path),
            commit,
            &format!("Upload {path} with ovstorage"),
            COMMIT_DATE,
        )
    };
    let shape = Shape::TokenedRepo;
    // The second seed's commit is the branch head the rename reads, so the
    // lookups at that commit answer the seed's read-back first and the
    // rename's two lookups after it.
    let head = DELETE_COMMIT_OID;
    let (hub, layer) = scripted(
        shape,
        vec![
            // Each seed's classification names the one path it asked about
            // and the branch head it was read at.
            Route::sequence(
                "POST",
                PREUPLOAD,
                [(SOURCE, HEAD_BEFORE), (DESTINATION, COMMIT_OID)]
                    .into_iter()
                    .map(|(path, read_at)| {
                        json_response(
                            200,
                            &json!({
                                "files": [
                                    { "path": path, "uploadMode": "regular", "shouldIgnore": false },
                                ],
                                "commitOid": read_at,
                            }),
                        )
                    })
                    .collect(),
            ),
            commits_land(&[COMMIT_OID, head]),
            route_json(
                "POST",
                &paths_info_at(COMMIT_OID),
                200,
                &json!([seeded(SOURCE, COMMIT_OID)]),
            ),
            Route::sequence(
                "POST",
                &paths_info_at(head),
                vec![
                    json_response(200, &json!([seeded(DESTINATION, head)])),
                    json_response(200, &json!([entry(SOURCE)])),
                    json_response(200, &json!([entry(DESTINATION)])),
                ],
            ),
            head_walks(&[head]),
        ],
    )
    .await;
    for path in [SOURCE, DESTINATION] {
        let address = shape.object_address(path);
        if let Err(err) = write_bytes(&layer, address, HELLO, WriteOptions::default()).await {
            return fail(scenario, format!("seed write of {path} failed: {err}"));
        }
    }
    let seen = hub.hub_hits();
    if commit_posts(&hub.hub_captures()) != 2 {
        return fail(
            scenario,
            format!(
                "each seed write is one commit; got {:?}",
                wire(&hub.hub_captures())
            ),
        );
    }

    let outcome = layer
        .rename(
            Request::new(RenameRequest {
                source: shape.object_address(SOURCE),
                destination: shape.object_address(DESTINATION),
                options: RenameOptions {
                    if_dest: IfDestExists::Fail,
                    ..RenameOptions::default()
                },
            }),
            None,
        )
        .await;
    if let Some(reason) = refusal_mismatch(scenario, &outcome) {
        return fail(scenario, reason);
    }
    let captures = hub.hub_captures();
    let renamed = &captures[seen..];
    if commit_posts(renamed) != 0 {
        return fail(
            scenario,
            format!(
                "a refused no-overwrite rename must not commit: {:?}",
                wire(renamed)
            ),
        );
    }
    let expected = vec![
        format!("GET {REVISION}"),
        posted(&paths_info_at(head)),
        posted(&paths_info_at(head)),
    ];
    if wire(renamed) != expected {
        return fail(
            scenario,
            format!(
                "the refusal is judged at the head by the two lookups, before any \
                 classification; got {:?}",
                wire(renamed)
            ),
        );
    }
    for (lookup, path) in renamed[1..].iter().zip([SOURCE, DESTINATION]) {
        let body = json_body(lookup);
        if body != json!({ "paths": [path], "expand": false }) {
            return fail(
                scenario,
                format!("the rename looks {path} up at the head; got {body}"),
            );
        }
    }
    if let Some(request) = first_without_bearer(&captures) {
        return fail(
            scenario,
            format!("every Hub request carries the bearer; {request} does not"),
        );
    }
    if hub.store_hits() != 0 {
        return fail(
            scenario,
            "a refused rename never reaches the off-origin store".into(),
        );
    }
    pass(scenario)
}

// === Driven scenarios: batches on the tokened bucket ===

/// Layer + one tokened bucket connection against a fresh mock Hub and the
/// mock CAS the Hub's scripted write token names: a far-future token, a
/// batch that accepts, and `paths_info` for the read-back.
async fn scripted_bucket(paths_info: Route) -> (MockHub, MockCas, LayerHandle) {
    scripted_bucket_with(vec![paths_info]).await
}

/// [`scripted_bucket`] with every route in `lookups` scripted behind the
/// token and the batch: the answers to whatever the operation reads.
async fn scripted_bucket_with(lookups: Vec<Route>) -> (MockHub, MockCas, LayerHandle) {
    let cas = MockCas::start();
    let mut routes = vec![
        write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
        batch_accepted_route(),
    ];
    routes.extend(lookups);
    let (hub, layer) = scripted(Shape::TokenedBucket, routes).await;
    (hub, cas, layer)
}

/// `POST paths-info` answering an empty array: the bucket does not show the
/// path yet.
fn bucket_absent() -> Route {
    route_json("POST", BUCKET_PATHS_INFO, 200, &json!([]))
}

/// Why `batch` is not one NDJSON `addFile` line for `path` naming a xet
/// hash with an integer `mtime`, or the hash it names.
fn add_file_line_hash(batch: &CapturedRequest, path: &str) -> std::result::Result<String, String> {
    if batch.header("content-type") != Some("application/x-ndjson") {
        return Err(format!(
            "a batch must be sent as application/x-ndjson, got {:?}",
            batch.header("content-type")
        ));
    }
    let lines = ndjson_lines(batch);
    let [line] = lines.as_slice() else {
        return Err(format!("a write posts one batch line, got {lines:?}"));
    };
    if line["type"] != "addFile" || line["path"] != path {
        return Err(format!("the line must add {path}: {line}"));
    }
    let Some(hash) = line["xetHash"].as_str() else {
        return Err(format!("the line must name the xet hash: {line}"));
    };
    if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("the xet hash is 64 hex digits, got {hash}"));
    }
    if !line["mtime"].is_u64() {
        return Err(format!("mtime is an integer of milliseconds: {line}"));
    }
    Ok(hash.to_string())
}

/// Why `result` is not the written object as the committed facts report it
/// at `address`: the hash `batch` posted as a strong etag, the file kind and
/// size, and no version, since a bucket keeps no history.
fn committed_bucket_entry_mismatch(
    result: &WriteResult,
    address: &Url,
    batch: &CapturedRequest,
) -> Option<String> {
    let path = address
        .as_str()
        .strip_prefix(Shape::TokenedBucket.root())
        .unwrap_or_default();
    let hash = match add_file_line_hash(batch, path) {
        Ok(hash) => hash,
        Err(reason) => return Some(reason),
    };
    let info = &result.info;
    if info.address != *address {
        return Some(format!(
            "expected the written address {address}, got {}",
            info.address
        ));
    }
    if info.kind != ObjectKind::File {
        return Some(format!("expected File kind, got {:?}", info.kind));
    }
    if info.etag.as_deref() != Some(hash.as_str()) {
        return Some(format!(
            "expected the posted xet hash as etag, got {:?}",
            info.etag
        ));
    }
    if info.size != Some(HELLO.len() as u64) {
        return Some(format!(
            "expected size {} from the write, got {:?}",
            HELLO.len(),
            info.size
        ));
    }
    if info.version.is_some() || info.versioned_address.is_some() {
        return Some(format!(
            "a bucket write reports no version, got {:?} / {:?}",
            info.version, info.versioned_address
        ));
    }
    None
}

/// Why the CAS did not see one upload under the CAS token alone, or `None`
/// when it did: at least one xorb and one shard, every request with the
/// CAS bearer and none with the Hub bearer, and each of hf-xet's with a
/// session id; the served check is the plugin's own request and names no
/// session.
fn cas_mismatch(cas: &MockCas) -> Option<String> {
    let captures = cas.captures();
    if !captures
        .iter()
        .any(|capture| capture.is("POST", "/v1/xorbs/default/"))
    {
        return Some(format!(
            "the bytes must reach the CAS as a xorb: {:?}",
            captures.iter().map(|c| c.path.as_str()).collect::<Vec<_>>()
        ));
    }
    if !captures
        .iter()
        .any(|capture| capture.path.ends_with("/shards"))
    {
        return Some("the commit must register a shard with the CAS".into());
    }
    if !captures
        .iter()
        .any(|capture| capture.is("GET", RECONSTRUCTION_PREFIX))
    {
        return Some("the write must ask the CAS for the hash its batch bound".into());
    }
    for capture in &captures {
        if capture.header("authorization") != Some(CAS_BEARER) {
            return Some(format!(
                "{} {} carries {:?}; a CAS request carries the CAS token and never the Hub bearer",
                capture.method,
                capture.path,
                capture.header("authorization")
            ));
        }
        if !capture.is("GET", RECONSTRUCTION_PREFIX) && capture.header("x-xet-session-id").is_none()
        {
            return Some(format!(
                "{} {} names no session",
                capture.method, capture.path
            ));
        }
    }
    None
}

/// A `Body::Bytes` write on a tokened bucket is the write-token `GET`,
/// hf-xet's upload and commit to the CAS the token named, one NDJSON
/// `addFile` batch line naming the committed hash with an integer `mtime`,
/// one ask of the CAS for that hash (the served check), and a paths-info
/// read-back; when the Hub does not show the object yet,
/// the result carries the committed facts. Every Hub request carries the
/// bearer, every CAS request the CAS token, and the store sees nothing.
async fn drive_bucket_write(scenario: &Scenario, path: &str) -> ScenarioReport {
    let shape = Shape::TokenedBucket;
    let (hub, cas, layer) = scripted_bucket(bucket_absent()).await;
    let address = shape.object_address(path);
    let result = match write_bytes(&layer, address.clone(), HELLO, WriteOptions::default()).await {
        Ok(result) => result,
        Err(err) => return fail(scenario, format!("bucket write failed: {err}")),
    };
    let captures = hub.hub_captures();
    let expected = vec![
        format!("GET {BUCKET_WRITE_TOKEN}"),
        posted(BUCKET_BATCH),
        posted(BUCKET_PATHS_INFO),
    ];
    if wire(&captures) != expected {
        return fail(
            scenario,
            format!(
                "a bucket write is the token GET, one batch, then paths-info, with no \
                 ancestor request; got {:?}",
                wire(&captures)
            ),
        );
    }
    if let Some(reason) = committed_bucket_entry_mismatch(&result, &address, &captures[1]) {
        return fail(scenario, reason);
    }
    let lookup = json_body(&captures[2]);
    if lookup != json!({ "paths": [path] }) {
        return fail(
            scenario,
            format!("the result is read back with paths-info for the path alone: {lookup}"),
        );
    }
    if let Some(request) = first_without_bearer(&captures) {
        return fail(
            scenario,
            format!("every Hub request of a bucket write carries the bearer; {request} does not"),
        );
    }
    if hub.store_hits() != 0 {
        return fail(
            scenario,
            "a bucket write never reaches the off-origin store".into(),
        );
    }
    if let Some(reason) = cas_mismatch(&cas) {
        return fail(scenario, reason);
    }
    pass(scenario)
}

/// `write-done-inline` on the tokened bucket; see [`drive_bucket_write`].
async fn drive_bucket_write_done_inline(scenario: &Scenario) -> ScenarioReport {
    drive_bucket_write(scenario, "obj.txt").await
}

/// A write into a path whose ancestors do not exist is the same single
/// batch on a bucket: a bucket is flat, so no request creates them.
async fn drive_bucket_write_creates_missing_ancestors(scenario: &Scenario) -> ScenarioReport {
    drive_bucket_write(scenario, "fresh/nested/tree/leaf.txt").await
}

/// A bucket delete inspects the destination and then posts one `deleteFile`
/// batch line: the seed write lands through the CAS and a batch, the
/// delete's paths-info finds the file, and its batch removes it; the CAS is
/// never part of a delete.
async fn drive_bucket_delete_existing_object(scenario: &Scenario) -> ScenarioReport {
    let shape = Shape::TokenedBucket;
    let (hub, cas, layer) = scripted_bucket(Route::sequence(
        "POST",
        BUCKET_PATHS_INFO,
        vec![
            json_response(200, &json!([])),
            json_response(
                200,
                &json!([bucket_file_entry(
                    "victim.txt",
                    HELLO.len() as u64,
                    &"f".repeat(64)
                )]),
            ),
        ],
    ))
    .await;
    let address = shape.object_address("victim.txt");
    if let Err(err) = write_bytes(&layer, address.clone(), HELLO, WriteOptions::default()).await {
        return fail(scenario, format!("seed bucket write failed: {err}"));
    }
    if let Some(reason) = cas_mismatch(&cas) {
        return fail(scenario, reason);
    }
    let seen = hub.hub_hits();
    let cas_seen = cas.hits();
    if let Err(err) = delete_object(&layer, address, DeleteOptions::default()).await {
        return fail(scenario, format!("bucket delete failed: {err}"));
    }
    let captures = hub.hub_captures();
    let delete = &captures[seen..];
    let expected = vec![posted(BUCKET_PATHS_INFO), posted(BUCKET_BATCH)];
    if wire(delete) != expected {
        return fail(
            scenario,
            format!(
                "a bucket delete is paths-info, then one batch; got {:?}",
                wire(delete)
            ),
        );
    }
    let lookup = json_body(&delete[0]);
    if lookup != json!({ "paths": ["victim.txt"] }) {
        return fail(
            scenario,
            format!("the delete inspects exactly its path: {lookup}"),
        );
    }
    if delete[1].header("content-type") != Some("application/x-ndjson") {
        return fail(
            scenario,
            format!(
                "a batch must be sent as application/x-ndjson, got {:?}",
                delete[1].header("content-type")
            ),
        );
    }
    let lines = ndjson_lines(&delete[1]);
    if lines != vec![json!({ "type": "deleteFile", "path": "victim.txt" })] {
        return fail(
            scenario,
            format!("the delete posts one deleteFile line, got {lines:?}"),
        );
    }
    if let Some(request) = first_without_bearer(&captures) {
        return fail(
            scenario,
            format!("every Hub request of a bucket delete carries the bearer; {request} does not"),
        );
    }
    if cas.hits() != cas_seen {
        return fail(scenario, "a bucket delete never touches the CAS".into());
    }
    pass(scenario)
}

/// A bucket delete of a path nothing lives at is two lookups and no batch,
/// while the scripted Hub would have accepted one. `paths-info` names files
/// only and answers an empty array; the one-entry tree page anchored under
/// the path as a prefix answers empty too, so neither a file nor a
/// directory is there and the delete is `Ok(())`. Only the unguarded leg
/// runs: this root does not advertise `supports_if_match_delete`, and a
/// bucket delete refuses any `if_match` before it looks at the target.
async fn drive_bucket_delete_missing_is_ok(scenario: &Scenario) -> ScenarioReport {
    let shape = Shape::TokenedBucket;
    let (hub, cas, layer) = scripted_bucket_with(vec![
        bucket_absent(),
        route_json("GET", BUCKET_TREE, 200, &json!([])),
    ])
    .await;
    let address = shape.object_address("missing.txt");
    if let Err(err) = delete_object(&layer, address, DeleteOptions::default()).await {
        return fail(
            scenario,
            format!(
                "a bucket delete of a missing path must succeed, got {:?}: {err}",
                err.code()
            ),
        );
    }
    let captures = hub.hub_captures();
    let expected = vec![
        posted(BUCKET_PATHS_INFO),
        format!("GET {BUCKET_TREE}/missing.txt%2F"),
    ];
    if wire(&captures) != expected {
        return fail(
            scenario,
            format!(
                "a bucket delete of a missing path is paths-info, then the prefix probe, with \
                 no batch; got {:?}",
                wire(&captures)
            ),
        );
    }
    let lookup = json_body(&captures[0]);
    if lookup != json!({ "paths": ["missing.txt"] }) {
        return fail(
            scenario,
            format!("the delete inspects exactly its path: {lookup}"),
        );
    }
    if let Some(request) = first_without_bearer(&captures) {
        return fail(
            scenario,
            format!("every Hub request of a bucket delete carries the bearer; {request} does not"),
        );
    }
    if cas.hits() != 0 {
        return fail(scenario, "a bucket delete never touches the CAS".into());
    }
    pass(scenario)
}

/// `copy-to-self-preserves-content` on the tokened bucket: a copy whose two
/// addresses name one object is refused with the code the scenario's
/// contract accepts in place of success, before any request. The driver
/// seeds the object with a write, copies it onto itself, and requires that
/// refusal and that the copy sent nothing: not to the Hub, not to the CAS,
/// not to the off-origin store. That is the content assertion a scripted Hub
/// can carry. The refusal is the plugin's own and reaches no wire, so the
/// object cannot have changed; a read-back through the mock would return
/// the script's bytes whatever the plugin had done. A copy that succeeded
/// fails the driver for the same reason: nothing here could show that the
/// content survived it.
async fn drive_bucket_copy_to_self(scenario: &Scenario) -> ScenarioReport {
    let shape = Shape::TokenedBucket;
    let (hub, cas, layer) = scripted_bucket(bucket_absent()).await;
    let address = shape.object_address("self.txt");
    if let Err(err) = write_bytes(&layer, address.clone(), HELLO, WriteOptions::default()).await {
        return fail(scenario, format!("seed bucket write failed: {err}"));
    }
    if let Some(reason) = cas_mismatch(&cas) {
        return fail(scenario, reason);
    }
    let seen = hub.hub_hits();
    let cas_seen = cas.hits();
    let outcome = layer
        .copy(
            Request::new(CopyRequest {
                source: address.clone(),
                destination: address,
                options: CopyOptions::default(),
            }),
            None,
        )
        .await;
    if let Some(reason) = refusal_mismatch(scenario, &outcome) {
        return fail(scenario, reason);
    }
    let captures = hub.hub_captures();
    if captures.len() != seen {
        return fail(
            scenario,
            format!(
                "a copy onto itself must be refused before any request; the Hub saw {:?}",
                wire(&captures[seen..])
            ),
        );
    }
    if cas.hits() != cas_seen {
        return fail(scenario, "a refused copy never touches the CAS".into());
    }
    if hub.store_hits() != 0 {
        return fail(
            scenario,
            "a refused copy never reaches the off-origin store".into(),
        );
    }
    pass(scenario)
}

// === Driven scenarios: watch ===

/// The bound of every wait a watch driver makes: on the fixture and on each
/// pull of a watch.
const WATCH_WAIT: Duration = Duration::from_secs(30);

/// A layer with one tokened Storage Bucket connection against a fresh
/// [`EventsHub`], asserting the add spent exactly its verify.
async fn watched_bucket() -> (EventsHub, LayerHandle) {
    let hub = EventsHub::start();
    let layer = empty_layer().await;
    let mut config: HashMap<String, ConfigValue> = BUCKET_CONFIG
        .iter()
        .map(|(key, value)| (key.to_string(), ConfigValue::String(value.to_string())))
        .collect();
    config.insert(
        "endpoint".to_string(),
        ConfigValue::String(hub.origin().to_string()),
    );
    let connection = add_connection(
        &layer,
        ConnectionRequest {
            backend_kind: "huggingface".into(),
            config,
            credentials: token_bundle(TOKEN),
            persist: false,
            display_name: None,
        },
    )
    .await
    .expect("a tokened bucket connection adds");
    assert!(
        matches!(
            connection.auth_state,
            ConnectionAuthState::Authenticated { .. }
        ),
        "{:?}",
        connection.auth_state
    );
    assert_eq!(hub.wire(), Shape::TokenedBucket.add_requests());
    (hub, layer)
}

/// One watch a driver opened: its stream and the token that ends it.
struct DrivenWatch {
    label: &'static str,
    stream: ChangeStream,
    cancel: CancellationToken,
}

/// Open the watches `specs` name, in order, on one connection. The first
/// call opens the connection's events stream, which the fixture answers
/// with `ready`; the others attach to it.
async fn open_watches(
    hub: &EventsHub,
    layer: &LayerHandle,
    specs: &[(&'static str, &str, WatchDirectoryOptions)],
) -> std::result::Result<(Vec<DrivenWatch>, EventsConn), String> {
    let mut watches = Vec::new();
    let mut conn = None;
    for (label, prefix, options) in specs {
        let cancel = CancellationToken::new();
        let call = layer.watch_directory(
            Request::new(WatchDirectoryRequest {
                prefix: Shape::TokenedBucket.object_address(prefix),
                options: options.clone(),
            }),
            Some(cancel.clone()),
        );
        let stream = if conn.is_none() {
            let ready = async {
                let opened = hub.try_next_stream(WATCH_WAIT).await;
                if let Some(opened) = &opened {
                    opened.ready("c0");
                }
                opened
            };
            let (stream, opened) = tokio::join!(call, ready);
            conn = opened;
            stream
        } else {
            call.await
        };
        match stream {
            Ok(stream) => watches.push(DrivenWatch {
                label,
                stream,
                cancel,
            }),
            Err(err) => return Err(format!("{label} watch_directory failed: {err}")),
        }
    }
    match conn {
        Some(conn) => Ok((watches, conn)),
        None => Err("the first watch opened no events stream".into()),
    }
}

/// Read `watch` until the sentinel at `end` arrives, returning the address
/// of every object event before it that is not itself a sentinel. A
/// `Lapsed`, an error, the end of the stream or a pull that runs out fails
/// the collection: each means an event may have been lost.
async fn collect_until(watch: DrivenWatch, end: &str) -> std::result::Result<Vec<String>, String> {
    let DrivenWatch {
        label,
        stream,
        cancel,
    } = watch;
    let end = Shape::TokenedBucket.object_address(end);
    let mut stream = Some(stream);
    let mut addresses = Vec::new();
    while let Some(current) = stream.take() {
        let mut pull = tokio::task::spawn_blocking(move || {
            let mut current = current;
            let item = current.next();
            (current, item)
        });
        let (current, item) = match tokio::time::timeout(WATCH_WAIT, &mut pull).await {
            Ok(joined) => joined.expect("the blocking pull does not panic"),
            Err(_) => {
                // Free the thread parked in `next()` before reporting.
                cancel.cancel();
                let _ = tokio::time::timeout(WATCH_WAIT, &mut pull).await;
                return Err(format!(
                    "{label} watcher did not reach its sentinel; it had {addresses:?}"
                ));
            }
        };
        match item {
            Some(Ok(ChangeEvent::Object { address, .. })) => {
                if address == end {
                    break;
                }
                if !address.as_str().ends_with("~end") {
                    addresses.push(address.as_str().to_string());
                }
                stream = Some(current);
            }
            Some(Ok(other)) => {
                return Err(format!(
                    "{label} watcher saw a non-object change event, which signals lost \
                     events: {other:?}"
                ));
            }
            Some(Err(err)) => return Err(format!("{label} watcher saw a terminal error: {err}")),
            None => return Err(format!("{label} watcher ended before its sentinel")),
        }
    }
    cancel.cancel();
    Ok(addresses)
}

/// The one-stream rule both watch drivers share: every watch of the
/// connection was served by a single events request.
fn one_stream(hub: &EventsHub) -> std::result::Result<(), String> {
    if hub.hits(EVENTS_PATH) != 1 || hub.max_open_streams() != 1 {
        return Err(format!(
            "the watches must share one events stream: {} events requests, {} streams open \
             at once",
            hub.hits(EVENTS_PATH),
            hub.max_open_streams()
        ));
    }
    Ok(())
}

/// Three watches on one prefix, each wider than the one before: one level
/// without metadata changes, recursive without them, recursive with them.
/// One frame carries a direct child and a nested key. Each wider watch must
/// deliver everything the narrower one does.
async fn drive_watch_option_superset(scenario: &Scenario) -> ScenarioReport {
    let (hub, layer) = watched_bucket().await;
    let options = |recursive: bool, include_metadata_changes: bool| WatchDirectoryOptions {
        recursive,
        include_metadata_changes,
        ..WatchDirectoryOptions::default()
    };
    let (watches, conn) = match open_watches(
        &hub,
        &layer,
        &[
            ("narrow", "d/", options(false, false)),
            ("recursive", "d/", options(true, false)),
            ("full", "d/", options(true, true)),
        ],
    )
    .await
    {
        Ok(opened) => opened,
        Err(reason) => return fail(scenario, reason),
    };

    conn.changes("c1", &[added("d/direct.txt"), added("d/nested/deep.txt")]);
    conn.changes("c2", &[added("d/~end")]);

    let direct = "hf://buckets/acme/demo/d/direct.txt".to_string();
    let nested = "hf://buckets/acme/demo/d/nested/deep.txt".to_string();
    let mut collected = Vec::new();
    for watch in watches {
        match collect_until(watch, "d/~end").await {
            Ok(addresses) => collected.push(addresses),
            Err(reason) => return fail(scenario, reason),
        }
    }
    let expected = [
        vec![direct.clone()],
        vec![direct.clone(), nested.clone()],
        vec![direct, nested],
    ];
    if collected != expected {
        return fail(
            scenario,
            format!("narrow, recursive, full delivered {collected:?}, expected {expected:?}"),
        );
    }
    for pair in collected.windows(2) {
        if !pair[0].iter().all(|address| pair[1].contains(address)) {
            return fail(
                scenario,
                format!("{:?} is not a superset of {:?}", pair[1], pair[0]),
            );
        }
    }
    if let Err(reason) = one_stream(&hub) {
        return fail(scenario, reason);
    }
    pass(scenario)
}

/// Three watches on one connection: `d/a/` and `d/b/`, which are disjoint,
/// and the root, which overlaps both; all recursive. One frame carries a
/// change under each of the two prefixes. Each watch must receive every
/// change under its own prefix and none may be lost, which holds only when
/// the three share one stream.
async fn drive_watch_cross_prefix_no_split(scenario: &Scenario) -> ScenarioReport {
    let (hub, layer) = watched_bucket().await;
    let recursive = WatchDirectoryOptions {
        recursive: true,
        ..WatchDirectoryOptions::default()
    };
    let (watches, conn) = match open_watches(
        &hub,
        &layer,
        &[
            ("W1", "d/a/", recursive.clone()),
            ("W2", "d/b/", recursive.clone()),
            ("W3", "", recursive),
        ],
    )
    .await
    {
        Ok(opened) => opened,
        Err(reason) => return fail(scenario, reason),
    };

    conn.changes("c1", &[added("d/a/x.txt"), added("d/b/y.txt")]);
    // One sentinel under each watched prefix; the root's is last, so the
    // root watch has seen the other two before its own.
    conn.changes("c2", &[added("d/a/~end"), added("d/b/~end"), added("~end")]);

    let a = "hf://buckets/acme/demo/d/a/x.txt".to_string();
    let b = "hf://buckets/acme/demo/d/b/y.txt".to_string();
    let mut collected = Vec::new();
    for (watch, end) in watches.into_iter().zip(["d/a/~end", "d/b/~end", "~end"]) {
        match collect_until(watch, end).await {
            Ok(addresses) => collected.push(addresses),
            Err(reason) => return fail(scenario, reason),
        }
    }
    let expected = [vec![a.clone()], vec![b.clone()], vec![a, b]];
    if collected != expected {
        return fail(
            scenario,
            format!("W1, W2, W3 delivered {collected:?}, expected {expected:?}"),
        );
    }
    if let Err(reason) = one_stream(&hub) {
        return fail(scenario, reason);
    }
    pass(scenario)
}

// === Driven scenarios: refusals ===

/// Shared driver for every scenario whose contract is a typed `Unsupported`
/// refusal: invoke the slot on a live connection of `shape` and require the
/// refusal to surface before any wire traffic.
async fn drive_unsupported_refusal(
    scenario: &Scenario,
    shape: Shape,
    method: &str,
) -> ScenarioReport {
    let (hub, layer) = scripted(shape, Vec::new()).await;
    match invoke_slot(&layer, shape, method).await {
        Err(err) if err.code() == ErrorCode::Unsupported => {
            if hub.hub_hits() + hub.store_hits() != 0 {
                return fail(
                    scenario,
                    format!(
                        "refused {method} must not reach the wire: {:?}",
                        wire(&hub.hub_captures())
                    ),
                );
            }
            pass(scenario)
        }
        Err(err) => fail(
            scenario,
            format!(
                "expected Unsupported on {method}, got {:?}: {err}",
                err.code()
            ),
        ),
        Ok(()) => fail(scenario, format!("{method} unexpectedly succeeded")),
    }
}

/// Invoke one optional vtable slot with a minimal well-formed request under
/// `shape`'s root, discarding any success value.
async fn invoke_slot(layer: &LayerHandle, shape: Shape, method: &str) -> Result<()> {
    let address = shape.object_address("gated.txt");
    let directory = shape.object_address("gated-dir/");
    match method {
        "write" => layer
            .write(
                Request::new(WriteRequest {
                    address,
                    body: Body::Bytes(Vec::new()),
                    options: WriteOptions::default(),
                }),
                None,
            )
            .await
            .map(|_| ()),
        "write_redirect" => layer
            .write_redirect(
                Request::new(WriteRequest {
                    address,
                    body: Body::Bytes(Vec::new()),
                    options: WriteOptions::default(),
                }),
                None,
            )
            .await
            .map(|_| ()),
        "delete" => {
            layer
                .delete(
                    Request::new(DeleteRequest {
                        address,
                        options: DeleteOptions::default(),
                    }),
                    None,
                )
                .await
        }
        "update_metadata" => layer
            .update_metadata(
                Request::new(UpdateMetadataRequest {
                    address,
                    options: UpdateMetadataOptions::default(),
                }),
                None,
            )
            .await
            .map(|_| ()),
        "check_access" => layer
            .check_access(
                Request::new(CheckAccessRequest {
                    address,
                    operations: AccessOps {
                        read: true,
                        ..AccessOps::default()
                    },
                }),
                None,
            )
            .await
            .map(|_| ()),
        "create_directory" => layer
            .create_directory(
                Request::new(CreateDirectoryRequest {
                    address: directory,
                    options: CreateDirectoryOptions::default(),
                }),
                None,
            )
            .await
            .map(|_| ()),
        "delete_directory" => {
            layer
                .delete_directory(
                    Request::new(DeleteDirectoryRequest {
                        address: directory,
                        options: DeleteDirectoryOptions,
                    }),
                    None,
                )
                .await
        }
        "watch_directory" => layer
            .watch_directory(
                Request::new(WatchDirectoryRequest {
                    prefix: directory,
                    options: WatchDirectoryOptions::default(),
                }),
                None,
            )
            .await
            .map(|_| ()),
        "list_versions" => {
            let stream = layer
                .list_versions(
                    Request::new(ListVersionsRequest {
                        address,
                        options: ListVersionsOptions::default(),
                    }),
                    None,
                )
                .await?;
            // Drained like `layer_list`, so a refusal at open and a refusal
            // on the first entry surface the same way.
            ovstorage_plugin::collect_complete_list_stream(stream, usize::MAX)
                .await
                .map(|_| ())
        }
        other => panic!("no slot invoker wired for `{other}`"),
    }
}

/// The capability set the layer installs on `shape`'s root, read back through
/// `root_info_for` on a connection against a fresh mock Hub: the same set
/// every driver observes, read without a request.
async fn advertised_capabilities(shape: Shape) -> Capabilities {
    let (hub, layer) = scripted(shape, Vec::new()).await;
    let capabilities = layer
        .root_info_for(&shape.object_address(""), &Extensions::default(), None)
        .await
        .unwrap()
        .capabilities;
    assert_eq!(
        hub.hub_hits(),
        0,
        "reading the advertised set must not reach the wire"
    );
    capabilities
}

#[path = "../../../ovstorage-core/ovstorage/tests/support/identity_stack.rs"]
mod identity_stack;

#[path = "support/identity.rs"]
mod identity;

// === Registry sweep ===

/// Drive `scenario` on `shape`; `None` when no driver is wired for the
/// pair. The read drivers answer the anonymous repository whatever the
/// shape says, since only that shape lists them.
async fn drive(
    scenario: &Scenario,
    shape: Shape,
    gate_slot: Option<&'static str>,
) -> Option<ScenarioReport> {
    Some(match (scenario.name, shape) {
        ("stat-basic-objectinfo", _) => drive_stat_basic_objectinfo(scenario).await,
        ("stat-not-found", _) => drive_stat_not_found(scenario).await,
        ("pinned-read" | "byte-cache-outcome" | "strong-etag-content", _) => {
            let entry = identity::drive(scenario, shape).await;
            let partial = shape == Shape::TokenedRepo
                && scenario.name == "strong-etag-content"
                && matches!(entry.outcome, ScenarioOutcome::Skipped { .. });
            if !entry.is_pass() && !partial {
                return Some(fail(
                    scenario,
                    format!("{}: {:?}", shape.describe(), entry.outcome),
                ));
            }
            entry
        }
        ("read-if-match-stale", _) => drive_read_if_match_stale(scenario).await,
        ("read-streamed-empty", _) => drive_read_streamed_empty(scenario).await,
        ("list-one-level-vs-recursive", _) => drive_list_one_level_vs_recursive(scenario).await,
        ("list-stream-parity-and-cancel", _) => drive_list_stream_parity_and_cancel(scenario).await,
        ("write-done-inline", Shape::TokenedRepo) => drive_write_done_inline(scenario).await,
        ("write-done-inline", Shape::TokenedBucket) => {
            drive_bucket_write_done_inline(scenario).await
        }
        ("write-creates-missing-ancestors", Shape::TokenedRepo) => {
            drive_write_creates_missing_ancestors(scenario).await
        }
        ("write-creates-missing-ancestors", Shape::TokenedBucket) => {
            drive_bucket_write_creates_missing_ancestors(scenario).await
        }
        ("write-no-overwrite-existing", Shape::TokenedRepo) => {
            drive_write_no_overwrite_existing(scenario).await
        }
        ("write-if-match-stale", Shape::TokenedRepo) => drive_write_if_match_stale(scenario).await,
        ("delete-existing-object", Shape::TokenedRepo) => {
            drive_delete_existing_object(scenario).await
        }
        ("delete-existing-object", Shape::TokenedBucket) => {
            drive_bucket_delete_existing_object(scenario).await
        }
        ("delete-missing-is-ok", Shape::TokenedRepo) => drive_delete_missing_is_ok(scenario).await,
        ("delete-missing-is-ok", Shape::TokenedBucket) => {
            drive_bucket_delete_missing_is_ok(scenario).await
        }
        ("copy-to-self-preserves-content", Shape::TokenedRepo) => {
            drive_repo_copy_to_self(scenario).await
        }
        ("copy-to-self-preserves-content", Shape::TokenedBucket) => {
            drive_bucket_copy_to_self(scenario).await
        }
        ("rename-no-overwrite-existing", Shape::TokenedRepo) => {
            drive_rename_no_overwrite_existing(scenario).await
        }
        ("delete-on-directory-type-mismatch", _) => {
            drive_delete_on_directory_type_mismatch(scenario).await
        }
        ("read-on-directory-type-mismatch", _) => {
            drive_read_on_directory_type_mismatch(scenario).await
        }
        ("list-on-file-type-mismatch", _) => drive_list_on_file_type_mismatch(scenario).await,
        ("watch-directory-option-superset", Shape::TokenedBucket) => {
            drive_watch_option_superset(scenario).await
        }
        ("watch-concurrent-cross-prefix-no-split", Shape::TokenedBucket) => {
            drive_watch_cross_prefix_no_split(scenario).await
        }
        // The anonymous connection refuses every mutation itself; `write` is the probed one.
        ("readonly-connection-rejects-mutations", _) => {
            drive_unsupported_refusal(scenario, shape, "write").await
        }
        // The stable gate id: the anonymous shape's own `delete` refusal is observed.
        ("compat-gates-v1-capability", _) => {
            drive_unsupported_refusal(scenario, shape, "delete").await
        }
        // A capability gate: the driving shape lacks the bit, so its self-gate refusal is real.
        _ => drive_unsupported_refusal(scenario, shape, gate_slot?).await,
    })
}

/// One report entry for a scenario driven on several shapes: a failure on
/// any shape fails it, naming the shape; otherwise one pass is a pass; a
/// scenario every shape skipped is skipped with every reason.
fn combined(scenario: &Scenario, outcomes: &[(Shape, ScenarioReport)]) -> ScenarioReport {
    for (shape, outcome) in outcomes {
        if let ScenarioOutcome::Failed { reason } = &outcome.outcome {
            return fail(scenario, format!("{}: {reason}", shape.describe()));
        }
    }
    if outcomes.iter().any(|(_, outcome)| outcome.is_pass())
        && !(scenario.name == "strong-etag-content" && outcomes.iter().any(|(_, o)| !o.is_pass()))
    {
        return pass(scenario);
    }
    let reasons: Vec<&str> = outcomes
        .iter()
        .filter_map(|(_, outcome)| match &outcome.outcome {
            ScenarioOutcome::Skipped { reason } => Some(reason.as_str()),
            _ => None,
        })
        .collect();
    ScenarioReport::skipped(scenario, reasons.join("; "))
}

#[tokio::test]
async fn conformance_scenarios_cover_the_registry() {
    let registry = ScenarioRegistry::with_defaults();
    let mut report = ConformanceReport::new();
    let mut driven_on_repo: Vec<&'static str> = Vec::new();
    let mut driven_on_bucket: Vec<&'static str> = Vec::new();
    let mut skipped_on_bucket: Vec<(&'static str, String)> = Vec::new();
    // Each scenario is gated by the set the root of the shape that drives it advertises.
    let repo_advertised = advertised_capabilities(Shape::AnonymousRepo).await;
    let bucket_advertised = advertised_capabilities(Shape::AnonymousBucket).await;
    let tokened_advertised = advertised_capabilities(Shape::TokenedRepo).await;
    let tokened_bucket_advertised = advertised_capabilities(Shape::TokenedBucket).await;
    let runner = ScenarioRunner::for_roots(
        &registry,
        &[
            repo_advertised.clone(),
            bucket_advertised.clone(),
            tokened_advertised.clone(),
            tokened_bucket_advertised.clone(),
        ],
    );
    // The premise of the shape split: the list-versions gate can only be
    // observed on a root that does not advertise version listing.
    assert!(
        repo_advertised.supports_version_listing,
        "a repository root advertises version listing"
    );
    assert!(
        !bucket_advertised.supports_version_listing,
        "a bucket root does not advertise version listing"
    );
    // The tokened shapes' premise: write bits there alone, guarded writes on the repository alone.
    assert!(
        tokened_advertised.supports_write
            && tokened_advertised.supports_delete
            && tokened_advertised.supports_no_overwrite_write,
        "a tokened repository root advertises the write set"
    );
    // The etag guards' premise: the stale-etag write and the guarded leg of
    // the missing-target delete are driven where the root advertises them.
    assert!(
        tokened_advertised.supports_if_match_write && tokened_advertised.supports_if_match_delete,
        "a tokened repository root advertises both etag guards"
    );
    assert!(
        tokened_bucket_advertised.supports_write
            && tokened_bucket_advertised.supports_delete
            && tokened_bucket_advertised.writes_are_atomic,
        "a tokened bucket root advertises the batch write set"
    );
    assert!(
        !tokened_bucket_advertised.supports_no_overwrite_write
            && !tokened_bucket_advertised.supports_if_match_write
            && !tokened_bucket_advertised.supports_if_match_delete,
        "a tokened bucket root advertises no precondition"
    );
    // The copy scenario's premise: the registry gates it on `supports_copy`,
    // which the tokened roots advertise and the anonymous ones do not.
    assert!(
        tokened_bucket_advertised.supports_copy
            && tokened_bucket_advertised.supports_server_side_copy,
        "a tokened bucket root advertises copy, and performs it server-side"
    );
    assert!(
        tokened_advertised.supports_copy
            && tokened_advertised.supports_rename
            && tokened_advertised.supports_server_side_rename
            && tokened_advertised.supports_atomic_rename
            && !tokened_advertised.supports_server_side_copy,
        "a tokened repository root advertises copy, not as server-side, and a rename that is \
         one atomic commit"
    );
    assert!(
        !repo_advertised.supports_copy
            && !repo_advertised.supports_rename
            && !bucket_advertised.supports_copy
            && !bucket_advertised.supports_rename,
        "the anonymous roots advertise neither copy nor rename"
    );
    assert!(
        !repo_advertised.supports_write
            && !repo_advertised.supports_delete
            && !bucket_advertised.supports_write
            && !bucket_advertised.supports_delete,
        "the anonymous roots advertise no mutation"
    );
    assert!(
        !tokened_advertised.supports_delete_directory
            && !tokened_bucket_advertised.supports_delete_directory,
        "no root advertises directory deletion"
    );
    assert!(
        tokened_advertised.supports_write_stream && tokened_bucket_advertised.supports_write_stream,
        "a tokened repository on a branch and a tokened bucket both advertise streamed writes"
    );
    assert!(
        !repo_advertised.supports_write_stream && !bucket_advertised.supports_write_stream,
        "an anonymous root advertises none"
    );
    // The watch scenarios' premise: a tokened bucket root advertises the
    // watch, and no other shape does, so the watch gate is observed on the
    // anonymous repository and the two watch scenarios on the tokened bucket.
    assert!(
        tokened_bucket_advertised.supports_watch_directory,
        "a tokened bucket root advertises watch_directory"
    );
    assert!(
        !bucket_advertised.supports_watch_directory
            && !repo_advertised.supports_watch_directory
            && !tokened_advertised.supports_watch_directory,
        "an anonymous bucket root and a repository root do not advertise watch_directory"
    );
    let advertised_for = |shape: Shape| match shape {
        Shape::AnonymousRepo => &repo_advertised,
        Shape::AnonymousBucket => &bucket_advertised,
        Shape::TokenedRepo => &tokened_advertised,
        Shape::TokenedBucket => &tokened_bucket_advertised,
    };

    for scenario in registry.iter() {
        let gate_slot = CAPABILITY_GATE_SCENARIOS
            .iter()
            .find(|(name, _)| *name == scenario.name)
            .map(|&(_, slot)| slot);
        let mut outcomes: Vec<(Shape, ScenarioReport)> = Vec::new();
        for &shape in Shape::driving(scenario.name) {
            // Applicability first: a scenario the shape's set does not meet skips, naming the bit.
            let outcome = if let Some(missing) = unmet_requirement(scenario, advertised_for(shape))
            {
                let reason = format!("{} does not advertise `{missing}`", shape.describe());
                if shape == Shape::TokenedBucket {
                    skipped_on_bucket.push((scenario.name, reason.clone()));
                }
                runner.skip(scenario.name, reason)
            } else if scenario.name == "metadata-unsupported-not-called" {
                runner.skip(
                    scenario.name,
                    "recorder-based negative assertion; expected_calls verification is \
                     test-backend-only",
                )
            } else {
                match drive(scenario, shape, gate_slot).await {
                    Some(outcome) => {
                        match shape {
                            Shape::TokenedRepo => driven_on_repo.push(scenario.name),
                            Shape::TokenedBucket => driven_on_bucket.push(scenario.name),
                            Shape::AnonymousRepo | Shape::AnonymousBucket => {}
                        }
                        outcome
                    }
                    None => runner.skip(
                        scenario.name,
                        "no provider driver wired; extend tests/conformance_scenarios.rs",
                    ),
                }
            };
            eprintln!(
                "  {:<40} on {:<36} {:?}",
                scenario.name,
                shape.describe(),
                outcome.outcome
            );
            outcomes.push((shape, outcome));
        }
        report.push(combined(scenario, &outcomes));
    }

    eprintln!("{}", report.render_human());
    assert_eq!(
        report.entries.len(),
        registry.len(),
        "every registry scenario must be reported"
    );
    assert!(
        report.ok(),
        "conformance failures:\n{}",
        report.render_human()
    );
    assert_eq!(report.failed(), 0);
    // Inapplicable scenarios must be visible skips, never silent omissions.
    assert_eq!(report.passed() + report.skipped(), registry.len());
    assert!(
        report.render_human().contains("  SKIP  "),
        "skips must be visible in the rendered report"
    );

    ScenarioOutcomeMap::from_report(&report).assert_pinned(
        &registry,
        &[
                ("capability-gate-check-access-unsupported", OutcomePin::Pass),
                ("capability-gate-create-directory-unsupported", OutcomePin::Pass),
                ("capability-gate-delete-directory-unsupported", OutcomePin::Pass),
                ("capability-gate-delete-unsupported", OutcomePin::Pass),
                ("capability-gate-list-versions-unsupported", OutcomePin::Pass),
                ("capability-gate-update-metadata-unsupported", OutcomePin::Pass),
                ("capability-gate-watch-directory-unsupported", OutcomePin::Pass),
                ("capability-gate-write-redirect-unsupported", OutcomePin::Pass),
                ("compat-gates-v1-capability", OutcomePin::Pass),
                ("copy-to-self-preserves-content", OutcomePin::Pass),
                ("delete-directory-on-file-type-mismatch", OutcomePin::Skip("a tokened repository connection does not advertise `supports_delete_directory`")),
                ("delete-existing-object", OutcomePin::Pass),
                ("delete-missing-is-ok", OutcomePin::Pass),
                ("delete-on-directory-type-mismatch", OutcomePin::Pass),
                ("list-entry-fields-match-listing", OutcomePin::Skip("an anonymous repository connection does not advertise `wants_list_backed_stat`")),
                ("list-on-file-type-mismatch", OutcomePin::Pass),
                ("list-one-level-vs-recursive", OutcomePin::Pass),
                ("list-stream-parity-and-cancel", OutcomePin::Pass),
                ("materialize-unsupported-without-cache", OutcomePin::Skip("no provider driver wired; extend tests/conformance_scenarios.rs")),
                ("metadata-unsupported-not-called", OutcomePin::Skip("recorder-based negative assertion; expected_calls verification is test-backend-only")),
                ("protocol-slots-pass-through", OutcomePin::Skip("an anonymous repository connection does not advertise `supports_write_redirect`")),
                ("read-if-match-stale", OutcomePin::Pass),
                ("read-on-directory-type-mismatch", OutcomePin::Pass),
                ("read-streamed-empty", OutcomePin::Pass),
                ("readonly-connection-rejects-mutations", OutcomePin::Pass),
                ("rename-no-overwrite-existing", OutcomePin::Pass),
                ("retry-never-replays-continue-write", OutcomePin::Skip("an anonymous repository connection does not advertise `supports_write_redirect`")),
                ("byte-cache-outcome", OutcomePin::Pass),
            ("pinned-read", OutcomePin::Pass),
            ("strong-etag-content", OutcomePin::Skip("copy unsupported for fixture object")),
            ("stat-basic-objectinfo", OutcomePin::Pass),
                ("stat-not-found", OutcomePin::Pass),
                ("watch-concurrent-cross-prefix-no-split", OutcomePin::Pass),
                ("watch-directory-option-superset", OutcomePin::Pass),
                ("write-creates-missing-ancestors", OutcomePin::Pass),
                ("write-done-inline", OutcomePin::Pass),
                ("write-if-match-stale", OutcomePin::Pass),
                ("write-no-overwrite-existing", OutcomePin::Pass),
                ("write-redirect-commits-on-done", OutcomePin::Skip("an anonymous repository connection does not advertise `supports_write_redirect`")),
                ("write-redirect-nothing-observable-mid-flight", OutcomePin::Skip("an anonymous repository connection does not advertise `supports_write_redirect`")),

        ],
    );
    // Eleven drive on the tokened repository: the self-copy, the guarded
    // rename, the write and delete families and the three type-mismatch
    // probes. A scenario two shapes drive is reported as passed when either
    // passes, so this list is what holds the repository's own leg of the
    // self-copy, which the bucket drives too.
    driven_on_repo.sort_unstable();
    assert_eq!(
        driven_on_repo,
        vec![
            "byte-cache-outcome",
            "copy-to-self-preserves-content",
            "delete-existing-object",
            "delete-missing-is-ok",
            "delete-on-directory-type-mismatch",
            "list-on-file-type-mismatch",
            "pinned-read",
            "read-on-directory-type-mismatch",
            "rename-no-overwrite-existing",
            "strong-etag-content",
            "write-creates-missing-ancestors",
            "write-done-inline",
            "write-if-match-stale",
            "write-no-overwrite-existing",
        ],
        "the set driven on the tokened repository changed; update the pin deliberately"
    );
    // Seven drive on the tokened bucket: the self-copy, four of the write
    // family, the missing-target delete on its unguarded leg, and the two
    // watch scenarios; the two guarded writes and the guarded rename skip.
    driven_on_bucket.sort_unstable();
    assert_eq!(
        driven_on_bucket,
        vec![
            "byte-cache-outcome",
            "copy-to-self-preserves-content",
            "delete-existing-object",
            "delete-missing-is-ok",
            "pinned-read",
            "strong-etag-content",
            "watch-concurrent-cross-prefix-no-split",
            "watch-directory-option-superset",
            "write-creates-missing-ancestors",
            "write-done-inline",
        ],
        "the set driven on the tokened bucket changed; update the pin deliberately"
    );
    assert_eq!(
        skipped_on_bucket,
        vec![
            (
                "rename-no-overwrite-existing",
                "a tokened bucket connection does not advertise `supports_no_overwrite_write`"
                    .to_string()
            ),
            (
                "write-if-match-stale",
                "a tokened bucket connection does not advertise `supports_if_match_write`"
                    .to_string()
            ),
            (
                "write-no-overwrite-existing",
                "a tokened bucket connection does not advertise `supports_no_overwrite_write`"
                    .to_string()
            ),
        ],
        "the bucket skips exactly the three guarded operations, each with the gate's reason"
    );
}

/// The other half of `connected_layer`'s hit-counting contract: a connection
/// that carries a token reaches the wire exactly once at add time — one
/// whoami verify carrying the bearer.
#[tokio::test]
async fn a_tokened_add_probes_whoami_exactly_once() {
    let server =
        ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", r#"{"name":"tester"}"#));
    let layer = empty_layer().await;
    let mut config = HashMap::new();
    config.insert(
        "repo_id".to_string(),
        ConfigValue::String("acme/demo".into()),
    );
    config.insert(
        "endpoint".to_string(),
        ConfigValue::String(server.endpoint().into()),
    );
    let mut credentials = SecretBundle::default();
    credentials.fields.insert(
        "token".to_string(),
        ovstorage_plugin::SecretValue::Bytes(ovstorage_plugin::SecretBytes(
            b"hf_test-token".to_vec(),
        )),
    );

    let connection = layer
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

    assert!(
        matches!(
            connection.auth_state,
            ConnectionAuthState::Authenticated { .. }
        ),
        "a verified token must report Authenticated, got {:?}",
        connection.auth_state
    );
    assert_eq!(
        server.hits(),
        1,
        "a tokened add spends exactly one whoami verify: {:?}",
        server.requests()
    );
    let raw = server.requests();
    assert!(
        raw[0].starts_with("GET /api/whoami-v2"),
        "the verify must be a whoami GET: {}",
        raw[0]
    );
    assert!(
        request_has_header(&raw[0], "authorization", "Bearer hf_test-token"),
        "the verify must carry the bearer: {}",
        raw[0]
    );
}

/// Open the listing stream through `layer` and drain it, so a refusal at open
/// and a refusal on the first entry surface the same way.
async fn layer_list(
    layer: &LayerHandle,
    prefix: ovstorage_plugin::Url,
    options: ListOptions,
) -> ovstorage_plugin::Result<Vec<ovstorage_plugin::ObjectInfo>> {
    let stream = layer
        .list_stream(Request::new(ListRequest { prefix, options }), None)
        .await?;
    ovstorage_plugin::collect_complete_list_stream(stream, usize::MAX).await
}
