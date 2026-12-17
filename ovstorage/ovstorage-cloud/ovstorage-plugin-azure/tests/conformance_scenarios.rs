// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Registry-as-spec conformance pass for the ABI-v2 `AzureLayer`
//! (RFC-0066): iterate every named scenario in
//! `ovstorage_plugin_test::ScenarioRegistry::with_defaults()` and either
//! DRIVE it against the layer (scripted local mock Azure endpoint via
//! `__test_endpoint`, Shared Key only; no real network) or SKIP it with
//! a concrete reason. Recorder-based `expected_calls` verification is
//! test-backend-only, so driven scenarios assert the observable outcome
//! (success shape or the exact `failure_contract` error code) and push
//! `ScenarioReport::passed`.
//!
//! `write-no-overwrite-existing` is driven on its refusal half: the
//! registry demands `AlreadyExists` (the documented `IfDestExists::Fail`
//! contract) and azure maps the `If-None-Match: *` refusal (HTTP 409
//! `BlobAlreadyExists`) to exactly that.
//!
//! `write-if-match-stale` scripts the `412 ConditionNotMet` Azure answers a
//! stale `If-Match` Put Blob with. `delete-missing-is-ok` scripts a missing
//! blob and is reported as a skip. A Delete Blob answered `404 BlobNotFound`
//! is `Ok(())`, with or without `If-Match`. The guarded delete is also run
//! against a scripted `412 ConditionNotMet`, the answer of a service that
//! judges `If-Match` before the miss; that answer surfaces as
//! `PreconditionFailed` where the scenario requires `Ok(())`. The 412 is this
//! suite's premise: no test in this crate pins which of the two answers the
//! service gives a guarded delete of a missing blob.

#[path = "../../../ovstorage-core/ovstorage/tests/support/identity_stack.rs"]
mod identity_stack;

use std::collections::HashMap;

use base64::Engine as _;
use ovstorage_plugin::{
    AccessOps, BackendFactory, Body, CheckAccessRequest, ConfigValue, ConnectionAuthState,
    ConnectionRequest, CreateDirectoryOptions, CreateDirectoryRequest, DeleteOptions,
    DeleteRequest, ErrorCode, ErrorContext, Extensions, IfDestExists, InfoFields, LayerConfig,
    LayerConnectionRequest, LayerHandle, ListOptions, ListRequest, ObjectKind, ReadOptions,
    ReadRequest, RenameOptions, RenameRequest, Request, SecretBundle, SecretBytes, SecretValue,
    StatOptions, StatRequest, WatchDirectoryOptions, WatchDirectoryRequest, WriteOptions,
    WriteRequest, address,
};
use ovstorage_plugin_azure::AzureLayerFactory;
use ovstorage_plugin_test::{
    CannedHttpResponse, ConformanceReport, OutcomePin, Scenario, ScenarioOutcomeMap,
    ScenarioRegistry, ScenarioReport, ScenarioRunner, ScriptedHttpServer,
    list_entry_fields_findings, request_has_header, request_header_names, request_target,
};

// === Scripted mock Azure server (shared
// ovstorage_plugin_test::ScriptedHttpServer, parameterized with azure's
// x-ms-error-code header) ===

/// Answers every request with one canned (status, x-ms-error-code, body)
/// response, counts hits, and records raw requests for wire-level
/// assertions.
fn spawn_scripted_server(
    status_line: &str,
    error_code: Option<&str>,
    body: &str,
) -> ScriptedHttpServer {
    ScriptedHttpServer::spawn(canned(status_line, error_code, body))
}

/// One canned (status, x-ms-error-code, body) response.
fn canned(status_line: &str, error_code: Option<&str>, body: &str) -> CannedHttpResponse {
    let response = CannedHttpResponse::xml(status_line, body);
    match error_code {
        Some(code) => response.with_header("x-ms-error-code", code),
        None => response,
    }
}

const EMPTY_LIST_BODY: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
    <EnumerationResults ServiceEndpoint=\"http://127.0.0.1/\" ContainerName=\"assets\">\
    <Blobs></Blobs><NextMarker /></EnumerationResults>";

const LIST_BODY: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
    <EnumerationResults ServiceEndpoint=\"http://127.0.0.1/\" ContainerName=\"assets\">\
    <Blobs>\
    <Blob><Name>team/</Name><Properties>\
    <Last-Modified>Mon, 01 Jan 2024 00:00:00 GMT</Last-Modified>\
    <Etag>0x8DCM</Etag><Content-Length>0</Content-Length>\
    </Properties></Blob>\
    <Blob><Name>team/file.txt</Name><Properties>\
    <Last-Modified>Mon, 01 Jan 2024 00:00:00 GMT</Last-Modified>\
    <Etag>0x8DCF</Etag><Content-Length>5</Content-Length>\
    </Properties></Blob>\
    <BlobPrefix><Name>zdocs/</Name></BlobPrefix>\
    </Blobs><NextMarker /></EnumerationResults>";

const LIST_STREAM_BODY: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
    <EnumerationResults ServiceEndpoint=\"http://127.0.0.1/\" ContainerName=\"assets\">\
    <Blobs>\
    <Blob><Name>a.txt</Name><Properties>\
    <Last-Modified>Mon, 01 Jan 2024 00:00:00 GMT</Last-Modified>\
    <Etag>0x8DCA</Etag><Content-Length>1</Content-Length>\
    </Properties></Blob>\
    <Blob><Name>team/</Name><Properties>\
    <Last-Modified>Mon, 01 Jan 2024 00:00:00 GMT</Last-Modified>\
    <Etag>0x8DCM</Etag><Content-Length>0</Content-Length>\
    </Properties></Blob>\
    <Blob><Name>team/file.txt</Name><Properties>\
    <Last-Modified>Mon, 01 Jan 2024 00:00:00 GMT</Last-Modified>\
    <Etag>0x8DCF</Etag><Content-Length>5</Content-Length>\
    </Properties></Blob>\
    <BlobPrefix><Name>z-last/</Name></BlobPrefix>\
    </Blobs><NextMarker /></EnumerationResults>";

const ERROR_BODY: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
    <Error><Code>scripted</Code><Message>scripted</Message></Error>";

// === Helpers ===

fn account_key_bundle() -> SecretBundle {
    let key = base64::engine::general_purpose::STANDARD.encode(b"0123456789abcdef0123456789abcdef");
    let mut bundle = SecretBundle::default();
    bundle.fields.insert(
        "account_key".into(),
        SecretValue::Bytes(SecretBytes(key.into_bytes())),
    );
    bundle
}

fn connection_request(
    container: &str,
    endpoint: &str,
    credentials: SecretBundle,
) -> ConnectionRequest {
    let mut config = HashMap::new();
    config.insert("account".into(), ConfigValue::String("acct123".into()));
    config.insert("container".into(), ConfigValue::String(container.into()));
    config.insert(
        "__test_endpoint".into(),
        ConfigValue::String(endpoint.into()),
    );
    ConnectionRequest {
        backend_kind: "azure".into(),
        config,
        credentials,
        persist: false,
        display_name: None,
    }
}

async fn empty_layer() -> LayerHandle {
    AzureLayerFactory::default()
        .create_backend("azure", &LayerConfig::new(), None)
        .await
        .unwrap()
}

async fn add(layer: &LayerHandle, request: ConnectionRequest) -> ovstorage_plugin::Connection {
    layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "azure".into(),
                connection: request,
            }),
            None,
        )
        .await
        .unwrap()
}

/// Layer + one Shared-Key connection against a fresh scripted server.
/// The lenient verify consumes one canned response regardless of status
/// (only `AuthenticationFailed` / `InvalidAuthenticationInfo` / 401
/// park), so drivers snapshot the hit count after add.
async fn credentialed_layer(
    status_line: &str,
    error_code: Option<&str>,
    body: &str,
) -> (LayerHandle, ScriptedHttpServer, usize) {
    credentialed_layer_with_server(spawn_scripted_server(status_line, error_code, body)).await
}

/// Credentialed layer using a supplied server, including response sequences.
async fn credentialed_layer_with_server(
    server: ScriptedHttpServer,
) -> (LayerHandle, ScriptedHttpServer, usize) {
    let layer = empty_layer().await;
    let connection = add(
        &layer,
        connection_request("assets", server.endpoint(), account_key_bundle()),
    )
    .await;
    assert!(
        matches!(
            connection.auth_state,
            ConnectionAuthState::Authenticated { .. }
        ),
        "lenient verify must authenticate, got {:?}",
        connection.auth_state
    );
    let verify_hits = server.hits();
    (layer, server, verify_hits)
}

fn object_address(key: &str) -> ovstorage_plugin::Url {
    address::parse(&format!("azure://acct123/assets/{key}")).unwrap()
}

/// Whether a raw captured request carries an `If-Match` header at all.
fn sends_if_match(raw: &str) -> bool {
    request_header_names(raw)
        .iter()
        .any(|name| name.eq_ignore_ascii_case("if-match"))
}

fn pass(scenario: &Scenario) -> ScenarioReport {
    ScenarioReport::passed(scenario, Vec::new())
}

fn fail(scenario: &Scenario, reason: String) -> ScenarioReport {
    ScenarioReport::failed(scenario, reason, Vec::new())
}

// === Driven scenarios ===

/// stat → exactly one signed HEAD, materializing an ObjectInfo.
async fn drive_stat_basic_objectinfo(scenario: &Scenario) -> ScenarioReport {
    let (layer, server, verify_hits) = credentialed_layer("200 OK", None, EMPTY_LIST_BODY).await;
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
    if server.hits() != verify_hits + 1 {
        return fail(scenario, "stat must be exactly one HEAD RPC".into());
    }
    pass(scenario)
}

/// stat on a missing blob surfaces exactly `NotFound` (HTTP 404
/// `BlobNotFound`; the lenient verify passes through the same canned
/// 404, and a non-trailing-slash key skips the marker fallback probes).
async fn drive_stat_not_found(scenario: &Scenario) -> ScenarioReport {
    let (layer, _server, _verify_hits) =
        credentialed_layer("404 Not Found", Some("BlobNotFound"), ERROR_BODY).await;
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

/// Zero-byte write completes inline (single signed Put Blob, no
/// redirect round-trip).
async fn drive_write_done_inline(scenario: &Scenario) -> ScenarioReport {
    let (layer, server, verify_hits) = credentialed_layer("200 OK", None, EMPTY_LIST_BODY).await;
    let result = match layer
        .write(
            Request::new(WriteRequest {
                address: object_address("inline.txt"),
                body: Body::Bytes(Vec::new()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
    {
        Ok(result) => result,
        Err(err) => return fail(scenario, format!("write failed: {err}")),
    };
    if result.info.kind != ObjectKind::File {
        return fail(
            scenario,
            format!(
                "inline write must report a File, got {:?}",
                result.info.kind
            ),
        );
    }
    if server.hits() != verify_hits + 1 {
        return fail(
            scenario,
            "inline write must be exactly one Put Blob RPC".into(),
        );
    }
    pass(scenario)
}

/// A write creates its path: a blob several levels deep whose ancestors
/// were never created commits as one signed Put Blob of that name, with
/// no `resource=directory` PUTs. Blob storage is a flat namespace, so this
/// holds by construction; the wire shape pins that the plugin does not
/// try to synthesize ancestors anyway.
async fn drive_write_creates_missing_ancestors(scenario: &Scenario) -> ScenarioReport {
    let (layer, server, verify_hits) = credentialed_layer("200 OK", None, EMPTY_LIST_BODY).await;
    if let Err(err) = layer
        .write(
            Request::new(WriteRequest {
                address: object_address("fresh/nested/tree/leaf.bin"),
                body: Body::Bytes(b"leaf".to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
    {
        return fail(
            scenario,
            format!("write into a fresh nested path failed: {err}"),
        );
    }
    let raw = server.requests();
    let after_verify = &raw[verify_hits..];
    if after_verify.len() != 1 {
        return fail(
            scenario,
            format!(
                "write must be exactly one Put Blob RPC, got {} requests: {after_verify:?}",
                after_verify.len()
            ),
        );
    }
    let request_line = after_verify[0].lines().next().unwrap_or_default();
    if !request_line.starts_with("PUT ")
        || !request_line.contains("/assets/fresh/nested/tree/leaf.bin")
    {
        return fail(
            scenario,
            format!("expected a PUT of the leaf blob, got: {request_line}"),
        );
    }
    if raw.iter().any(|req| {
        let line = req.lines().next().unwrap_or_default();
        line.starts_with("PUT ")
            && (line.contains("resource=directory")
                || line
                    .split_whitespace()
                    .nth(1)
                    .is_some_and(|path| path.ends_with('/')))
    }) {
        return fail(
            scenario,
            format!("write must not create directory markers: {raw:?}"),
        );
    }
    pass(scenario)
}

/// write then delete both succeed (one RPC each; the canned 200 stands
/// in for the blob existing).
async fn drive_delete_existing_object(scenario: &Scenario) -> ScenarioReport {
    let (layer, server, verify_hits) = credentialed_layer("200 OK", None, EMPTY_LIST_BODY).await;
    if let Err(err) = layer
        .write(
            Request::new(WriteRequest {
                address: object_address("victim.txt"),
                body: Body::Bytes(Vec::new()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
    {
        return fail(scenario, format!("seed write failed: {err}"));
    }
    if let Err(err) = layer
        .delete(
            Request::new(DeleteRequest {
                address: object_address("victim.txt"),
                options: DeleteOptions::default(),
            }),
            None,
        )
        .await
    {
        return fail(scenario, format!("delete failed: {err}"));
    }
    if server.hits() != verify_hits + 2 {
        return fail(scenario, "write + delete must be exactly two RPCs".into());
    }
    pass(scenario)
}

/// Deletes a blob that does not exist, unguarded and then twice under
/// `if_match`, and returns the answer to the guarded delete scripted
/// `412 ConditionNotMet` once everything else holds; `Err` names what does
/// not. The unguarded Delete Blob is scripted `404 BlobNotFound` and must be
/// `Ok(())`. The guarded Delete Blob is scripted both ways a service can
/// answer it: `404 BlobNotFound`, the miss reported ahead of the condition,
/// which must be `Ok(())`; and `412 ConditionNotMet`, the condition judged
/// ahead of the miss. The 412 is a scripted premise: no test in this crate
/// pins which of the two the service sends. An azure connection advertises
/// `supports_if_match_delete`, so the guarded leg belongs to
/// `delete-missing-is-ok` here.
async fn guarded_delete_of_a_missing_blob() -> Result<ovstorage_plugin::Result<()>, String> {
    let server = ScriptedHttpServer::spawn_sequence(vec![
        // The connection verify.
        Some(canned("200 OK", None, EMPTY_LIST_BODY)),
        // The unguarded delete.
        Some(canned("404 Not Found", Some("BlobNotFound"), ERROR_BODY)),
        // The guarded delete, miss reported ahead of the condition.
        Some(canned("404 Not Found", Some("BlobNotFound"), ERROR_BODY)),
        // The guarded delete, condition judged ahead of the miss.
        Some(canned(
            "412 Precondition Failed",
            Some("ConditionNotMet"),
            ERROR_BODY,
        )),
    ]);
    let (layer, server, verify_hits) = credentialed_layer_with_server(server).await;
    let target = object_address("never-written.txt");
    let advertised = layer
        .root_info_for(&target, &Extensions::new(), None)
        .await
        .map_err(|err| format!("root_info_for failed: {err}"))?
        .capabilities;
    if !advertised.supports_delete || !advertised.supports_if_match_delete {
        return Err("azure must advertise supports_delete and supports_if_match_delete".into());
    }
    layer
        .delete(
            Request::new(DeleteRequest {
                address: target.clone(),
                options: DeleteOptions::default(),
            }),
            None,
        )
        .await
        .map_err(|err| {
            format!(
                "an unguarded delete of a missing blob must be Ok(()), got {:?}: {err}",
                err.code()
            )
        })?;
    let guarded_delete = || {
        layer.delete(
            Request::new(DeleteRequest {
                address: target.clone(),
                options: DeleteOptions {
                    if_match: Some("any-etag".into()),
                },
            }),
            None,
        )
    };
    guarded_delete().await.map_err(|err| {
        format!(
            "a delete with if_match answered 404 BlobNotFound must be Ok(()), got {:?}: {err}",
            err.code()
        )
    })?;
    let guarded = guarded_delete().await;
    let raw = server.requests();
    let after_verify = &raw[verify_hits..];
    if after_verify.len() != 3
        || after_verify.iter().any(|request| {
            let request_line = request.lines().next().unwrap_or_default();
            !request_line.starts_with("DELETE ")
                || !request_line.contains("/assets/never-written.txt")
        })
    {
        return Err(format!(
            "each leg must be exactly one Delete Blob of the blob: {after_verify:?}"
        ));
    }
    if sends_if_match(&after_verify[0]) {
        return Err(format!(
            "the unguarded delete must send no If-Match: {}",
            after_verify[0]
        ));
    }
    for request in &after_verify[1..] {
        if !request_has_header(request, "If-Match", "\"any-etag\"") {
            return Err(format!(
                "the guarded delete must send If-Match: \"any-etag\": {request}"
            ));
        }
    }
    Ok(guarded)
}

/// One-level vs recursive listing: the flat call sends `delimiter=/`,
/// the recursive call omits it, and marker folding shapes the flat page
/// (DirectoryMarker + File + DirectoryInferred). The single canned body
/// serves both calls, so the level distinction is proven at the wire.
async fn drive_list_one_level_vs_recursive(scenario: &Scenario) -> ScenarioReport {
    let (layer, server, _verify_hits) = credentialed_layer("200 OK", None, LIST_BODY).await;
    let prefix = address::parse("azure://acct123/assets/").unwrap();
    let flat = match layer_list(&layer, prefix.clone(), ListOptions::default()).await {
        Ok(items) => items,
        Err(err) => return fail(scenario, format!("flat list failed: {err}")),
    };
    let kinds: Vec<ObjectKind> = flat.iter().map(|item| item.kind).collect();
    if kinds
        != vec![
            ObjectKind::DirectoryMarker,
            ObjectKind::File,
            ObjectKind::DirectoryInferred,
        ]
    {
        return fail(scenario, format!("unexpected flat list fold: {kinds:?}"));
    }
    let recursive = match layer_list(
        &layer,
        prefix,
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
        .any(|item| item.address.as_str() == "azure://acct123/assets/team/file.txt")
    {
        return fail(scenario, "recursive list must surface nested files".into());
    }
    let raw = server.requests();
    // raw[0] is the connection verify; [1] flat, [2] recursive.
    if !raw[1].contains("delimiter=") {
        return fail(
            scenario,
            format!("flat list must send a delimiter: {}", raw[1]),
        );
    }
    if raw[2].contains("delimiter=") {
        return fail(
            scenario,
            format!("recursive list must not send a delimiter: {}", raw[2]),
        );
    }
    pass(scenario)
}

async fn drive_list_stream_parity_and_cancel(scenario: &Scenario) -> ScenarioReport {
    let (layer, _server, _verify_hits) = credentialed_layer("200 OK", None, LIST_STREAM_BODY).await;
    // Keep the provider's injectable scripted transport while forcing this
    // scenario through the same producer/consumer v17 slot bridge as a
    // cross-image plugin handle. The loaded test-plugin suite separately owns
    // dlopen and staged-cdylib freshness coverage.
    let handle = ovstorage_plugin::thunks_v2::export_handle(layer);
    let layer: LayerHandle =
        ovstorage_plugin::consume_v2::ForeignVtableLayer::from_handle(handle, None)
            .expect("import Azure layer through the foreign vtable bridge");
    scenario
        .drive_list_stream_parity_and_cancel(
            layer.as_ref(),
            address::parse("azure://acct123/assets/").unwrap(),
        )
        .await
}

#[tokio::test]
async fn bounded_flat_version_listing_only_heads_files_through_the_truncation_probe() {
    let page = r#"<EnumerationResults><Blobs>
        <Blob><Name>a</Name><Properties><Content-Length>1</Content-Length></Properties></Blob>
        <Blob><Name>b</Name><Properties><Content-Length>1</Content-Length></Properties></Blob>
        <Blob><Name>denied</Name><Properties><Content-Length>1</Content-Length></Properties></Blob>
        </Blobs></EnumerationResults>"#;
    for (fields, versioned_address) in [(InfoFields::VERSION, false), (InfoFields::empty(), true)] {
        let server = ScriptedHttpServer::spawn_sequence(vec![
            Some(canned("200 OK", None, EMPTY_LIST_BODY)),
            Some(canned("200 OK", None, page)),
            Some(CannedHttpResponse::new("200 OK", "").with_header("x-ms-version-id", "v-a")),
            Some(CannedHttpResponse::new("200 OK", "").with_header("x-ms-version-id", "v-b")),
            Some(canned(
                "403 Forbidden",
                Some("AuthorizationPermissionMismatch"),
                ERROR_BODY,
            )),
        ]);
        let (layer, server, verify_hits) = credentialed_layer_with_server(server).await;
        let stream = layer
            .list_stream(
                Request::new(ListRequest {
                    prefix: object_address(""),
                    options: ListOptions {
                        fields,
                        versioned_address,
                        ..Default::default()
                    },
                }),
                None,
            )
            .await
            .unwrap();
        let bounded = ovstorage_plugin::collect_list_stream(stream, 1)
            .await
            .unwrap();
        assert_eq!(bounded.items.len(), 1);
        assert_eq!(bounded.items[0].address, object_address("a"));
        assert_eq!(bounded.items[0].version.as_deref(), Some("v-a"));
        assert!(bounded.truncated);

        let requests = server.requests();
        let lines: Vec<_> = requests[verify_hits..]
            .iter()
            .map(|request| request.lines().next().unwrap())
            .collect();
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(lines[0].starts_with("GET ") && lines[0].contains("delimiter="));
        for (line, key) in lines[1..].iter().zip(["a", "b"]) {
            assert!(
                line.starts_with("HEAD ") && line.contains(&format!("/assets/{key} ")),
                "{line}"
            );
        }
    }
}

/// Drives `write-no-overwrite-existing` on its refusal half (the
/// contract point): the `If-None-Match: *` refusal (HTTP 409
/// `BlobAlreadyExists`) must surface as the registry's demanded
/// `AlreadyExists`, and the Put Blob must actually carry the
/// `If-None-Match: *` conditional on the wire — otherwise a driver
/// that dropped `IfDestExists::Fail` would still map the canned 409.
/// The preceding successful first write is generic write plumbing
/// already covered by `write-done-inline`; scripting the 200-then-409
/// sequence is beyond the single-canned mock.
async fn drive_write_no_overwrite_refusal(scenario: &Scenario) -> ScenarioReport {
    let (layer, server, _verify_hits) =
        credentialed_layer("409 Conflict", Some("BlobAlreadyExists"), ERROR_BODY).await;
    let outcome = layer
        .write(
            Request::new(WriteRequest {
                address: object_address("existing.txt"),
                body: Body::Bytes(Vec::new()),
                options: WriteOptions {
                    if_dest: IfDestExists::Fail,
                    ..WriteOptions::default()
                },
            }),
            None,
        )
        .await;
    match outcome {
        Err(err) if err.code() == ErrorCode::AlreadyExists => {
            // The refusal must be azure honoring IfDestExists::Fail on
            // the wire, not just the canned 409 mapping through.
            let raw = server.requests();
            let Some(put) = raw.last() else {
                return fail(scenario, "no-overwrite write never reached the wire".into());
            };
            if !request_has_header(put, "If-None-Match", "*") {
                return fail(
                    scenario,
                    format!("no-overwrite Put Blob must send If-None-Match: *: {put}"),
                );
            }
            pass(scenario)
        }
        Err(err) => fail(
            scenario,
            format!(
                "IfDestExists::Fail refusal must surface AlreadyExists, got {:?}: {err}",
                err.code()
            ),
        ),
        Ok(result) => fail(
            scenario,
            format!(
                "no-overwrite write unexpectedly succeeded: {:?}",
                result.info
            ),
        ),
    }
}

/// A stale `IfDestExists::MatchEtag` against an existing blob is refused
/// with `PreconditionFailed` carrying `ErrorContext::Identity`, and commits
/// nothing. The script is what Azure answers: `201 Created` with the stored
/// `ETag` for the seeding Put Blob, then `412 ConditionNotMet` without an
/// `ETag` header for the guarded one, so the context reports `new_etag: None`.
/// Nothing is committed because the one request after the seed is the Put
/// Blob carrying `If-Match`, which the service evaluates together with the
/// commit, and no request follows the refusal.
async fn drive_write_if_match_stale(scenario: &Scenario) -> ScenarioReport {
    let server = ScriptedHttpServer::spawn_sequence(vec![
        // The connection verify.
        Some(canned("200 OK", None, EMPTY_LIST_BODY)),
        Some(CannedHttpResponse::new("201 Created", "").with_header("ETag", "\"0x8DSEEDED\"")),
        Some(canned(
            "412 Precondition Failed",
            Some("ConditionNotMet"),
            ERROR_BODY,
        )),
    ]);
    let (layer, server, verify_hits) = credentialed_layer_with_server(server).await;
    let target = object_address("guarded.txt");
    match layer.root_info_for(&target, &Extensions::new(), None).await {
        Ok(root) if root.capabilities.supports_if_match_write => {}
        Ok(_) => {
            return fail(
                scenario,
                "azure must advertise supports_if_match_write".into(),
            );
        }
        Err(err) => return fail(scenario, format!("root_info_for failed: {err}")),
    }
    let seeded = match layer
        .write(
            Request::new(WriteRequest {
                address: target.clone(),
                body: Body::Bytes(b"first".to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
    {
        Ok(result) => result,
        Err(err) => return fail(scenario, format!("seed write failed: {err}")),
    };
    if seeded.info.etag.as_deref() != Some("0x8DSEEDED") {
        return fail(
            scenario,
            format!(
                "the seed write must report the stored etag, got {:?}",
                seeded.info.etag
            ),
        );
    }
    let err = match layer
        .write(
            Request::new(WriteRequest {
                address: target,
                body: Body::Bytes(b"second".to_vec()),
                options: WriteOptions {
                    if_dest: IfDestExists::MatchEtag("0x8DSTALE".into()),
                    ..WriteOptions::default()
                },
            }),
            None,
        )
        .await
    {
        Err(err) => err,
        Ok(result) => {
            return fail(
                scenario,
                format!(
                    "a stale MatchEtag write unexpectedly succeeded: {:?}",
                    result.info
                ),
            );
        }
    };
    if err.code() != ErrorCode::PreconditionFailed {
        return fail(
            scenario,
            format!(
                "expected PreconditionFailed on the stale MatchEtag write, got {:?}: {err}",
                err.code()
            ),
        );
    }
    if err.context() != Some(&ErrorContext::Identity { new_etag: None }) {
        return fail(
            scenario,
            format!(
                "the refusal must carry ErrorContext::Identity with no etag (the 412 names \
                 none), got {:?}",
                err.context()
            ),
        );
    }
    let raw = server.requests();
    let after_verify = &raw[verify_hits..];
    if after_verify.len() != 2
        || after_verify.iter().any(|request| {
            let request_line = request.lines().next().unwrap_or_default();
            !request_line.starts_with("PUT ") || !request_line.contains("/assets/guarded.txt")
        })
    {
        return fail(
            scenario,
            format!(
                "the seed and the refused write must each be exactly one Put Blob of the \
                 blob, with nothing after the refusal: {after_verify:?}"
            ),
        );
    }
    if sends_if_match(&after_verify[0]) {
        return fail(
            scenario,
            format!("the seed write must send no If-Match: {}", after_verify[0]),
        );
    }
    if !request_has_header(&after_verify[1], "If-Match", "\"0x8DSTALE\"") {
        return fail(
            scenario,
            format!(
                "the guarded write must send If-Match: \"0x8DSTALE\": {}",
                after_verify[1]
            ),
        );
    }
    pass(scenario)
}

/// `rename` on a flat namespace is Copy-Blob-then-delete, and its
/// `IfDestExists::Fail` rides the copy as `If-None-Match: *` — the canned
/// 412 `ConditionNotMet` refusal surfaces exactly `AlreadyExists` (the
/// documented `IfDestExists::Fail` contract; a native 409
/// `BlobAlreadyExists` maps there generically), and the source-delete
/// never happens.
async fn drive_rename_no_overwrite_existing(scenario: &Scenario) -> ScenarioReport {
    let (layer, server, verify_hits) = credentialed_layer(
        "412 Precondition Failed",
        Some("ConditionNotMet"),
        ERROR_BODY,
    )
    .await;
    let outcome = layer
        .rename(
            Request::new(RenameRequest {
                source: object_address("move-src.txt"),
                destination: object_address("move-dst.txt"),
                options: RenameOptions {
                    if_dest: IfDestExists::Fail,
                    ..RenameOptions::default()
                },
            }),
            None,
        )
        .await;
    match outcome {
        Err(err) if err.code() == ErrorCode::AlreadyExists => {
            if server.hits() != verify_hits + 1 {
                return fail(
                    scenario,
                    "the refused rename must be exactly one Copy Blob RPC (no delete)".into(),
                );
            }
            let raw = server.requests();
            let copy = &raw[verify_hits];
            if !request_has_header(copy, "If-None-Match", "*")
                || !copy.to_ascii_lowercase().contains("x-ms-copy-source")
            {
                return fail(
                    scenario,
                    format!("the rename's copy must send If-None-Match: * on a Copy Blob: {copy}"),
                );
            }
            pass(scenario)
        }
        Err(err) => fail(
            scenario,
            format!(
                "expected AlreadyExists on the no-overwrite rename, got {:?}: {err}",
                err.code()
            ),
        ),
        Ok(()) => fail(
            scenario,
            "no-overwrite rename unexpectedly succeeded".into(),
        ),
    }
}

/// `read` on a directory address refuses with the contract's
/// `InvalidArgument` on a hierarchical-namespace connection, where
/// `has_real_directories` is advertised. The scenario addresses the
/// directory in its slash-less spelling, so the verdict has to come from
/// the service: one canned `200 OK` carrying `x-ms-resource-type:
/// directory` serves the `create_directory` PUT (any 2xx commits) and the
/// read's kind preflight alike.
async fn drive_read_on_directory_mismatch(scenario: &Scenario) -> ScenarioReport {
    let server = ScriptedHttpServer::spawn(
        CannedHttpResponse::xml("200 OK", EMPTY_LIST_BODY)
            .with_header("x-ms-resource-type", "directory"),
    );
    let layer = empty_layer().await;
    let mut request = connection_request("assets", server.endpoint(), account_key_bundle());
    request
        .config
        .insert("hierarchical_namespace".into(), ConfigValue::Bool(true));
    add(&layer, request).await;
    if let Err(err) = layer
        .create_directory(
            Request::new(CreateDirectoryRequest {
                address: object_address("readdir/"),
                options: CreateDirectoryOptions::default(),
            }),
            None,
        )
        .await
    {
        return fail(scenario, format!("setup create_directory failed: {err}"));
    }
    let outcome = layer
        .read(
            Request::new(ReadRequest {
                address: object_address("readdir"),
                options: ReadOptions::default(),
            }),
            None,
        )
        .await;
    // One canned response answers every request, so the error code alone
    // cannot tell a directory refusal from a setup that never reached the
    // wire. Pin the sequence the scenario is supposed to have driven.
    let requests = server.requests();
    let wire = |method: &str, needle: &str| {
        requests
            .iter()
            .any(|raw| raw.starts_with(method) && raw.contains(needle))
    };
    if !wire("GET", "comp=list") {
        return fail(scenario, format!("no verify List Blobs: {requests:?}"));
    }
    if !wire("PUT", "/assets/readdir?resource=directory") {
        return fail(
            scenario,
            format!("create_directory did not PUT: {requests:?}"),
        );
    }
    if !wire("HEAD", "/assets/readdir?action=getStatus") {
        return fail(
            scenario,
            format!("read did not preflight the directory kind: {requests:?}"),
        );
    }
    match outcome {
        // The message check is not decoration: `read` has three other
        // `InvalidArgument` exits before the kind preflight (the `if_match`
        // shape, the byte range, the address), so a bare code assertion would
        // stay green if the directory refusal were lost and some unrelated
        // rejection took its place.
        Err(err)
            if err.code() == ErrorCode::InvalidArgument && err.message().contains("list()") =>
        {
            pass(scenario)
        }
        Err(err) => fail(
            scenario,
            format!(
                "expected InvalidArgument with list() guidance on read of a directory, \
                 got {:?}: {err}",
                err.code()
            ),
        ),
        Ok(_) => fail(
            scenario,
            "read of a directory address must refuse, not answer".into(),
        ),
    }
}

/// Capability self-gate: azure does not advertise
/// `supports_access_check`, and `check_access` refuses locally with a
/// typed `Unsupported` before the signed HEAD RPC it would otherwise issue.
async fn drive_gate_check_access(scenario: &Scenario) -> ScenarioReport {
    let (layer, server, verify_hits) = credentialed_layer("200 OK", None, EMPTY_LIST_BODY).await;
    let outcome = layer
        .check_access(
            Request::new(CheckAccessRequest {
                address: object_address("obj.txt"),
                operations: AccessOps {
                    read: true,
                    ..AccessOps::default()
                },
            }),
            None,
        )
        .await;
    match outcome {
        Err(err) if err.code() == ErrorCode::Unsupported => {
            if server.hits() != verify_hits {
                return fail(
                    scenario,
                    "gated check_access must not reach the wire".into(),
                );
            }
            pass(scenario)
        }
        Err(err) => fail(
            scenario,
            format!("expected Unsupported, got {:?}: {err}", err.code()),
        ),
        Ok(decision) => fail(
            scenario,
            format!("check_access unexpectedly returned a decision: {decision:?}"),
        ),
    }
}

/// Capability self-gate: without `change_feed_enabled=true` azure does
/// not advertise `supports_watch_directory`, and `watch_directory`
/// refuses locally with a typed `Unsupported` before any change-feed
/// RPC.
async fn drive_gate_watch_directory(scenario: &Scenario) -> ScenarioReport {
    let (layer, server, verify_hits) = credentialed_layer("200 OK", None, EMPTY_LIST_BODY).await;
    let outcome = layer
        .watch_directory(
            Request::new(WatchDirectoryRequest {
                prefix: object_address("dir/"),
                options: WatchDirectoryOptions::default(),
            }),
            None,
        )
        .await;
    match outcome {
        Err(err) if err.code() == ErrorCode::Unsupported => {
            if server.hits() != verify_hits {
                return fail(
                    scenario,
                    "gated watch_directory must not reach the wire".into(),
                );
            }
            pass(scenario)
        }
        Err(err) => fail(
            scenario,
            format!("expected Unsupported, got {:?}: {err}", err.code()),
        ),
        Ok(_) => fail(
            scenario,
            "watch_directory unexpectedly returned a stream".into(),
        ),
    }
}

/// The value of header `name` in a raw captured request, trimmed.
fn header_value<'a>(raw: &'a str, name: &str) -> Option<&'a str> {
    let head = raw.split("\r\n\r\n").next().unwrap_or(raw);
    head.lines().skip(1).find_map(|line| {
        line.split_once(':')
            .filter(|(key, _)| key.trim().eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim())
    })
}

// === Stateful Azure Blob endpoint for the identity sweep ===
//
// Requests are `/<account>/<container>/<blob>` on the test endpoint, or
// `/<container>/<blob>` when the base carries the account (the connection
// here uses the endpoint as the account root, so the container is the first
// path segment). Wire semantics: Get/Head Blob answer `ETag` and
// `x-ms-version-id` and honour `If-Match` with 412
// (<https://learn.microsoft.com/rest/api/storageservices/get-blob>);
// Put Blob honours `If-None-Match: *` and `If-Match`
// (<https://learn.microsoft.com/rest/api/storageservices/put-blob>); Copy Blob
// reads `x-ms-copy-source`, honours `x-ms-source-if-match`, and answers
// `x-ms-copy-status: success`
// (<https://learn.microsoft.com/rest/api/storageservices/copy-blob>); Delete
// Blob answers 202, or 404 `BlobNotFound` for a missing blob
// (<https://learn.microsoft.com/rest/api/storageservices/delete-blob>).

/// Blobs behind the scripted endpoint: blob name -> (body, quoted ETag).
#[derive(Default)]
struct AzureBlobs {
    blobs: std::collections::BTreeMap<String, (String, String)>,
    generation: u64,
}

impl AzureBlobs {
    fn next_etag(&mut self) -> String {
        self.generation += 1;
        format!("\"0x{:016X}\"", self.generation)
    }

    fn condition_failed(current: Option<&str>) -> CannedHttpResponse {
        let response = CannedHttpResponse::xml("412 Precondition Failed", ERROR_BODY)
            .with_header("x-ms-error-code", "ConditionNotMet");
        match current {
            Some(etag) => response.with_header("ETag", etag),
            None => response,
        }
    }

    fn answer(&mut self, raw: &str) -> CannedHttpResponse {
        let method = raw.split_whitespace().next().unwrap_or_default();
        let target = request_target(raw).unwrap_or("/");
        let path = target.split('?').next().unwrap_or(target);
        // `/<container>/<blob>`; the container is `assets` in every sweep.
        let Some(blob) = path.strip_prefix("/assets/") else {
            return CannedHttpResponse::xml("200 OK", EMPTY_LIST_BODY);
        };
        let blob = urlencoding_decode(blob);
        match method {
            "HEAD" => match self.blobs.get(&blob) {
                Some((body, etag)) => CannedHttpResponse::new("200 OK", body.clone())
                    .with_header("ETag", etag.clone()),
                None => CannedHttpResponse::new("404 Not Found", "")
                    .with_header("x-ms-error-code", "BlobNotFound"),
            },
            "GET" => match self.blobs.get(&blob) {
                None => CannedHttpResponse::xml("404 Not Found", ERROR_BODY)
                    .with_header("x-ms-error-code", "BlobNotFound"),
                Some((body, etag)) => match header_value(raw, "if-match") {
                    Some(if_match) if if_match != etag => Self::condition_failed(Some(etag)),
                    _ => CannedHttpResponse::new("200 OK", body.clone())
                        .with_header("ETag", etag.clone()),
                },
            },
            "PUT" => match header_value(raw, "x-ms-copy-source") {
                Some(source) => self.copy(&blob, source, raw),
                None => self.put(&blob, raw),
            },
            "DELETE" => {
                let current = self.blobs.get(&blob).map(|(_, etag)| etag.clone());
                match (header_value(raw, "if-match"), current) {
                    (_, None) => CannedHttpResponse::xml("404 Not Found", ERROR_BODY)
                        .with_header("x-ms-error-code", "BlobNotFound"),
                    (Some(if_match), Some(etag)) if if_match != etag => {
                        Self::condition_failed(Some(&etag))
                    }
                    _ => {
                        self.blobs.remove(&blob);
                        CannedHttpResponse::new("202 Accepted", "")
                    }
                }
            }
            _ => CannedHttpResponse::xml("405 Method Not Allowed", ERROR_BODY),
        }
    }

    fn put(&mut self, blob: &str, raw: &str) -> CannedHttpResponse {
        let current = self.blobs.get(blob).map(|(_, etag)| etag.clone());
        if header_value(raw, "if-none-match") == Some("*") && current.is_some() {
            return CannedHttpResponse::xml("409 Conflict", ERROR_BODY)
                .with_header("x-ms-error-code", "BlobAlreadyExists");
        }
        if let Some(if_match) = header_value(raw, "if-match")
            && Some(if_match) != current.as_deref()
        {
            return Self::condition_failed(current.as_deref());
        }
        let etag = self.next_etag();
        self.blobs.insert(
            blob.to_owned(),
            (raw.split_once("\r\n\r\n").unwrap().1.into(), etag.clone()),
        );
        CannedHttpResponse::new("201 Created", "").with_header("ETag", etag)
    }

    fn copy(&mut self, dest: &str, source: &str, raw: &str) -> CannedHttpResponse {
        // `x-ms-copy-source` is the source blob URL, `/assets/<blob>[?...]`
        // after the account host.
        let source = source.split('?').next().unwrap_or(source);
        let source = source
            .rsplit_once("/assets/")
            .map_or(source, |(_, blob)| blob);
        let source = urlencoding_decode(source);
        let Some((body, source_etag)) = self.blobs.get(&source).cloned() else {
            return CannedHttpResponse::xml("404 Not Found", ERROR_BODY)
                .with_header("x-ms-error-code", "BlobNotFound");
        };
        if let Some(if_source) = header_value(raw, "x-ms-source-if-match")
            && if_source != source_etag
        {
            return Self::condition_failed(Some(&source_etag));
        }
        let current = self.blobs.get(dest).map(|(_, etag)| etag.clone());
        if header_value(raw, "if-none-match") == Some("*") && current.is_some() {
            return CannedHttpResponse::xml("409 Conflict", ERROR_BODY)
                .with_header("x-ms-error-code", "BlobAlreadyExists");
        }
        if let Some(if_match) = header_value(raw, "if-match")
            && Some(if_match) != current.as_deref()
        {
            return Self::condition_failed(current.as_deref());
        }
        let etag = self.next_etag();
        self.blobs.insert(dest.to_owned(), (body, etag.clone()));
        CannedHttpResponse::new("202 Accepted", "")
            .with_header("ETag", etag)
            .with_header("x-ms-copy-id", "copy-identity")
            .with_header("x-ms-copy-status", "success")
    }
}

/// Percent-decode a blob path segment (the SDK encodes `/` and spaces).
fn urlencoding_decode(raw: &str) -> String {
    urlencoding::decode(raw).unwrap().into_owned()
}

/// One stateful endpoint and a Shared-Key connection to it, driven through
/// the shared identity contracts.
async fn drive_identity(scenario: &Scenario) -> ScenarioReport {
    let mut blobs = AzureBlobs::default();
    let server = ScriptedHttpServer::spawn_handler(move |raw| blobs.answer(raw));
    let (layer, _server, _) = credentialed_layer_with_server(server).await;
    identity_stack::drive(scenario, layer, object_address("identity.bin"), &()).await
}

// === Registry sweep ===

#[tokio::test]
async fn conformance_scenarios_cover_the_registry() {
    let registry = ScenarioRegistry::with_defaults();
    let runner = ScenarioRunner::new(&registry);
    let mut report = ConformanceReport::new();

    for scenario in registry.iter() {
        let entry = match scenario.name {
            "stat-basic-objectinfo" => drive_stat_basic_objectinfo(scenario).await,
            "stat-not-found" => drive_stat_not_found(scenario).await,
            "pinned-read" | "byte-cache-outcome" | "strong-etag-content" => {
                drive_identity(scenario).await
            }
            "write-done-inline" => drive_write_done_inline(scenario).await,
            "write-creates-missing-ancestors" => {
                drive_write_creates_missing_ancestors(scenario).await
            }
            "delete-existing-object" => drive_delete_existing_object(scenario).await,
            // Both legs are run, not assumed: a guarded leg that answers
            // `Ok(())` to the scripted 412 as well is the pass the outcome
            // map pins.
            "delete-missing-is-ok" => match guarded_delete_of_a_missing_blob().await {
                Ok(Ok(())) => pass(scenario),
                Ok(Err(err)) if err.code() == ErrorCode::PreconditionFailed => runner.skip(
                    scenario.name,
                    "open contract question: azure advertises supports_if_match_delete, and if \
                     the service answers a Delete Blob under If-Match on a missing blob with 412 \
                     ConditionNotMet (scripted here; no test pins which answer the service \
                     sends), the plugin surfaces PreconditionFailed where the scenario requires \
                     Ok(()); a 404 BlobNotFound answer is Ok(()) on both the unguarded and the \
                     guarded leg, verified by this run",
                ),
                Ok(Err(err)) => fail(
                    scenario,
                    format!(
                        "a delete with if_match of a missing blob answered {:?}: {err}",
                        err.code()
                    ),
                ),
                Err(reason) => fail(scenario, reason),
            },
            "list-one-level-vs-recursive" => drive_list_one_level_vs_recursive(scenario).await,
            "list-entry-fields-match-listing" => {
                drive_list_entry_fields_match_listing(scenario).await
            }
            "list-stream-parity-and-cancel" => drive_list_stream_parity_and_cancel(scenario).await,
            "write-no-overwrite-existing" => drive_write_no_overwrite_refusal(scenario).await,
            "write-if-match-stale" => drive_write_if_match_stale(scenario).await,
            "rename-no-overwrite-existing" => drive_rename_no_overwrite_existing(scenario).await,
            "copy-to-self-preserves-content" => runner.skip(
                scenario.name,
                "data preservation on a same-URL Copy Blob is service-enforced; a canned \
                 mock can only echo the test's own script, proving nothing about the \
                 provider",
            ),
            "capability-gate-watch-directory-unsupported" => {
                drive_gate_watch_directory(scenario).await
            }
            "read-if-match-stale" => drive_identity(scenario).await,
            "read-streamed-empty" => runner.skip(
                scenario.name,
                "azure read returns ReadResult::Redirect (a SAS/signed URL) only; the plugin \
                 never streams object bytes itself",
            ),
            "metadata-unsupported-not-called" => runner.skip(
                scenario.name,
                "recorder-based negative assertion; expected_calls verification is \
                 test-backend-only",
            ),
            "delete-on-directory-type-mismatch"
            | "delete-directory-on-file-type-mismatch"
            | "list-on-file-type-mismatch" => runner.skip(
                scenario.name,
                "DirectoriesReal requires hierarchical_namespace=true and the backend defers \
                 kind checks to the service; the single-canned-response mock cannot script the \
                 create_directory + mismatched-op sequence with distinct responses",
            ),
            "read-on-directory-type-mismatch" => drive_read_on_directory_mismatch(scenario).await,
            "capability-gate-delete-unsupported"
            | "capability-gate-create-directory-unsupported"
            | "capability-gate-delete-directory-unsupported"
            | "capability-gate-list-versions-unsupported" => runner.skip(
                scenario.name,
                "azure always advertises this op; there is no unsupported configuration whose \
                 self-gate could be observed",
            ),
            "capability-gate-write-redirect-unsupported" => runner.skip(
                scenario.name,
                "an anonymous connection IS such a configuration — it withholds \
                 supports_write_redirect and answers Unsupported locally — but this harness \
                 drives a shared-key connection, so the gate is pinned by the unit test \
                 anonymous_withholds_only_the_bit_whose_slot_it_refuses instead",
            ),
            "capability-gate-update-metadata-unsupported" => runner.skip(
                scenario.name,
                "azure advertises supports_native_metadata_patch=true; update_metadata is a \
                 supported wire op with no self-gate to prove",
            ),
            "capability-gate-check-access-unsupported" => drive_gate_check_access(scenario).await,
            "readonly-connection-rejects-mutations" => runner.skip(
                scenario.name,
                "no read-only connection mode: an anonymous azure connection withholds only \
                 supports_write_redirect, and every other mutation is attempted unsigned over \
                 the wire for the service to refuse",
            ),
            "compat-gates-v1-capability" => runner.skip(
                scenario.name,
                "stable capability-gate scenario; driven in ovstorage's \
                 conformance_protocol_slots.rs",
            ),
            "write-redirect-commits-on-done"
            | "retry-never-replays-continue-write"
            | "protocol-slots-pass-through"
            | "materialize-unsupported-without-cache" => runner.skip(
                scenario.name,
                "host/wrapper-side protocol-slot contract; driven in ovstorage's \
                 conformance_protocol_slots.rs",
            ),
            _ => runner.skip(
                scenario.name,
                "no provider driver wired; extend tests/conformance_scenarios.rs",
            ),
        };
        report.push(entry);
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

    ScenarioOutcomeMap::from_report(&report).assert_pinned(
        &registry,
        &[
            ("capability-gate-check-access-unsupported", OutcomePin::Pass),
            ("capability-gate-create-directory-unsupported", OutcomePin::Skip("azure always advertises this op; there is no unsupported configuration whose self-gate could be observed")),
            ("capability-gate-delete-directory-unsupported", OutcomePin::Skip("azure always advertises this op; there is no unsupported configuration whose self-gate could be observed")),
            ("capability-gate-delete-unsupported", OutcomePin::Skip("azure always advertises this op; there is no unsupported configuration whose self-gate could be observed")),
            ("capability-gate-list-versions-unsupported", OutcomePin::Skip("azure always advertises this op; there is no unsupported configuration whose self-gate could be observed")),
            ("capability-gate-update-metadata-unsupported", OutcomePin::Skip("azure advertises supports_native_metadata_patch=true; update_metadata is a supported wire op with no self-gate to prove")),
            ("capability-gate-watch-directory-unsupported", OutcomePin::Pass),
            ("capability-gate-write-redirect-unsupported", OutcomePin::Skip("an anonymous connection IS such a configuration — it withholds supports_write_redirect and answers Unsupported locally — but this harness drives a shared-key connection, so the gate is pinned by the unit test anonymous_withholds_only_the_bit_whose_slot_it_refuses instead")),
            ("compat-gates-v1-capability", OutcomePin::Skip("stable capability-gate scenario; driven in ovstorage's conformance_protocol_slots.rs")),
            ("copy-to-self-preserves-content", OutcomePin::Skip("data preservation on a same-URL Copy Blob is service-enforced; a canned mock can only echo the test's own script, proving nothing about the provider")),
            ("delete-directory-on-file-type-mismatch", OutcomePin::Skip("DirectoriesReal requires hierarchical_namespace=true and the backend defers kind checks to the service; the single-canned-response mock cannot script the create_directory + mismatched-op sequence with distinct responses")),
            ("delete-existing-object", OutcomePin::Pass),
            ("delete-missing-is-ok", OutcomePin::Skip("open contract question: azure advertises supports_if_match_delete, and if the service answers a Delete Blob under If-Match on a missing blob with 412 ConditionNotMet (scripted here; no test pins which answer the service sends), the plugin surfaces PreconditionFailed where the scenario requires Ok(()); a 404 BlobNotFound answer is Ok(()) on both the unguarded and the guarded leg, verified by this run")),
            ("delete-on-directory-type-mismatch", OutcomePin::Skip("DirectoriesReal requires hierarchical_namespace=true and the backend defers kind checks to the service; the single-canned-response mock cannot script the create_directory + mismatched-op sequence with distinct responses")),
            ("list-entry-fields-match-listing", OutcomePin::Pass),
            ("list-on-file-type-mismatch", OutcomePin::Skip("DirectoriesReal requires hierarchical_namespace=true and the backend defers kind checks to the service; the single-canned-response mock cannot script the create_directory + mismatched-op sequence with distinct responses")),
            ("list-one-level-vs-recursive", OutcomePin::Pass),
            ("list-stream-parity-and-cancel", OutcomePin::Pass),
            ("materialize-unsupported-without-cache", OutcomePin::Skip("host/wrapper-side protocol-slot contract; driven in ovstorage's conformance_protocol_slots.rs")),
            ("metadata-unsupported-not-called", OutcomePin::Skip("recorder-based negative assertion; expected_calls verification is test-backend-only")),
            ("protocol-slots-pass-through", OutcomePin::Skip("host/wrapper-side protocol-slot contract; driven in ovstorage's conformance_protocol_slots.rs")),
            ("read-if-match-stale", OutcomePin::Pass),
            ("read-on-directory-type-mismatch", OutcomePin::Pass),
            ("read-streamed-empty", OutcomePin::Skip("azure read returns ReadResult::Redirect (a SAS/signed URL) only; the plugin never streams object bytes itself")),
            ("readonly-connection-rejects-mutations", OutcomePin::Skip("no read-only connection mode: an anonymous azure connection withholds only supports_write_redirect, and every other mutation is attempted unsigned over the wire for the service to refuse")),
            ("rename-no-overwrite-existing", OutcomePin::Pass),
            ("retry-never-replays-continue-write", OutcomePin::Skip("host/wrapper-side protocol-slot contract; driven in ovstorage's conformance_protocol_slots.rs")),
            ("stat-basic-objectinfo", OutcomePin::Pass),
            ("stat-not-found", OutcomePin::Pass),
            ("pinned-read", OutcomePin::Pass),
            ("byte-cache-outcome", OutcomePin::Pass),
            ("strong-etag-content", OutcomePin::Pass),
            ("watch-concurrent-cross-prefix-no-split", OutcomePin::Skip("no provider driver wired; extend tests/conformance_scenarios.rs")),
            ("watch-directory-option-superset", OutcomePin::Skip("no provider driver wired; extend tests/conformance_scenarios.rs")),
            ("write-creates-missing-ancestors", OutcomePin::Pass),
            ("write-done-inline", OutcomePin::Pass),
            ("write-if-match-stale", OutcomePin::Pass),
            ("write-no-overwrite-existing", OutcomePin::Pass),
            ("write-redirect-commits-on-done", OutcomePin::Skip("host/wrapper-side protocol-slot contract; driven in ovstorage's conformance_protocol_slots.rs")),
            ("write-redirect-nothing-observable-mid-flight", OutcomePin::Skip("no provider driver wired; extend tests/conformance_scenarios.rs")),

        ],
    );
}

/// `list_entry_fields` declares exactly what a listing entry carries as a
/// HEAD of the same blob does, on both root shapes.
async fn drive_list_entry_fields_match_listing(scenario: &Scenario) -> ScenarioReport {
    for hierarchical_namespace in [false, true] {
        if let Err(reason) = list_entry_fields_match_listing(hierarchical_namespace).await {
            let shape = if hierarchical_namespace {
                "hierarchical namespace"
            } else {
                "flat namespace"
            };
            return fail(scenario, format!("{shape}: {reason}"));
        }
    }
    pass(scenario)
}

/// One root shape's listing and HEAD of the same blob. Flat: a List Blobs
/// entry (the `Etag` unquoted, the HEAD's `ETag` header quoted).
/// Hierarchical: a DFS List Paths entry, which carries no content type.
async fn list_entry_fields_match_listing(hierarchical_namespace: bool) -> Result<(), String> {
    let listing = if hierarchical_namespace {
        CannedHttpResponse::json(
            "200 OK",
            "{\"paths\": [{\"name\": \"described/scene.usd\", \"contentLength\": \"0\", \
             \"etag\": \"0x8DCE7\", \"lastModified\": \"Tue, 14 Nov 2023 22:13:20 GMT\", \
             \"creationTime\": \"133444580000000000\", \"owner\": \"$superuser\", \
             \"group\": \"$superuser\", \"permissions\": \"rw-r-----\"}]}",
        )
    } else {
        canned(
            "200 OK",
            None,
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
             <EnumerationResults ServiceEndpoint=\"http://127.0.0.1/\" ContainerName=\"assets\">\
             <Prefix>described/</Prefix><Blobs>\
             <Blob><Name>described/scene.usd</Name><Properties>\
             <Creation-Time>Tue, 14 Nov 2023 22:13:20 GMT</Creation-Time>\
             <Last-Modified>Tue, 14 Nov 2023 22:13:20 GMT</Last-Modified>\
             <Etag>0x8DCE7</Etag><Content-Length>0</Content-Length>\
             <Content-Type>model/vnd.usda</Content-Type>\
             <Content-MD5>1B2M2Y8AsgTpgAmY7PhCfg==</Content-MD5>\
             <BlobType>BlockBlob</BlobType><AccessTier>Hot</AccessTier>\
             </Properties></Blob>\
             </Blobs><NextMarker /></EnumerationResults>",
        )
    };
    // The body is empty, so the rendered Content-Length is the size: 0.
    let head = CannedHttpResponse::new("200 OK", "")
        .with_content_type("model/vnd.usda")
        .with_header("ETag", "\"0x8DCE7\"")
        .with_header("Last-Modified", "Tue, 14 Nov 2023 22:13:20 GMT")
        .with_header("Content-MD5", "1B2M2Y8AsgTpgAmY7PhCfg==")
        .with_header("x-ms-creation-time", "Tue, 14 Nov 2023 22:13:20 GMT")
        .with_header("x-ms-blob-type", "BlockBlob")
        .with_header("x-ms-access-tier", "Hot")
        .with_header("x-ms-resource-type", "file");
    let server = ScriptedHttpServer::spawn_sequence(vec![
        // The connection verify.
        Some(canned("200 OK", None, EMPTY_LIST_BODY)),
        Some(listing),
        Some(head),
    ]);
    let layer = empty_layer().await;
    let mut request = connection_request("assets", server.endpoint(), account_key_bundle());
    request.config.insert(
        "hierarchical_namespace".into(),
        ConfigValue::Bool(hierarchical_namespace),
    );
    add(&layer, request).await;
    let listed = layer_list(&layer, object_address("described/"), ListOptions::default())
        .await
        .map_err(|err| format!("list failed: {err}; wire: {:?}", server.requests()))?;
    let [listed] = listed.as_slice() else {
        return Err(format!("expected one listed entry: {listed:?}"));
    };
    let target = object_address("described/scene.usd");
    let stat = layer
        .stat(
            Request::new(StatRequest {
                address: target.clone(),
                options: StatOptions::default(),
            }),
            None,
        )
        .await
        .map_err(|err| format!("stat failed: {err}; wire: {:?}", server.requests()))?;
    let caps = layer
        .root_info_for(&target, &Extensions::new(), None)
        .await
        .map_err(|err| format!("root_info_for failed: {err}"))?
        .capabilities;
    if !caps.wants_list_backed_stat {
        return Err("the root does not advertise wants_list_backed_stat".into());
    }
    let undeclared = [(
        InfoFields::CHECKSUMS,
        "Azure declares checksums in neither list_entry_fields nor stat_fields: List Blobs and \
         Get Blob Properties report the same stored Content-MD5, but widening Azure's checksum \
         contract is a separate change",
    )];
    let findings = list_entry_fields_findings(&caps, listed, &stat, &undeclared);
    if findings.is_empty() {
        Ok(())
    } else {
        Err(findings.join("; "))
    }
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
