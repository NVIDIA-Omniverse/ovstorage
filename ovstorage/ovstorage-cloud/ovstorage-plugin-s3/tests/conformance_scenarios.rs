// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Registry-as-spec conformance pass for the ABI-v2 `S3Layer` (RFC-0066):
//! iterate every named scenario in
//! `ovstorage_plugin_test::ScenarioRegistry::with_defaults()` and either
//! DRIVE it against the layer (scripted local mock S3 endpoint, no real
//! network) or SKIP it with a concrete reason. Recorder-based
//! `expected_calls` verification is test-backend-only, so driven
//! scenarios assert the observable outcome (success shape or the exact
//! `failure_contract` error code) and push `ScenarioReport::passed`.
//!
//! s3 maps the `If-None-Match: *` refusal (HTTP 412) to the
//! documented `ErrorCode::AlreadyExists`, so the
//! `write-no-overwrite-existing` scenario drives.
//! `rename-no-overwrite-existing` models a store that drops CopyObject
//! destination conditionals: a destination HEAD must produce `AlreadyExists`
//! before any copy or delete, leaving the existing destination untouched.
//!
//! `write-if-match-stale` and `delete-missing-is-ok` script the statuses S3
//! itself answers (a `412` for the stale `If-Match` PutObject; `204` and,
//! under `If-Match`, `404` for a DeleteObject of a missing key), so they prove
//! the mapping of those answers, not which answer a given store sends.

use std::collections::HashMap;
use std::time::Duration;

use ovstorage_plugin::{
    BackendChangeEvent, BackendChangeStream, BackendFactory, BackendId, Body, CancellationToken,
    ConfigValue, ConnectionAuthState, ConnectionRequest, DeleteOptions, DeleteRequest, ErrorCode,
    ErrorContext, Extensions, IfDestExists, InfoFields, LayerConfig, LayerConnectionRequest,
    LayerHandle, ListOptions, ListRequest, ObjectKind, RenameOptions, RenameRequest, Request,
    ResolvedTarget, SecretBundle, SecretBytes, SecretValue, StatOptions, StatRequest,
    UpdateMetadataOptions, UpdateMetadataRequest, WatchDirectoryOptions, WatchDirectoryRequest,
    WriteOptions, WriteRequest, address,
};
use ovstorage_plugin_s3::{AwsCredentials, S3Backend, S3LayerFactory};
use ovstorage_plugin_test::{
    CannedHttpResponse, ConformanceReport, OutcomePin, Scenario, ScenarioOutcome,
    ScenarioOutcomeMap, ScenarioRegistry, ScenarioReport, ScenarioRunner, ScriptedHttpServer,
    list_entry_fields_findings, request_has_header, request_header_names, request_target,
};

#[path = "../../../ovstorage-core/ovstorage/tests/support/identity_stack.rs"]
mod identity_stack;

mod support;
use support::{GatedSqsFixture, SqsMessageSpec, notification_body};

// === Scripted mock S3 server (shared
// ovstorage_plugin_test::ScriptedHttpServer with s3's XML wire format) ===

/// Answers every request with one canned (status, body) response, counts
/// hits, and records raw requests for wire-level assertions.
fn spawn_scripted_server(status_line: &str, body: &str) -> ScriptedHttpServer {
    ScriptedHttpServer::spawn(CannedHttpResponse::xml(status_line, body))
}

const EMPTY_LIST_BODY: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
    <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
    <Name>bkt</Name><Prefix></Prefix><KeyCount>0</KeyCount>\
    <MaxKeys>1</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>";

const LIST_BODY: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
    <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
    <Name>bkt</Name><Prefix></Prefix><KeyCount>3</KeyCount>\
    <MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>\
    <Contents><Key>team/</Key><Size>0</Size><ETag>\"m\"</ETag>\
    <LastModified>2026-01-01T00:00:00.000Z</LastModified></Contents>\
    <Contents><Key>team/file.txt</Key><Size>5</Size><ETag>\"f\"</ETag>\
    <LastModified>2026-01-01T00:00:00.000Z</LastModified></Contents>\
    <CommonPrefixes><Prefix>zdocs/</Prefix></CommonPrefixes>\
    </ListBucketResult>";

const LIST_STREAM_BODY: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
    <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
    <Name>bkt</Name><Prefix></Prefix><KeyCount>4</KeyCount>\
    <MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>\
    <Contents><Key>a.txt</Key><Size>1</Size><ETag>\"a\"</ETag>\
    <LastModified>2026-01-01T00:00:00.000Z</LastModified></Contents>\
    <Contents><Key>team/</Key><Size>0</Size><ETag>\"m\"</ETag>\
    <LastModified>2026-01-01T00:00:00.000Z</LastModified></Contents>\
    <Contents><Key>team/file.txt</Key><Size>5</Size><ETag>\"f\"</ETag>\
    <LastModified>2026-01-01T00:00:00.000Z</LastModified></Contents>\
    <CommonPrefixes><Prefix>z-last/</Prefix></CommonPrefixes>\
    </ListBucketResult>";

fn s3_error_body(code: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <Error><Code>{code}</Code><Message>scripted</Message>\
         <RequestId>req-1</RequestId></Error>"
    )
}

// === Helpers ===

fn credentials_bundle(access: &str) -> SecretBundle {
    let mut bundle = SecretBundle::default();
    bundle.fields.insert(
        "aws_access_key_id".into(),
        SecretValue::Bytes(SecretBytes(access.as_bytes().to_vec())),
    );
    bundle.fields.insert(
        "aws_secret_access_key".into(),
        SecretValue::Bytes(SecretBytes(
            b"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_vec(),
        )),
    );
    bundle
}

fn connection_request(
    bucket: &str,
    endpoint: &str,
    credentials: SecretBundle,
) -> ConnectionRequest {
    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String(bucket.into()));
    config.insert("region".into(), ConfigValue::String("us-east-1".into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint.into()));
    config.insert(
        "compatibility_profile".into(),
        ConfigValue::String("custom".into()),
    );
    config.insert("force_path_style".into(), ConfigValue::Bool(true));
    ConnectionRequest {
        backend_kind: "s3".into(),
        config,
        credentials,
        persist: false,
        display_name: None,
    }
}

async fn empty_layer() -> LayerHandle {
    S3LayerFactory::default()
        .create_backend("s3", &LayerConfig::new(), None)
        .await
        .unwrap()
}

async fn add(layer: &LayerHandle, request: ConnectionRequest) -> ovstorage_plugin::Connection {
    layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "s3".into(),
                connection: request,
            }),
            None,
        )
        .await
        .unwrap()
}

/// Layer + one credentialed connection against a fresh scripted server.
/// The lenient verify consumes one canned response regardless of status
/// (only a cryptographic rejection parks), so drivers snapshot the hit
/// count after add.
async fn credentialed_layer(
    status_line: &str,
    body: &str,
) -> (LayerHandle, ScriptedHttpServer, usize) {
    credentialed_layer_with_server(spawn_scripted_server(status_line, body)).await
}

/// Credentialed layer using a supplied server, including response sequences.
async fn credentialed_layer_with_server(
    server: ScriptedHttpServer,
) -> (LayerHandle, ScriptedHttpServer, usize) {
    let layer = empty_layer().await;
    let connection = add(
        &layer,
        connection_request("bkt", server.endpoint(), credentials_bundle("AKIACONFORM")),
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
    address::parse(&format!("s3://bkt/{key}")).unwrap()
}

/// The path of a raw captured request's target, without the query the SDK
/// appends to name its operation.
fn request_path(raw: &str) -> Option<&str> {
    request_target(raw).map(|target| target.split('?').next().unwrap_or(target))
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
    let (layer, server, verify_hits) = credentialed_layer("200 OK", EMPTY_LIST_BODY).await;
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

/// stat on a missing key surfaces exactly `NotFound` (HTTP 404
/// `NoSuchKey`; the lenient verify passes through the same canned 404).
async fn drive_stat_not_found(scenario: &Scenario) -> ScenarioReport {
    let (layer, _server, _verify_hits) =
        credentialed_layer("404 Not Found", &s3_error_body("NoSuchKey")).await;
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

/// Zero-byte write completes inline (single signed PutObject, no
/// redirect round-trip).
async fn drive_write_done_inline(scenario: &Scenario) -> ScenarioReport {
    let (layer, server, verify_hits) = credentialed_layer("200 OK", EMPTY_LIST_BODY).await;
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
    if result.info.size != Some(0) {
        return fail(
            scenario,
            format!(
                "inline write must report size 0, got {:?}",
                result.info.size
            ),
        );
    }
    if server.hits() != verify_hits + 1 {
        return fail(
            scenario,
            "inline write must be exactly one PutObject RPC".into(),
        );
    }
    pass(scenario)
}

/// A write creates its path: a key several levels deep whose ancestors
/// were never created commits as one signed PutObject of that key, with
/// no directory-marker PUTs. S3 is a flat store, so this holds by
/// construction; the wire shape pins that the plugin does not try to
/// synthesize ancestors anyway.
async fn drive_write_creates_missing_ancestors(scenario: &Scenario) -> ScenarioReport {
    let (layer, server, verify_hits) = credentialed_layer("200 OK", EMPTY_LIST_BODY).await;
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
                "write must be exactly one PutObject RPC, got {} requests: {after_verify:?}",
                after_verify.len()
            ),
        );
    }
    let request_line = after_verify[0].lines().next().unwrap_or_default();
    if !request_line.starts_with("PUT ") || !request_line.contains("/fresh/nested/tree/leaf.bin") {
        return fail(
            scenario,
            format!("expected a PUT of the leaf key, got: {request_line}"),
        );
    }
    if raw.iter().any(|req| {
        let line = req.lines().next().unwrap_or_default();
        line.starts_with("PUT ")
            && line
                .split_whitespace()
                .nth(1)
                .is_some_and(|path| path.ends_with('/'))
    }) {
        return fail(
            scenario,
            format!("write must not create directory markers: {raw:?}"),
        );
    }
    pass(scenario)
}

/// write then delete both succeed (one RPC each; the canned 200 stands
/// in for the object existing).
async fn drive_delete_existing_object(scenario: &Scenario) -> ScenarioReport {
    let (layer, server, verify_hits) = credentialed_layer("200 OK", EMPTY_LIST_BODY).await;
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

/// Deleting a key that does not exist answers `Ok(())` on both legs, each
/// one DeleteObject. The script is what S3 answers for a missing key in an
/// unversioned bucket: `204 No Content` for the unguarded delete, and `404
/// NoSuchKey` for the one carrying `If-Match`, which the backend reads as the
/// same no-op success. Credentialed s3 advertises `supports_if_match_delete`,
/// so the guarded leg is part of the drive.
async fn drive_delete_missing_is_ok(scenario: &Scenario) -> ScenarioReport {
    let server = ScriptedHttpServer::spawn_sequence(vec![
        // The connection verify.
        Some(CannedHttpResponse::xml("200 OK", EMPTY_LIST_BODY)),
        Some(CannedHttpResponse::new("204 No Content", "")),
        Some(CannedHttpResponse::xml(
            "404 Not Found",
            s3_error_body("NoSuchKey"),
        )),
    ]);
    let (layer, server, verify_hits) = credentialed_layer_with_server(server).await;
    let target = object_address("never-written.txt");
    let advertised = match layer.root_info_for(&target, &Extensions::new(), None).await {
        Ok(root) => root.capabilities,
        Err(err) => return fail(scenario, format!("root_info_for failed: {err}")),
    };
    if !advertised.supports_delete || !advertised.supports_if_match_delete {
        return fail(
            scenario,
            "credentialed s3 must advertise supports_delete and supports_if_match_delete".into(),
        );
    }
    if let Err(err) = layer
        .delete(
            Request::new(DeleteRequest {
                address: target.clone(),
                options: DeleteOptions::default(),
            }),
            None,
        )
        .await
    {
        return fail(
            scenario,
            format!(
                "an unguarded delete of a missing key must be Ok(()), got {:?}: {err}",
                err.code()
            ),
        );
    }
    if let Err(err) = layer
        .delete(
            Request::new(DeleteRequest {
                address: target,
                options: DeleteOptions {
                    if_match: Some("any-etag".into()),
                },
            }),
            None,
        )
        .await
    {
        return fail(
            scenario,
            format!(
                "a delete with if_match of a missing key must be Ok(()), got {:?}: {err}",
                err.code()
            ),
        );
    }
    let raw = server.requests();
    let after_verify = &raw[verify_hits..];
    if after_verify.len() != 2
        || after_verify.iter().any(|request| {
            !request.starts_with("DELETE ")
                || request_path(request) != Some("/bkt/never-written.txt")
        })
    {
        return fail(
            scenario,
            format!("each leg must be exactly one DeleteObject of the key: {after_verify:?}"),
        );
    }
    if sends_if_match(&after_verify[0]) {
        return fail(
            scenario,
            format!(
                "the unguarded delete must send no If-Match: {}",
                after_verify[0]
            ),
        );
    }
    if !request_has_header(&after_verify[1], "If-Match", "\"any-etag\"") {
        return fail(
            scenario,
            format!(
                "the guarded delete must send If-Match: \"any-etag\": {}",
                after_verify[1]
            ),
        );
    }
    pass(scenario)
}

/// Drain one streamed listing into memory for a scenario assertion.
async fn collect_listing(
    layer: &LayerHandle,
    prefix: ovstorage_plugin::Url,
    options: ListOptions,
) -> ovstorage_plugin::Result<Vec<ovstorage_plugin::ObjectInfo>> {
    let stream = layer
        .list_stream(Request::new(ListRequest { prefix, options }), None)
        .await?;
    ovstorage_plugin::collect_complete_list_stream(stream, usize::MAX).await
}

/// A `ListObjectsV2` entry and a `HeadObject` of the same key, as S3 answers
/// them: `list_entry_fields` declares exactly the size, modification time
/// and etag the entry carries as the HEAD does. The HEAD's content type and
/// stored metadata are not in a listing entry, so neither side claims them.
async fn drive_list_entry_fields_match_listing(scenario: &Scenario) -> ScenarioReport {
    let listing = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
        <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
        <Name>bkt</Name><Prefix>described/</Prefix><KeyCount>1</KeyCount>\
        <MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>\
        <Contents><Key>described/scene.usd</Key><Size>0</Size><ETag>\"e7\"</ETag>\
        <LastModified>2026-01-01T00:00:00.000Z</LastModified>\
        <StorageClass>STANDARD</StorageClass></Contents>\
        </ListBucketResult>";
    let server = ScriptedHttpServer::spawn_sequence(vec![
        // The connection verify.
        Some(CannedHttpResponse::xml("200 OK", EMPTY_LIST_BODY)),
        Some(CannedHttpResponse::xml("200 OK", listing)),
        // The body is empty, so the rendered Content-Length is the size: 0.
        Some(
            CannedHttpResponse::new("200 OK", "")
                .with_header("ETag", "\"e7\"")
                .with_header("Last-Modified", "Thu, 01 Jan 2026 00:00:00 GMT"),
        ),
    ]);
    let (layer, _server, _verify_hits) = credentialed_layer_with_server(server).await;
    let listed =
        match collect_listing(&layer, object_address("described/"), ListOptions::default()).await {
            Ok(items) => items,
            Err(err) => return fail(scenario, format!("list failed: {err}")),
        };
    let [listed] = listed.as_slice() else {
        return fail(scenario, format!("expected one listed entry: {listed:?}"));
    };
    let target = object_address("described/scene.usd");
    let stat = match layer
        .stat(
            Request::new(StatRequest {
                address: target.clone(),
                options: StatOptions::default(),
            }),
            None,
        )
        .await
    {
        Ok(info) => info,
        Err(err) => return fail(scenario, format!("stat failed: {err}")),
    };
    let caps = match layer.root_info_for(&target, &Extensions::new(), None).await {
        Ok(root) => root.capabilities,
        Err(err) => return fail(scenario, format!("root_info_for failed: {err}")),
    };
    let findings = list_entry_fields_findings(&caps, listed, &stat, &[]);
    if !findings.is_empty() {
        return fail(scenario, findings.join("; "));
    }
    pass(scenario)
}

#[tokio::test]
async fn bounded_layer_listing_fetches_head_fields_only_through_the_truncation_probe() {
    let listing = "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><IsTruncated>false</IsTruncated>\
        <Contents><Key>a</Key><Size>1</Size></Contents>\
        <Contents><Key>b</Key><Size>1</Size></Contents>\
        <Contents><Key>c</Key><Size>1</Size></Contents></ListBucketResult>";
    let server = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::xml("200 OK", EMPTY_LIST_BODY)),
        Some(CannedHttpResponse::xml("200 OK", listing)),
        Some(CannedHttpResponse::new("200 OK", "")),
        Some(CannedHttpResponse::new("200 OK", "")),
        Some(CannedHttpResponse::new("403 Forbidden", "")),
    ]);
    let (layer, server, verify_hits) = credentialed_layer_with_server(server).await;
    let stream = layer
        .list_stream(
            Request::new(ListRequest {
                prefix: object_address(""),
                options: ListOptions {
                    fields: InfoFields::CONTENT_TYPE,
                    ..Default::default()
                },
            }),
            None,
        )
        .await
        .unwrap();
    let result = ovstorage_plugin::collect_list_stream(stream, 1)
        .await
        .unwrap();
    assert!(result.truncated);
    assert_eq!(result.items.len(), 1);
    assert_eq!(result.items[0].address, object_address("a"));
    let requests = server.requests();
    let after_verify = &requests[verify_hits..];
    assert_eq!(after_verify.len(), 3);
    assert!(after_verify[0].starts_with("GET "));
    for (request, path) in after_verify[1..].iter().zip(["/bkt/a", "/bkt/b"]) {
        assert!(request.starts_with("HEAD "));
        assert_eq!(request_path(request), Some(path));
    }
}

/// One-level vs recursive listing: the flat call sends `delimiter=/`,
/// the recursive call omits it, and marker folding shapes the flat page
/// (DirectoryMarker + File + DirectoryInferred). The single canned body
/// serves both calls, so the level distinction is proven at the wire.
async fn drive_list_one_level_vs_recursive(scenario: &Scenario) -> ScenarioReport {
    let (layer, server, _verify_hits) = credentialed_layer("200 OK", LIST_BODY).await;
    let prefix = address::parse("s3://bkt/").unwrap();
    let flat = match collect_listing(&layer, prefix.clone(), ListOptions::default()).await {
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
    let recursive = match collect_listing(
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
        .any(|item| item.address.as_str() == "s3://bkt/team/file.txt")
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
    let (layer, _server, _verify_hits) = credentialed_layer("200 OK", LIST_STREAM_BODY).await;
    // Keep the provider's injectable scripted transport while forcing this
    // scenario through the same producer/consumer v17 slot bridge as a
    // cross-image plugin handle. The loaded test-plugin suite separately owns
    // dlopen and staged-cdylib freshness coverage.
    let handle = ovstorage_plugin::thunks_v2::export_handle(layer);
    let layer: LayerHandle =
        ovstorage_plugin::consume_v2::ForeignVtableLayer::from_handle(handle, None)
            .expect("import S3 layer through the foreign vtable bridge");
    scenario
        .drive_list_stream_parity_and_cancel(layer.as_ref(), address::parse("s3://bkt/").unwrap())
        .await
}

/// `IfDestExists::Fail` against an existing destination surfaces exactly
/// `AlreadyExists`: the canned 412 stands in for the
/// `If-None-Match: *` refusal, and the wire proves the header was sent.
async fn drive_write_no_overwrite_existing(scenario: &Scenario) -> ScenarioReport {
    let (layer, server, verify_hits) = credentialed_layer(
        "412 Precondition Failed",
        &s3_error_body("PreconditionFailed"),
    )
    .await;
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
            if server.hits() != verify_hits + 1 {
                return fail(
                    scenario,
                    "no-overwrite write must be exactly one PutObject RPC".into(),
                );
            }
            let raw = server.requests();
            if !raw[verify_hits]
                .to_ascii_lowercase()
                .contains("if-none-match: *")
            {
                return fail(
                    scenario,
                    format!(
                        "no-overwrite write must send If-None-Match: *: {}",
                        raw[verify_hits]
                    ),
                );
            }
            pass(scenario)
        }
        Err(err) => fail(
            scenario,
            format!(
                "expected AlreadyExists on the no-overwrite refusal, got {:?}: {err}",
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

/// A stale `IfDestExists::MatchEtag` against an existing object is refused
/// with `PreconditionFailed` carrying `ErrorContext::Identity`, and commits
/// nothing. The script is what S3 answers: `200` with the stored `ETag` for
/// the seeding PutObject, then `412 PreconditionFailed` without an `ETag`
/// header for the guarded one, so the context reports `new_etag: None`.
/// Nothing is committed because the one request after the seed is the
/// PutObject carrying `If-Match`, which the store evaluates together with the
/// commit, and no request follows the refusal.
async fn drive_write_if_match_stale(scenario: &Scenario) -> ScenarioReport {
    let server = ScriptedHttpServer::spawn_sequence(vec![
        // The connection verify.
        Some(CannedHttpResponse::xml("200 OK", EMPTY_LIST_BODY)),
        Some(CannedHttpResponse::new("200 OK", "").with_header("ETag", "\"seeded\"")),
        Some(CannedHttpResponse::xml(
            "412 Precondition Failed",
            s3_error_body("PreconditionFailed"),
        )),
    ]);
    let (layer, server, verify_hits) = credentialed_layer_with_server(server).await;
    let target = object_address("guarded.txt");
    match layer.root_info_for(&target, &Extensions::new(), None).await {
        Ok(root) if root.capabilities.supports_if_match_write => {}
        Ok(_) => {
            return fail(
                scenario,
                "credentialed s3 must advertise supports_if_match_write".into(),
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
    if seeded.info.etag.as_deref() != Some("seeded") {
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
                    if_dest: IfDestExists::MatchEtag("stale".into()),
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
            !request.starts_with("PUT ") || request_path(request) != Some("/bkt/guarded.txt")
        })
    {
        return fail(
            scenario,
            format!(
                "the seed and the refused write must each be exactly one PutObject of the \
                 key, with nothing after the refusal: {after_verify:?}"
            ),
        );
    }
    if !request_has_header(&after_verify[1], "If-Match", "\"stale\"") {
        return fail(
            scenario,
            format!(
                "the guarded write must send If-Match: \"stale\": {}",
                after_verify[1]
            ),
        );
    }
    pass(scenario)
}

/// A store that drops CopyObject destination conditionals would accept the
/// copy. `IfDestExists::Fail` must detect the existing destination via HEAD
/// and return `AlreadyExists` without overwriting it or deleting the source.
async fn drive_rename_no_overwrite_existing(scenario: &Scenario) -> ScenarioReport {
    let server = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::xml("200 OK", EMPTY_LIST_BODY)),
        Some(CannedHttpResponse::new("200 OK", "").with_header("ETag", "\"existing\"")),
        Some(CannedHttpResponse::xml(
            "200 OK",
            "<CopyObjectResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             <ETag>\"copied\"</ETag>\
             <LastModified>2026-01-01T00:00:00.000Z</LastModified></CopyObjectResult>",
        )),
    ]);
    let (layer, server, verify_hits) = credentialed_layer_with_server(server).await;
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
                    "the refused rename must be exactly one destination HEAD RPC".into(),
                );
            }
            let raw = server.requests();
            if !raw[verify_hits].starts_with("HEAD ")
                || request_target(&raw[verify_hits]) != Some("/bkt/move-dst.txt")
            {
                return fail(
                    scenario,
                    format!(
                        "the refused rename must HEAD the destination: {}",
                        raw[verify_hits]
                    ),
                );
            }
            if raw[verify_hits..]
                .iter()
                .any(|request| request.starts_with("PUT ") || request.starts_with("DELETE "))
            {
                return fail(
                    scenario,
                    "the refused rename must leave the destination and source untouched".into(),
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

/// Capability self-gate: s3 advertises no native metadata patch
/// (`supports_native_metadata_patch=false`), and without the explicit
/// rewrite-emulation opt-in the backend refuses `update_metadata` with a
/// typed `Unsupported` before touching the wire.
async fn drive_gate_update_metadata(scenario: &Scenario) -> ScenarioReport {
    let (layer, server, verify_hits) = credentialed_layer("200 OK", EMPTY_LIST_BODY).await;
    let outcome = layer
        .update_metadata(
            Request::new(UpdateMetadataRequest {
                address: object_address("obj.txt"),
                options: UpdateMetadataOptions::default(),
            }),
            None,
        )
        .await;
    match outcome {
        Err(err) if err.code() == ErrorCode::Unsupported => {
            if server.hits() != verify_hits {
                return fail(
                    scenario,
                    "gated update_metadata must not reach the wire".into(),
                );
            }
            pass(scenario)
        }
        Err(err) => fail(
            scenario,
            format!("expected Unsupported, got {:?}: {err}", err.code()),
        ),
        Ok(info) => fail(
            scenario,
            format!("update_metadata unexpectedly succeeded: {info:?}"),
        ),
    }
}

/// Capability self-gate: without `sqs_queue_url` s3 does not advertise
/// `supports_watch_directory`, and `watch_directory` refuses locally with
/// a typed `Unsupported` before any SQS RPC.
async fn drive_gate_watch_directory(scenario: &Scenario) -> ScenarioReport {
    let (layer, server, verify_hits) = credentialed_layer("200 OK", EMPTY_LIST_BODY).await;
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

/// Read-only connection: an anonymous s3 connection advertises the read side
/// of the capability set and none of the mutation bits, and its backend has no
/// signing client — `write` is rejected by the owning backend with a typed
/// `Unsupported` and zero RPCs (verify is also skipped for anonymous).
async fn drive_readonly_rejects_mutations(scenario: &Scenario) -> ScenarioReport {
    let server = spawn_scripted_server("200 OK", EMPTY_LIST_BODY);
    let layer = empty_layer().await;
    let connection = add(
        &layer,
        connection_request("bkt", server.endpoint(), SecretBundle::default()),
    )
    .await;
    if !matches!(connection.auth_state, ConnectionAuthState::Anonymous) {
        return fail(
            scenario,
            format!(
                "expected Anonymous auth state, got {:?}",
                connection.auth_state
            ),
        );
    }
    let outcome = layer
        .write(
            Request::new(WriteRequest {
                address: object_address("blocked.txt"),
                body: Body::Bytes(Vec::new()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await;
    match outcome {
        Err(err) if err.code() == ErrorCode::Unsupported => {
            if server.hits() != 0 {
                return fail(
                    scenario,
                    "read-only rejection must not reach the wire".into(),
                );
            }
            pass(scenario)
        }
        Err(err) => fail(
            scenario,
            format!("expected Unsupported on write, got {:?}: {err}", err.code()),
        ),
        Ok(result) => fail(
            scenario,
            format!("anonymous write unexpectedly succeeded: {:?}", result.info),
        ),
    }
}

// === Cross-prefix no-split watch driver ===

/// An S3 backend (one connection) wired to the gated SQS mock, holding
/// real credentials so `watch_directory` is admitted (not
/// `AuthRequired`/`Unsupported`).
fn watch_backend(queue_url: &str) -> S3Backend {
    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String("bkt".into()));
    config.insert("region".into(), ConfigValue::String("us-east-1".into()));
    config.insert(
        "sqs_queue_url".into(),
        ConfigValue::String(queue_url.into()),
    );
    config.insert("sqs_max_messages".into(), ConfigValue::Int(10));
    config.insert("sqs_wait_seconds".into(), ConfigValue::Int(1));
    config.insert("sqs_visibility_timeout".into(), ConfigValue::Int(30));
    let parsed = ovstorage_plugin_s3::__test_only_parse_config(&config).expect("parse config");
    let credentials = AwsCredentials {
        access_key_id: "AKIATESTFIXTURE".into(),
        secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
        session_token: None,
    };
    S3Backend::with_credentials(parsed, credentials).expect("backend init")
}

fn watch_target(prefix: &str) -> ResolvedTarget {
    ResolvedTarget {
        backend_id: BackendId("s3:s3://bkt/".into()),
        resolved_address: address::parse(&format!("s3://bkt/{prefix}")).unwrap(),
    }
}

/// The object address an `Object` change event carries, if any (non-object
/// events — e.g. `Lapsed` — return `None`).
fn event_address(event: &BackendChangeEvent) -> Option<String> {
    match event {
        BackendChangeEvent::Object { address, .. } => Some(address.as_str().to_string()),
        _ => None,
    }
}

/// Read the next stream item, bounded by `timeout`. On timeout, cancel the
/// watcher (unblocking the parked `next()`) and report end-of-stream, so a
/// starved watcher yields `None` instead of hanging the conformance pass.
async fn read_next(
    stream: BackendChangeStream,
    cancel: &CancellationToken,
    timeout: Duration,
) -> (
    Option<BackendChangeStream>,
    Option<ovstorage_plugin::Result<BackendChangeEvent>>,
) {
    let mut handle = tokio::task::spawn_blocking(move || {
        let mut stream = stream;
        let item = stream.next();
        (stream, item)
    });
    match tokio::time::timeout(timeout, &mut handle).await {
        Ok(joined) => {
            let (stream, item) = joined.expect("blocking next() task panicked");
            match item {
                Some(event) => (Some(stream), Some(event)),
                None => (None, None),
            }
        }
        Err(_elapsed) => {
            cancel.cancel();
            // Bound the post-cancel drain: a wedged cancellation must not hang
            // the read. If the blocking next() does not unpark, detach it.
            match tokio::time::timeout(Duration::from_secs(2), &mut handle).await {
                Ok(joined) => {
                    let _ = joined.expect("blocking next() task panicked after cancel");
                }
                Err(_) => handle.abort(),
            }
            (None, None)
        }
    }
}

/// Drain every object-event address a watcher delivers within its window,
/// expecting `expected` object events. Returns `Err(reason)` on a terminal
/// upstream error OR on any non-object event (e.g. `Lapsed`): a gap means
/// events were lost, which must FAIL the "none lost" scenario rather than be
/// silently discarded.
async fn collect_addresses(
    stream: BackendChangeStream,
    cancel: &CancellationToken,
    label: &str,
    expected: usize,
) -> Result<Vec<String>, String> {
    // A generous per-event bound tolerates slow CI scheduling so a
    // slow-to-arrive event is not misread as missing. Once the expected count
    // is reached, only a short quiet window is needed to confirm the stream is
    // idle (and to catch any over-delivery), without inflating the wait.
    const PER_EVENT: Duration = Duration::from_secs(5);
    const QUIET_WINDOW: Duration = Duration::from_millis(400);

    let mut addresses = Vec::new();
    let mut stream = Some(stream);
    while let Some(current) = stream.take() {
        let wait = if addresses.len() < expected {
            PER_EVENT
        } else {
            QUIET_WINDOW
        };
        let (next_stream, item) = read_next(current, cancel, wait).await;
        match item {
            Some(Ok(event)) => match event_address(&event) {
                Some(address) => {
                    addresses.push(address);
                    stream = next_stream;
                }
                None => {
                    return Err(format!(
                        "{label} watcher saw a non-object change event (a Lapsed/gap \
                         signals lost events, failing the none-lost scenario): {event:?}"
                    ));
                }
            },
            Some(Err(err)) => {
                return Err(format!("{label} watcher saw a terminal error: {err}"));
            }
            None => break,
        }
    }
    addresses.sort();
    Ok(addresses)
}

/// Three watches on ONE connection: W1 `root/a/`, W2 `root/b/` (disjoint),
/// W3 `root/` recursive (overlaps both). After all are open, one batch
/// carrying an `a/` and a `b/` event is released to exactly one physical
/// SQS receiver. The MUST: W1 gets only its `a/`, W2 only its `b/`, W3
/// both, none lost. Pre-adoption (one consumer per `watch_directory` call)
/// the transports cannibalize — the batch reaches a single watcher and the
/// others starve — so this driver reports `Failed`. Post-adoption
/// (self-coalescing) it passes.
async fn drive_watch_concurrent_cross_prefix_no_split(scenario: &Scenario) -> ScenarioReport {
    let a_event = "s3://bkt/root/a/x.txt".to_string();
    let b_event = "s3://bkt/root/b/y.txt".to_string();
    let fixture = GatedSqsFixture::new(vec![SqsMessageSpec::new(
        "m-cross",
        "rh-cross",
        notification_body(&["root/a/x.txt", "root/b/y.txt"]),
    )]);
    let backend = watch_backend(fixture.queue_url());

    let recursive = WatchDirectoryOptions {
        recursive: true,
        ..WatchDirectoryOptions::default()
    };

    let cancel_a = CancellationToken::new();
    let cancel_b = CancellationToken::new();
    let cancel_c = CancellationToken::new();

    // S3 ignores `opts.poll_interval`; the coalescer negotiates over the
    // connection's `sqs_wait_seconds` (1s here).
    let cadence = Duration::from_secs(1);
    let w1 = match backend
        .watch_directory(
            watch_target("root/a/"),
            recursive.clone(),
            cadence,
            Some(cancel_a.clone()),
        )
        .await
    {
        Ok(stream) => stream,
        Err(err) => return fail(scenario, format!("W1 watch_directory failed: {err}")),
    };
    let w2 = match backend
        .watch_directory(
            watch_target("root/b/"),
            recursive.clone(),
            cadence,
            Some(cancel_b.clone()),
        )
        .await
    {
        Ok(stream) => stream,
        Err(err) => return fail(scenario, format!("W2 watch_directory failed: {err}")),
    };
    let w3 = match backend
        .watch_directory(
            watch_target("root/"),
            recursive.clone(),
            cadence,
            Some(cancel_c.clone()),
        )
        .await
    {
        Ok(stream) => stream,
        Err(err) => return fail(scenario, format!("W3 watch_directory failed: {err}")),
    };

    // Open all watches FIRST, then release exactly one batch to one receiver.
    // A CORRECT coalescer opens exactly ONE physical SQS consumer per
    // connection, so the barrier waits for a single receiver — not one per
    // watch. Pre-adoption, all three watch_directory calls above have already
    // returned (their transports registered), so one delivered batch still
    // deterministically starves >=2 of the 3 watchers (RED); post-adoption a
    // single coalesced consumer fans the batch out to all three (GREEN).
    if !fixture.wait_for_receivers(1, Duration::from_secs(5)) {
        return fail(
            scenario,
            "no watch opened a physical SQS receiver within 5s".into(),
        );
    }
    fixture.open_gate();

    let got_w1 = match collect_addresses(w1, &cancel_a, "W1(root/a/)", 1).await {
        Ok(addresses) => addresses,
        Err(reason) => return fail(scenario, reason),
    };
    let got_w2 = match collect_addresses(w2, &cancel_b, "W2(root/b/)", 1).await {
        Ok(addresses) => addresses,
        Err(reason) => return fail(scenario, reason),
    };
    let got_w3 = match collect_addresses(w3, &cancel_c, "W3(root/ recursive)", 2).await {
        Ok(addresses) => addresses,
        Err(reason) => return fail(scenario, reason),
    };

    let want_w1 = vec![a_event.clone()];
    let want_w2 = vec![b_event.clone()];
    let mut want_w3 = vec![a_event, b_event];
    want_w3.sort();

    // The load-bearing anti-cannibalization invariant: one connection must run
    // exactly ONE physical SQS consumer no matter how many watches it holds.
    let max_receives = fixture.max_concurrent_receives();
    if max_receives != 1 {
        return fail(
            scenario,
            format!(
                "cross-prefix watches opened {max_receives} concurrent SQS consumers; a \
                 self-coalescing connection must run exactly one"
            ),
        );
    }

    if got_w1 == want_w1 && got_w2 == want_w2 && got_w3 == want_w3 {
        return pass(scenario);
    }
    fail(
        scenario,
        format!(
            "cross-prefix watches split the queue (competing-consumer \
             cannibalization): W1(root/a/) got {got_w1:?} want {want_w1:?}, \
             W2(root/b/) got {got_w2:?} want {want_w2:?}, W3(root/ recursive) \
             got {got_w3:?} want {want_w3:?}"
        ),
    )
}

// === Stateful S3 endpoint for the identity sweep ===
//
// Path-style `/bkt/<key>` requests, as the connection's `force_path_style`
// sends them. Every stored body gets a fresh strong ETag, so the same bytes
// written twice still carry distinct identities. Wire semantics:
// GetObject/HeadObject answer `ETag` and honour `If-Match` with 412
// (<https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html>);
// PutObject honours `If-None-Match: *` and `If-Match`
// (<https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html>);
// CopyObject reads the source from `x-amz-copy-source`, honours
// `x-amz-copy-source-if-match`, and answers a `CopyObjectResult` body
// (<https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html>);
// DeleteObject answers 204 whether or not the key existed
// (<https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObject.html>).

/// Objects behind the scripted endpoint: key -> (body, quoted ETag).
#[derive(Default)]
struct S3Objects {
    objects: std::collections::BTreeMap<String, (String, String)>,
    generation: u64,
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

/// Decode an `aws-chunked` body (`<hex-size>;chunk-signature=..\r\n<data>\r\n`
/// frames, ending at a zero-size frame) into its payload.
fn decode_aws_chunked(mut rest: &str) -> String {
    let mut out = String::new();
    while let Some((size_line, after)) = rest.split_once("\r\n") {
        let size = usize::from_str_radix(size_line.split(';').next().unwrap_or("").trim(), 16)
            .unwrap_or(0);
        if size == 0 || after.len() < size {
            break;
        }
        out.push_str(&after[..size]);
        rest = after[size..].strip_prefix("\r\n").unwrap_or(&after[size..]);
    }
    out
}

/// The payload of a raw PutObject request, decoded when the SDK framed it.
fn request_payload(raw: &str) -> String {
    let body = raw.split_once("\r\n\r\n").map_or("", |(_, body)| body);
    if header_value(raw, "content-encoding").is_some_and(|v| v.contains("aws-chunked")) {
        decode_aws_chunked(body)
    } else {
        body.to_owned()
    }
}

impl S3Objects {
    fn next_etag(&mut self) -> String {
        self.generation += 1;
        format!("\"{:032x}\"", self.generation)
    }

    fn precondition_failed(current: Option<&str>) -> CannedHttpResponse {
        let response = CannedHttpResponse::xml(
            "412 Precondition Failed",
            s3_error_body("PreconditionFailed"),
        );
        match current {
            Some(etag) => response.with_header("ETag", etag),
            None => response,
        }
    }

    fn answer(&mut self, raw: &str) -> CannedHttpResponse {
        let method = raw.split_whitespace().next().unwrap_or_default();
        let target = request_target(raw).unwrap_or("/");
        let path = target.split('?').next().unwrap_or(target);
        let Some(key) = path.strip_prefix("/bkt/") else {
            // Bucket-level probes (the connection verify) get an empty listing.
            return CannedHttpResponse::xml("200 OK", EMPTY_LIST_BODY);
        };
        match method {
            // HEAD carries no body on the wire; the scripted server sends the
            // object bytes as the body so Content-Length is the object size.
            "HEAD" => match self.objects.get(key) {
                Some((body, etag)) => CannedHttpResponse::new("200 OK", body.clone())
                    .with_header("ETag", etag.clone()),
                None => CannedHttpResponse::new("404 Not Found", ""),
            },
            "GET" => match self.objects.get(key) {
                None => CannedHttpResponse::xml("404 Not Found", s3_error_body("NoSuchKey")),
                Some((body, etag)) => match header_value(raw, "if-match") {
                    Some(if_match) if if_match != etag => Self::precondition_failed(Some(etag)),
                    _ => CannedHttpResponse::new("200 OK", body.clone())
                        .with_header("ETag", etag.clone()),
                },
            },
            "PUT" => match header_value(raw, "x-amz-copy-source") {
                Some(source) => self.copy(key, source, raw),
                None => self.put(key, raw),
            },
            "DELETE" => {
                let current = self.objects.get(key).map(|(_, etag)| etag.clone());
                match (header_value(raw, "if-match"), current) {
                    (Some(if_match), Some(etag)) if if_match != etag => {
                        Self::precondition_failed(Some(&etag))
                    }
                    _ => {
                        self.objects.remove(key);
                        CannedHttpResponse::new("204 No Content", "")
                    }
                }
            }
            _ => {
                CannedHttpResponse::xml("405 Method Not Allowed", s3_error_body("MethodNotAllowed"))
            }
        }
    }

    fn put(&mut self, key: &str, raw: &str) -> CannedHttpResponse {
        let current = self.objects.get(key).map(|(_, etag)| etag.clone());
        if header_value(raw, "if-none-match") == Some("*") && current.is_some() {
            return Self::precondition_failed(None);
        }
        if let Some(if_match) = header_value(raw, "if-match")
            && Some(if_match) != current.as_deref()
        {
            return Self::precondition_failed(current.as_deref());
        }
        let etag = self.next_etag();
        self.objects
            .insert(key.to_owned(), (request_payload(raw), etag.clone()));
        CannedHttpResponse::xml("200 OK", "").with_header("ETag", etag)
    }

    fn copy(&mut self, dest: &str, source: &str, raw: &str) -> CannedHttpResponse {
        // `x-amz-copy-source` is `/bkt/<key>[?versionId=..]`.
        let source = source.trim_start_matches('/');
        let source = source.strip_prefix("bkt/").unwrap_or(source);
        let source = source.split('?').next().unwrap_or(source);
        let Some((body, source_etag)) = self.objects.get(source).cloned() else {
            return CannedHttpResponse::xml("404 Not Found", s3_error_body("NoSuchKey"));
        };
        if let Some(if_source) = header_value(raw, "x-amz-copy-source-if-match")
            && if_source != source_etag
        {
            return Self::precondition_failed(Some(&source_etag));
        }
        let current = self.objects.get(dest).map(|(_, etag)| etag.clone());
        if header_value(raw, "if-none-match") == Some("*") && current.is_some() {
            return Self::precondition_failed(None);
        }
        if let Some(if_match) = header_value(raw, "if-match")
            && Some(if_match) != current.as_deref()
        {
            return Self::precondition_failed(current.as_deref());
        }
        let etag = self.next_etag();
        self.objects.insert(dest.to_owned(), (body, etag.clone()));
        CannedHttpResponse::xml(
            "200 OK",
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                 <CopyObjectResult><LastModified>2026-01-01T00:00:00.000Z</LastModified>\
                 <ETag>{etag}</ETag></CopyObjectResult>"
            ),
        )
    }
}

/// One stateful endpoint and a credentialed connection to it, driven through
/// the shared identity contracts.
async fn drive_identity(scenario: &Scenario) -> ScenarioReport {
    let mut objects = S3Objects::default();
    let server = ScriptedHttpServer::spawn_handler(move |raw| objects.answer(raw));
    let (layer, _server, _) = credentialed_layer_with_server(server).await;
    identity_stack::drive(scenario, layer, object_address("identity.bin"), &()).await
}

// === Registry sweep ===

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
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
            "delete-missing-is-ok" => drive_delete_missing_is_ok(scenario).await,
            "list-one-level-vs-recursive" => drive_list_one_level_vs_recursive(scenario).await,
            "list-entry-fields-match-listing" => {
                drive_list_entry_fields_match_listing(scenario).await
            }
            "list-stream-parity-and-cancel" => drive_list_stream_parity_and_cancel(scenario).await,
            "write-no-overwrite-existing" => drive_write_no_overwrite_existing(scenario).await,
            "write-if-match-stale" => drive_write_if_match_stale(scenario).await,
            "rename-no-overwrite-existing" => drive_rename_no_overwrite_existing(scenario).await,
            "copy-to-self-preserves-content" => runner.skip(
                scenario.name,
                "data preservation on a same-key CopyObject is service-enforced (S3 rejects \
                 it without metadata changes); a canned mock can only echo the test's own \
                 script, proving nothing about the provider",
            ),
            "capability-gate-update-metadata-unsupported" => {
                drive_gate_update_metadata(scenario).await
            }
            "capability-gate-watch-directory-unsupported" => {
                drive_gate_watch_directory(scenario).await
            }
            "watch-concurrent-cross-prefix-no-split" => {
                drive_watch_concurrent_cross_prefix_no_split(scenario).await
            }
            "readonly-connection-rejects-mutations" => {
                drive_readonly_rejects_mutations(scenario).await
            }
            "read-if-match-stale" => drive_identity(scenario).await,
            "read-streamed-empty" => runner.skip(
                scenario.name,
                "s3 read returns ReadResult::Redirect (a presigned URL) only; the plugin never \
                 streams object bytes itself",
            ),
            "metadata-unsupported-not-called" => runner.skip(
                scenario.name,
                "recorder-based negative assertion; expected_calls verification is \
                 test-backend-only",
            ),
            "delete-on-directory-type-mismatch"
            | "delete-directory-on-file-type-mismatch"
            | "list-on-file-type-mismatch"
            | "read-on-directory-type-mismatch" => runner.skip(
                scenario.name,
                "requires DirectoriesReal: s3 is a flat namespace with marker folding \
                 (has_real_directories=false)",
            ),
            "capability-gate-delete-unsupported"
            | "capability-gate-write-redirect-unsupported"
            | "capability-gate-create-directory-unsupported"
            | "capability-gate-delete-directory-unsupported"
            | "capability-gate-list-versions-unsupported" => runner.skip(
                scenario.name,
                "credentialed s3 always advertises this op; there is no unsupported \
                 configuration whose self-gate could be observed",
            ),
            "capability-gate-check-access-unsupported" => runner.skip(
                scenario.name,
                "s3 advertises supports_access_check=true and check_access probes the service \
                 over the wire; no self-gated refusal exists",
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

    // The cross-prefix no-split scenario is a DRIVEN gate: `ConformanceReport::ok()`
    // counts `Skipped` as success, so a skip would silently pass the gate. Assert
    // it is not skipped BEFORE checking `ok()` — a struct variant, so `!=` won't
    // compile and `matches!` is required.
    let cross_prefix = report
        .entries
        .iter()
        .find(|entry| entry.name == "watch-concurrent-cross-prefix-no-split")
        .expect("cross-prefix scenario must be reported");
    assert!(
        !matches!(&cross_prefix.outcome, ScenarioOutcome::Skipped { .. }),
        "cross-prefix watch scenario must be driven, not skipped"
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
            ("capability-gate-check-access-unsupported", OutcomePin::Skip("s3 advertises supports_access_check=true and check_access probes the service over the wire; no self-gated refusal exists")),
            ("capability-gate-create-directory-unsupported", OutcomePin::Skip("credentialed s3 always advertises this op; there is no unsupported configuration whose self-gate could be observed")),
            ("capability-gate-delete-directory-unsupported", OutcomePin::Skip("credentialed s3 always advertises this op; there is no unsupported configuration whose self-gate could be observed")),
            ("capability-gate-delete-unsupported", OutcomePin::Skip("credentialed s3 always advertises this op; there is no unsupported configuration whose self-gate could be observed")),
            ("capability-gate-list-versions-unsupported", OutcomePin::Skip("credentialed s3 always advertises this op; there is no unsupported configuration whose self-gate could be observed")),
            ("capability-gate-update-metadata-unsupported", OutcomePin::Pass),
            ("capability-gate-watch-directory-unsupported", OutcomePin::Pass),
            ("capability-gate-write-redirect-unsupported", OutcomePin::Skip("credentialed s3 always advertises this op; there is no unsupported configuration whose self-gate could be observed")),
            ("compat-gates-v1-capability", OutcomePin::Skip("stable capability-gate scenario; driven in ovstorage's conformance_protocol_slots.rs")),
            ("copy-to-self-preserves-content", OutcomePin::Skip("data preservation on a same-key CopyObject is service-enforced (S3 rejects it without metadata changes); a canned mock can only echo the test's own script, proving nothing about the provider")),
            ("delete-directory-on-file-type-mismatch", OutcomePin::Skip("requires DirectoriesReal: s3 is a flat namespace with marker folding (has_real_directories=false)")),
            ("delete-existing-object", OutcomePin::Pass),
            ("delete-missing-is-ok", OutcomePin::Pass),
            ("delete-on-directory-type-mismatch", OutcomePin::Skip("requires DirectoriesReal: s3 is a flat namespace with marker folding (has_real_directories=false)")),
            ("list-entry-fields-match-listing", OutcomePin::Pass),
            ("list-on-file-type-mismatch", OutcomePin::Skip("requires DirectoriesReal: s3 is a flat namespace with marker folding (has_real_directories=false)")),
            ("list-one-level-vs-recursive", OutcomePin::Pass),
            ("list-stream-parity-and-cancel", OutcomePin::Pass),
            ("materialize-unsupported-without-cache", OutcomePin::Skip("host/wrapper-side protocol-slot contract; driven in ovstorage's conformance_protocol_slots.rs")),
            ("metadata-unsupported-not-called", OutcomePin::Skip("recorder-based negative assertion; expected_calls verification is test-backend-only")),
            ("protocol-slots-pass-through", OutcomePin::Skip("host/wrapper-side protocol-slot contract; driven in ovstorage's conformance_protocol_slots.rs")),
            ("read-if-match-stale", OutcomePin::Pass),
            ("read-on-directory-type-mismatch", OutcomePin::Skip("requires DirectoriesReal: s3 is a flat namespace with marker folding (has_real_directories=false)")),
            ("read-streamed-empty", OutcomePin::Skip("s3 read returns ReadResult::Redirect (a presigned URL) only; the plugin never streams object bytes itself")),
            ("readonly-connection-rejects-mutations", OutcomePin::Pass),
            ("rename-no-overwrite-existing", OutcomePin::Pass),
            ("retry-never-replays-continue-write", OutcomePin::Skip("host/wrapper-side protocol-slot contract; driven in ovstorage's conformance_protocol_slots.rs")),
            ("stat-basic-objectinfo", OutcomePin::Pass),
            ("stat-not-found", OutcomePin::Pass),
            ("pinned-read", OutcomePin::Pass),
            ("byte-cache-outcome", OutcomePin::Pass),
            ("strong-etag-content", OutcomePin::Pass),
            ("watch-concurrent-cross-prefix-no-split", OutcomePin::Pass),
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
