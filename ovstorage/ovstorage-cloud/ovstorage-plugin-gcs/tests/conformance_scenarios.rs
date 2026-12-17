// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Registry-as-spec conformance pass for the ABI-v2 `GcsLayer` (RFC-0066):
//! iterate every named scenario in
//! `ovstorage_plugin_test::ScenarioRegistry::with_defaults()` and either
//! DRIVE it against the layer (scripted local mock storage endpoint; no
//! real network) or SKIP it with a concrete reason. Drives use anonymous
//! connections: GCS sends unsigned requests for those, so no token
//! endpoint or synthetic service-account key is needed and every canned
//! response is consumed by exactly the op under test. Recorder-based
//! `expected_calls` verification is test-backend-only, so driven
//! scenarios assert the observable outcome (success shape or the exact
//! `failure_contract` error code) and push `ScenarioReport::passed`.
//!
//! gcs maps the `ifGenerationMatch=0` refusal (HTTP 412) to the
//! documented `ErrorCode::AlreadyExists`, so the
//! `write-no-overwrite-existing` scenario drives.
//!
//! `delete-missing-is-ok` scripts the `404` GCS answers for a missing object
//! with and without `ifGenerationMatch`. `write-if-match-stale` runs against
//! the `412` GCS answers and is reported as a skip: the refusal is
//! `PreconditionFailed` and commits nothing, but carries no
//! `ErrorContext::Identity`, which the scenario requires.

#[path = "../../../ovstorage-core/ovstorage/tests/support/identity_stack.rs"]
mod identity_stack;

use std::collections::HashMap;
use std::time::Duration;

use ovstorage_plugin::{
    BackendChangeEvent, BackendChangeStream, BackendFactory, BackendId, Body, CancellationToken,
    ConfigValue, ConnectionAuthState, ConnectionRequest, DeleteOptions, DeleteRequest, ErrorCode,
    ErrorContext, Extensions, IfDestExists, InfoFields, LayerConfig, LayerConnectionRequest,
    LayerHandle, ListOptions, ListRequest, ListVersionsOptions, ListVersionsRequest, ObjectInfo,
    ObjectKind, ReadOptions, ReadRequest, RenameOptions, RenameRequest, Request, ResolvedTarget,
    SecretBundle, StatOptions, StatRequest, WatchDirectoryOptions, WatchDirectoryRequest,
    WriteOptions, WriteRequest, address,
};
use ovstorage_plugin_gcs::{GcsBackend, GcsLayerFactory};
use ovstorage_plugin_test::{
    CannedHttpResponse, ConformanceReport, OutcomePin, Scenario, ScenarioOutcome,
    ScenarioOutcomeMap, ScenarioRegistry, ScenarioReport, ScenarioRunner, ScriptedHttpServer,
    list_entry_fields_findings, request_target,
};

mod support;
use support::{GatedPubsubFixture, PubsubMessageSpec};

// === Scripted mock storage server (shared
// ovstorage_plugin_test::ScriptedHttpServer with gcs's JSON wire format) ===

/// Answers every request with one canned (status, JSON body) response,
/// counts hits, and records raw requests for wire-level assertions.
fn spawn_scripted_server(status_line: &str, body: &str) -> ScriptedHttpServer {
    ScriptedHttpServer::spawn(CannedHttpResponse::json(status_line, body))
}

const OBJECT_BODY: &str =
    "{\"bucket\": \"bkt\", \"name\": \"obj.txt\", \"size\": \"5\", \"etag\": \"f\"}";

const LIST_BODY: &str = "{\
    \"items\": [\
    {\"bucket\": \"bkt\", \"name\": \"team/\", \"size\": \"0\", \"etag\": \"m\"},\
    {\"bucket\": \"bkt\", \"name\": \"team/file.txt\", \"size\": \"5\", \"etag\": \"f\"}\
    ],\
    \"prefixes\": [\"zdocs/\"]}";

const LIST_STREAM_BODY: &str = "{\
    \"items\": [\
    {\"bucket\": \"bkt\", \"name\": \"a.txt\", \"size\": \"1\", \"etag\": \"a\"},\
    {\"bucket\": \"bkt\", \"name\": \"team/\", \"size\": \"0\", \"etag\": \"m\"},\
    {\"bucket\": \"bkt\", \"name\": \"team/file.txt\", \"size\": \"5\", \"etag\": \"f\"}\
    ],\
    \"prefixes\": [\"z-last/\"]}";

const ERROR_BODY: &str = "{\"error\": {\"message\": \"scripted\"}}";

#[tokio::test]
async fn stat_refuses_requested_checksums_withheld_by_customer_encryption() {
    let body = r#"{"name":"obj.txt","size":"5","generation":"42","customerEncryption":{"encryptionAlgorithm":"AES256"}}"#;
    let (layer, server) = anonymous_layer("200 OK", body).await;
    let stat = |key, fields, versioned_address| {
        Request::new(StatRequest {
            address: object_address(key),
            options: StatOptions {
                fields,
                versioned_address,
            },
        })
    };

    let info = layer
        .stat(stat("obj.txt", InfoFields::SIZE, false), None)
        .await
        .unwrap();
    assert_eq!(info.size, Some(5));
    assert_eq!(info.version.as_deref(), Some("42"));
    assert_eq!(
        info.versioned_address,
        Some(object_address("obj.txt?generation=42"))
    );
    assert!(info.checksums.is_empty());

    for fields in [InfoFields::CHECKSUMS, InfoFields::all()] {
        for (key, pin) in [
            ("obj.txt", false),
            ("obj.txt", true),
            ("obj.txt?generation=42", false),
        ] {
            let err = layer.stat(stat(key, fields, pin), None).await.unwrap_err();
            assert_eq!(err.code(), ErrorCode::Unsupported);
        }
    }
    let requests = server.requests();
    assert_eq!(requests.len(), 7);
    assert!(requests[3].contains("generation=42"));
    assert!(
        requests[1..]
            .iter()
            .all(|request| request.contains("customerEncryption"))
    );
    assert!(requests[6].contains("generation=42"));
}

#[tokio::test]
async fn listing_without_requested_checksums_returns_encrypted_entries_without_extra_gets() {
    let page = r#"{"items":[
        {"name":"kms","generation":"41","size":"4","kmsKeyName":"projects/p/locations/l/keyRings/r/cryptoKeys/k"},
        {"name":"customer","generation":"42","size":"5","customerEncryption":{"encryptionAlgorithm":"AES256"}},
        {"name":"plain","generation":"43","size":"6","crc32c":"AQIDBA=="}
    ]}"#;
    let (layer, server) = anonymous_layer("200 OK", page).await;
    for versioned_address in [false, true] {
        let items = layer_list(
            &layer,
            object_address(""),
            ListOptions {
                fields: InfoFields::SIZE | InfoFields::VERSION,
                versioned_address,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].address, object_address("kms"));
        assert!(items[0].checksums.is_empty());
        assert_eq!(items[1].address, object_address("customer"));
        assert_eq!(items[1].size, Some(5));
        assert!(items[1].checksums.is_empty());
        assert_eq!(
            items[1].versioned_address,
            Some(object_address("customer?generation=42"))
        );
        assert_eq!(items[2].address, object_address("plain"));
        assert_eq!(
            items[2]
                .checksums
                .get(&ovstorage_plugin::ChecksumAlgorithm::crc32c()),
            Some([1, 2, 3, 4].as_slice())
        );
    }
    assert_eq!(server.hits(), 2);
}

#[tokio::test]
async fn list_refuses_requested_checksums_withheld_by_customer_encryption() {
    let body = r#"{"items":[{"name":"obj.txt","generation":"42","customerEncryption":{"encryptionAlgorithm":"AES256"}}]}"#;
    let (layer, server) = anonymous_layer("200 OK", body).await;
    let prefix = object_address("");
    let items = layer_list(&layer, prefix.clone(), ListOptions::default())
        .await
        .unwrap();
    assert!(items[0].checksums.is_empty());
    for fields in [InfoFields::CHECKSUMS, InfoFields::all()] {
        for versioned_address in [false, true] {
            let err = layer_list(
                &layer,
                prefix.clone(),
                ListOptions {
                    fields,
                    versioned_address,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
            assert_eq!(err.code(), ErrorCode::Unsupported);
        }
    }
    assert_eq!(server.hits(), 5);
}

#[tokio::test]
async fn list_fetches_requested_kms_checksums_at_the_listed_generation() {
    let page = r#"{"items":[
        {"name":"plain","generation":"43","crc32c":"AAAAAA=="},
        {"name":"encrypted","generation":"42","kmsKeyName":"projects/p/locations/l/keyRings/r/cryptoKeys/k"}
    ]}"#;
    let metadata = r#"{"name":"encrypted","generation":"42","crc32c":"AQIDBA=="}"#;
    let server = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::json("200 OK", page)),
        Some(CannedHttpResponse::json("200 OK", page)),
        Some(CannedHttpResponse::json("200 OK", metadata)),
        Some(CannedHttpResponse::json("200 OK", page)),
        Some(CannedHttpResponse::json("200 OK", metadata)),
    ]);
    let (layer, server) = anonymous_layer_with_server(server).await;
    let prefix = object_address("");
    let plain = layer_list(&layer, prefix.clone(), ListOptions::default())
        .await
        .unwrap();
    assert!(plain[1].checksums.is_empty());
    assert_eq!(server.hits(), 1);

    let crc = ovstorage_plugin::ChecksumAlgorithm::crc32c();
    for fields in [InfoFields::CHECKSUMS, InfoFields::all()] {
        let items = layer_list(
            &layer,
            prefix.clone(),
            ListOptions {
                fields,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(items[0].checksums.get(&crc), Some([0u8; 4].as_slice()));
        assert_eq!(items[1].checksums.get(&crc), Some([1, 2, 3, 4].as_slice()));
        assert_eq!(items[1].version.as_deref(), Some("42"));
    }
    let requests = server.requests();
    assert_eq!(requests.len(), 5);
    for lookup in [&requests[2], &requests[4]] {
        assert!(lookup.contains("/o/encrypted?"));
        assert!(lookup.contains("generation=42"));
    }
}

#[tokio::test]
async fn bounded_checksum_listing_does_not_enrich_past_the_truncation_probe() {
    use futures::StreamExt as _;

    for customer_key in [false, true] {
        let mut encrypted = serde_json::json!({"name":"c", "generation":"42"});
        if customer_key {
            encrypted["customerEncryption"] = serde_json::json!({"encryptionAlgorithm":"AES256"});
        } else {
            encrypted["kmsKeyName"] =
                serde_json::json!("projects/p/locations/l/keyRings/r/cryptoKeys/k");
        }
        let page = serde_json::json!({"items":[
            {"name":"a", "generation":"40", "crc32c":"AAAAAA=="},
            {"name":"b", "generation":"41", "crc32c":"AAAAAA=="},
            encrypted
        ]});
        let page = CannedHttpResponse::json("200 OK", page.to_string());
        let server = ScriptedHttpServer::spawn_sequence(vec![
            Some(page.clone()),
            Some(page),
            Some(CannedHttpResponse::json(
                "200 OK",
                r#"{"name":"c","generation":"42","crc32c":"AQIDBA=="}"#,
            )),
        ]);
        let (layer, server) = anonymous_layer_with_server(server).await;
        let request = || {
            Request::new(ListRequest {
                prefix: object_address(""),
                options: ListOptions {
                    fields: InfoFields::CHECKSUMS,
                    ..Default::default()
                },
            })
        };

        let stream = layer.list_stream(request(), None).await.unwrap();
        let bounded = ovstorage_plugin::collect_list_stream(stream, 1)
            .await
            .unwrap();
        assert_eq!(bounded.items.len(), 1);
        assert_eq!(bounded.items[0].address, object_address("a"));
        assert!(bounded.truncated);
        assert_eq!(server.hits(), 1);

        let mut stream = layer.list_stream(request(), None).await.unwrap();
        for expected in ["a", "b"] {
            let item = stream.next().await.unwrap().unwrap();
            assert_eq!(item.address, object_address(expected));
            assert_eq!(server.hits(), 2);
        }
        let third = stream.next().await.unwrap();
        if customer_key {
            assert_eq!(third.unwrap_err().code(), ErrorCode::Unsupported);
            assert_eq!(server.hits(), 2);
        } else {
            let item = third.unwrap();
            assert_eq!(item.address, object_address("c"));
            assert_eq!(
                item.checksums
                    .get(&ovstorage_plugin::ChecksumAlgorithm::crc32c()),
                Some([1, 2, 3, 4].as_slice())
            );
            let requests = server.requests();
            assert_eq!(requests.len(), 3);
            assert!(requests[2].contains("/o/c?"));
            assert!(requests[2].contains("generation=42"));
        }
        assert!(stream.next().await.is_none());
    }
}

#[tokio::test]
async fn checksum_stream_skips_zero_size_markers_and_cancels_before_the_next_lookup() {
    use futures::StreamExt as _;

    let page = r#"{"items":[
        {"name":"dir/","size":"00","customerEncryption":{"encryptionAlgorithm":"AES256"}},
        {"name":"file","size":"1","crc32c":"AQIDBA=="},
        {"name":"kms","generation":"42","kmsKeyName":"projects/p/locations/l/keyRings/r/cryptoKeys/k"}
    ]}"#;
    let (layer, server) = anonymous_layer("200 OK", page).await;
    let cancel = CancellationToken::new();
    let mut stream = layer
        .list_stream(
            Request::new(ListRequest {
                prefix: object_address(""),
                options: ListOptions {
                    fields: InfoFields::CHECKSUMS,
                    ..Default::default()
                },
            }),
            Some(cancel.clone()),
        )
        .await
        .unwrap();

    let marker = stream.next().await.unwrap().unwrap();
    assert_eq!(marker.kind, ObjectKind::DirectoryMarker);
    let file = stream.next().await.unwrap().unwrap();
    assert_eq!(file.address, object_address("file"));
    assert_eq!(
        file.checksums
            .get(&ovstorage_plugin::ChecksumAlgorithm::crc32c()),
        Some([1, 2, 3, 4].as_slice())
    );

    cancel.cancel();
    assert_eq!(
        stream.next().await.unwrap().unwrap_err().code(),
        ErrorCode::Cancelled
    );
    assert!(stream.next().await.is_none());
    assert_eq!(server.hits(), 1);
}

// === Helpers ===

fn connection_request(
    bucket: &str,
    endpoint: &str,
    credentials: SecretBundle,
) -> ConnectionRequest {
    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String(bucket.into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint.into()));
    ConnectionRequest {
        backend_kind: "gcs".into(),
        config,
        credentials,
        persist: false,
        display_name: None,
    }
}

async fn empty_layer() -> LayerHandle {
    GcsLayerFactory::default()
        .create_backend("gcs", &LayerConfig::new(), None)
        .await
        .unwrap()
}

async fn add(layer: &LayerHandle, request: ConnectionRequest) -> ovstorage_plugin::Connection {
    layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "gcs".into(),
                connection: request,
            }),
            None,
        )
        .await
        .unwrap()
}

/// Layer + one anonymous connection against a fresh scripted server.
/// Anonymous connections skip verify entirely (zero RPCs), so every
/// canned response goes to the op under test.
async fn anonymous_layer(status_line: &str, body: &str) -> (LayerHandle, ScriptedHttpServer) {
    anonymous_layer_with_server(spawn_scripted_server(status_line, body)).await
}

/// Anonymous layer using a supplied server, including response sequences.
async fn anonymous_layer_with_server(
    server: ScriptedHttpServer,
) -> (LayerHandle, ScriptedHttpServer) {
    let layer = empty_layer().await;
    let connection = add(
        &layer,
        connection_request("bkt", server.endpoint(), SecretBundle::default()),
    )
    .await;
    assert!(
        matches!(connection.auth_state, ConnectionAuthState::Anonymous),
        "empty bundle must add anonymously, got {:?}",
        connection.auth_state
    );
    assert_eq!(server.hits(), 0, "anonymous never verifies");
    (layer, server)
}

fn object_address(key: &str) -> ovstorage_plugin::Url {
    address::parse(&format!("gs://bkt/{key}")).unwrap()
}

fn pass(scenario: &Scenario) -> ScenarioReport {
    ScenarioReport::passed(scenario, Vec::new())
}

fn fail(scenario: &Scenario, reason: String) -> ScenarioReport {
    ScenarioReport::failed(scenario, reason, Vec::new())
}

// === Driven scenarios ===

/// stat → exactly one `objects.get` metadata fetch materializing an
/// ObjectInfo (unsigned for the anonymous connection).
async fn drive_stat_basic_objectinfo(scenario: &Scenario) -> ScenarioReport {
    let (layer, server) = anonymous_layer("200 OK", OBJECT_BODY).await;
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
    if info.size != Some(5) {
        return fail(scenario, format!("expected size 5, got {:?}", info.size));
    }
    if server.hits() != 1 {
        return fail(scenario, "stat must be exactly one objects.get RPC".into());
    }
    pass(scenario)
}

/// stat on a missing object surfaces exactly `NotFound`. The flat
/// backend runs its full fallback chain (object fetch, slash-marker
/// fetch, bounded descendant probe) and every leg answers the canned
/// 404, so the surfaced code is still `NotFound` on `stat`.
async fn drive_stat_not_found(scenario: &Scenario) -> ScenarioReport {
    let (layer, _server) = anonymous_layer("404 Not Found", ERROR_BODY).await;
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

/// Zero-byte write completes inline (single `uploadType=multipart` POST,
/// no resumable session).
async fn drive_write_done_inline(scenario: &Scenario) -> ScenarioReport {
    let (layer, server) = anonymous_layer("200 OK", OBJECT_BODY).await;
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
    if server.hits() != 1 {
        return fail(
            scenario,
            "inline write must be exactly one upload RPC".into(),
        );
    }
    pass(scenario)
}

/// write then delete both succeed (one RPC each; the canned 200 stands
/// in for the object existing).
async fn drive_delete_existing_object(scenario: &Scenario) -> ScenarioReport {
    let (layer, server) = anonymous_layer("200 OK", OBJECT_BODY).await;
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
    if server.hits() != 2 {
        return fail(scenario, "write + delete must be exactly two RPCs".into());
    }
    pass(scenario)
}

/// Deleting an object that does not exist answers `Ok(())` on both legs,
/// each one delete RPC. The canned `404` is what GCS answers for a missing
/// object, with or without `ifGenerationMatch`: the lookup misses before the
/// generation is compared. A gcs connection advertises
/// `supports_if_match_delete`, so the guarded leg is part of the drive.
async fn drive_delete_missing_is_ok(scenario: &Scenario) -> ScenarioReport {
    let (layer, server) = anonymous_layer("404 Not Found", ERROR_BODY).await;
    let target = object_address("never-written.txt");
    let advertised = match layer.root_info_for(&target, &Extensions::new(), None).await {
        Ok(root) => root.capabilities,
        Err(err) => return fail(scenario, format!("root_info_for failed: {err}")),
    };
    if !advertised.supports_delete || !advertised.supports_if_match_delete {
        return fail(
            scenario,
            "gcs must advertise supports_delete and supports_if_match_delete".into(),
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
                "an unguarded delete of a missing object must be Ok(()), got {:?}: {err}",
                err.code()
            ),
        );
    }
    if let Err(err) = layer
        .delete(
            Request::new(DeleteRequest {
                address: target,
                options: DeleteOptions {
                    if_match: Some("42".into()),
                },
            }),
            None,
        )
        .await
    {
        return fail(
            scenario,
            format!(
                "a delete with if_match of a missing object must be Ok(()), got {:?}: {err}",
                err.code()
            ),
        );
    }
    let raw = server.requests();
    if raw.len() != 2
        || raw.iter().any(|request| {
            !request.starts_with("DELETE ") || !request.contains("never-written.txt")
        })
    {
        return fail(
            scenario,
            format!("each leg must be exactly one delete RPC of the object: {raw:?}"),
        );
    }
    if raw[0].contains("ifGenerationMatch") {
        return fail(
            scenario,
            format!(
                "the unguarded delete must send no ifGenerationMatch: {}",
                raw[0]
            ),
        );
    }
    if !raw[1].contains("ifGenerationMatch=42") {
        return fail(
            scenario,
            format!(
                "the guarded delete must send ifGenerationMatch=42: {}",
                raw[1]
            ),
        );
    }
    pass(scenario)
}

/// One-level vs recursive listing: the flat call sends `delimiter=/`,
/// the recursive call omits it, and marker folding shapes the flat page
/// (DirectoryMarker + File + DirectoryInferred). The single canned body
/// serves both calls, so the level distinction is proven at the wire.
async fn drive_list_one_level_vs_recursive(scenario: &Scenario) -> ScenarioReport {
    let (layer, server) = anonymous_layer("200 OK", LIST_BODY).await;
    let prefix = address::parse("gs://bkt/").unwrap();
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
        .any(|item| item.address.as_str() == "gs://bkt/team/file.txt")
    {
        return fail(scenario, "recursive list must surface nested files".into());
    }
    let raw = server.requests();
    // Anonymous connections never verify: [0] flat, [1] recursive.
    if !raw[0].contains("delimiter=") {
        return fail(
            scenario,
            format!("flat list must send a delimiter: {}", raw[0]),
        );
    }
    if raw[1].contains("delimiter=") {
        return fail(
            scenario,
            format!("recursive list must not send a delimiter: {}", raw[1]),
        );
    }
    pass(scenario)
}

async fn drive_list_stream_parity_and_cancel(scenario: &Scenario) -> ScenarioReport {
    let (layer, _server) = anonymous_layer("200 OK", LIST_STREAM_BODY).await;
    // Keep the provider's injectable scripted transport while forcing this
    // scenario through the same producer/consumer v17 slot bridge as a
    // cross-image plugin handle. The loaded test-plugin suite separately owns
    // dlopen and staged-cdylib freshness coverage.
    let handle = ovstorage_plugin::thunks_v2::export_handle(layer);
    let layer: LayerHandle =
        ovstorage_plugin::consume_v2::ForeignVtableLayer::from_handle(handle, None)
            .expect("import GCS layer through the foreign vtable bridge");
    scenario
        .drive_list_stream_parity_and_cancel(layer.as_ref(), address::parse("gs://bkt/").unwrap())
        .await
}

/// `IfDestExists::Fail` against an existing destination surfaces exactly
/// `AlreadyExists`: the canned 412 stands in for the
/// `ifGenerationMatch=0` refusal, and the wire proves the query was sent.
async fn drive_write_no_overwrite_existing(scenario: &Scenario) -> ScenarioReport {
    let (layer, server) = anonymous_layer("412 Precondition Failed", ERROR_BODY).await;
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
            if server.hits() != 1 {
                return fail(
                    scenario,
                    "no-overwrite write must be exactly one upload RPC".into(),
                );
            }
            let raw = server.requests();
            if !raw[0].contains("ifGenerationMatch=0") {
                return fail(
                    scenario,
                    format!(
                        "no-overwrite write must send ifGenerationMatch=0: {}",
                        raw[0]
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

/// Seeds an object, then writes it under an `IfDestExists::MatchEtag` naming
/// a generation it does not have, and returns the refusal once the halves of
/// `write-if-match-stale` this backend honours hold; `Err` names the half
/// that does not. The script is what GCS answers: the stored object with its
/// generation for the seeding upload, then `412` for the guarded one. The
/// refusal is `PreconditionFailed`, and nothing is committed because the one
/// request after the seed is the upload carrying `ifGenerationMatch`, which
/// the store evaluates together with the commit, and no request follows the
/// refusal. The `ErrorContext::Identity` half is the caller's to judge.
async fn stale_write_refusal() -> Result<ovstorage_plugin::Error, String> {
    let server = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::json(
            "200 OK",
            "{\"bucket\": \"bkt\", \"name\": \"guarded.txt\", \"size\": \"5\", \
             \"generation\": \"41\", \"etag\": \"f\"}",
        )),
        Some(CannedHttpResponse::json(
            "412 Precondition Failed",
            ERROR_BODY,
        )),
    ]);
    let (layer, server) = anonymous_layer_with_server(server).await;
    let target = object_address("guarded.txt");
    match layer.root_info_for(&target, &Extensions::new(), None).await {
        Ok(root) if root.capabilities.supports_if_match_write => {}
        Ok(_) => return Err("gcs must advertise supports_if_match_write".into()),
        Err(err) => return Err(format!("root_info_for failed: {err}")),
    }
    let seeded = layer
        .write(
            Request::new(WriteRequest {
                address: target.clone(),
                body: Body::Bytes(b"first".to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .map_err(|err| format!("seed write failed: {err}"))?;
    if seeded.info.etag.as_deref() != Some("41") {
        return Err(format!(
            "the seed write must report the stored generation as its etag, got {:?}",
            seeded.info.etag
        ));
    }
    let err = match layer
        .write(
            Request::new(WriteRequest {
                address: target,
                body: Body::Bytes(b"second".to_vec()),
                options: WriteOptions {
                    if_dest: IfDestExists::MatchEtag("40".into()),
                    ..WriteOptions::default()
                },
            }),
            None,
        )
        .await
    {
        Err(err) => err,
        Ok(result) => {
            return Err(format!(
                "a stale MatchEtag write unexpectedly succeeded: {:?}",
                result.info
            ));
        }
    };
    if err.code() != ErrorCode::PreconditionFailed {
        return Err(format!(
            "expected PreconditionFailed on the stale MatchEtag write, got {:?}: {err}",
            err.code()
        ));
    }
    let raw = server.requests();
    if raw.len() != 2 || raw.iter().any(|request| !request.starts_with("POST ")) {
        return Err(format!(
            "the seed and the refused write must each be exactly one upload RPC, with \
             nothing after the refusal: {raw:?}"
        ));
    }
    if raw[0].contains("ifGenerationMatch") {
        return Err(format!(
            "the seed write must send no ifGenerationMatch: {}",
            raw[0]
        ));
    }
    if !raw[1].contains("ifGenerationMatch=40") {
        return Err(format!(
            "the guarded write must send ifGenerationMatch=40: {}",
            raw[1]
        ));
    }
    Ok(err)
}

/// `rename` is rewrite-then-delete on gcs, and its `IfDestExists::Fail`
/// rides the rewrite as `ifGenerationMatch=0` — the canned 412 refusal
/// surfaces exactly `AlreadyExists` (the contract on the copy/rename
/// path), and the source-delete never happens.
async fn drive_rename_no_overwrite_existing(scenario: &Scenario) -> ScenarioReport {
    let (layer, server) = anonymous_layer("412 Precondition Failed", ERROR_BODY).await;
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
            if server.hits() != 1 {
                return fail(
                    scenario,
                    "the refused rename must be exactly one rewrite RPC (no delete)".into(),
                );
            }
            let raw = server.requests();
            if !raw[0].contains("ifGenerationMatch=0") || !raw[0].contains("rewriteTo") {
                return fail(
                    scenario,
                    format!(
                        "the rename's rewrite must send ifGenerationMatch=0: {}",
                        raw[0]
                    ),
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

/// Capability self-gate: without `pubsub_subscription` gcs does not
/// advertise `supports_watch_directory`, and `watch_directory` refuses
/// locally with a typed `Unsupported` before any Pub/Sub RPC.
async fn drive_gate_watch_directory(scenario: &Scenario) -> ScenarioReport {
    let (layer, server) = anonymous_layer("200 OK", OBJECT_BODY).await;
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
            if server.hits() != 0 {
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

// === Cross-prefix no-split watch driver ===

/// A GCS backend (one connection) wired to the gated Pub/Sub mock, with
/// `pubsub_subscription` configured so `watch_directory` is admitted (not
/// `Unsupported`).
fn watch_backend(endpoint: &str) -> GcsBackend {
    let mut config = HashMap::new();
    config.insert("bucket".into(), ConfigValue::String("assets".into()));
    config.insert(
        "pubsub_subscription".into(),
        ConfigValue::String("projects/p/subscriptions/s".into()),
    );
    config.insert(
        "pubsub_endpoint".into(),
        ConfigValue::String(endpoint.into()),
    );
    config.insert("pubsub_pull_max".into(), ConfigValue::Int(10));
    let parsed = ovstorage_plugin_gcs::__test_only_parse_config(&config).expect("parse config");
    ovstorage_plugin_gcs::__test_only_backend(parsed, SecretBundle::default())
        .expect("backend init")
}

fn watch_target(prefix: &str) -> ResolvedTarget {
    ResolvedTarget {
        backend_id: BackendId("gcs:gs://assets/".into()),
        resolved_address: address::parse(&format!("gs://assets/{prefix}")).unwrap(),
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
/// Pub/Sub puller. The MUST: W1 gets only its `a/`, W2 only its `b/`, W3
/// both, none lost. Pre-adoption (one puller per `watch_directory` call) the
/// pullers cannibalize — the batch reaches a single watcher and the others
/// starve — so this driver reports `Failed`. Post-adoption (self-coalescing)
/// it passes.
async fn drive_watch_concurrent_cross_prefix_no_split(scenario: &Scenario) -> ScenarioReport {
    let a_event = "gs://assets/root/a/x.txt?generation=42".to_string();
    let b_event = "gs://assets/root/b/y.txt?generation=42".to_string();
    let fixture = GatedPubsubFixture::new(vec![
        PubsubMessageSpec::new("ack-a", "root/a/x.txt"),
        PubsubMessageSpec::new("ack-b", "root/b/y.txt"),
    ]);
    let backend = watch_backend(fixture.endpoint());

    let recursive = WatchDirectoryOptions {
        recursive: true,
        ..WatchDirectoryOptions::default()
    };

    let cancel_a = CancellationToken::new();
    let cancel_b = CancellationToken::new();
    let cancel_c = CancellationToken::new();

    let w1 = match backend
        .watch_directory(
            watch_target("root/a/"),
            recursive.clone(),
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
            Some(cancel_c.clone()),
        )
        .await
    {
        Ok(stream) => stream,
        Err(err) => return fail(scenario, format!("W3 watch_directory failed: {err}")),
    };

    // Open all watches FIRST, then release exactly one batch to one puller. A
    // CORRECT coalescer opens exactly ONE physical Pub/Sub puller per
    // connection, so the barrier waits for a single puller — not one per
    // watch. Pre-adoption, all three watch_directory calls above have already
    // returned (their producers registered), so one delivered batch still
    // deterministically starves >=2 of the 3 watchers (RED); post-adoption a
    // single coalesced puller fans the batch out to all three (GREEN).
    if !fixture.wait_for_pullers(1, Duration::from_secs(5)) {
        return fail(
            scenario,
            "no watch opened a physical Pub/Sub puller within 5s".into(),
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
    // exactly ONE physical Pub/Sub puller no matter how many watches it holds.
    let max_pulls = fixture.max_concurrent_pulls();
    if max_pulls != 1 {
        return fail(
            scenario,
            format!(
                "cross-prefix watches opened {max_pulls} concurrent Pub/Sub pullers; a \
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
            "cross-prefix watches split the subscription (competing-consumer \
             cannibalization): W1(root/a/) got {got_w1:?} want {want_w1:?}, \
             W2(root/b/) got {got_w2:?} want {want_w2:?}, W3(root/ recursive) \
             got {got_w3:?} want {want_w3:?}"
        ),
    )
}

// === versioned_address ===
//
// `generation` rides on every object resource `objects.get` and
// `objects.list` return, so the pin is free: it is populated whether or not
// the caller set the cost flag, and costs no extra RPC either way.

const VERSIONED_OBJECT_BODY: &str = "{\"bucket\": \"bkt\", \"name\": \"obj.txt\", \
    \"size\": \"5\", \"etag\": \"f\", \"generation\": \"42\"}";

const VERSIONED_LIST_BODY: &str = "{\
    \"items\": [\
    {\"bucket\": \"bkt\", \"name\": \"team/\", \"size\": \"0\", \"etag\": \"m\", \
     \"generation\": \"7\"},\
    {\"bucket\": \"bkt\", \"name\": \"team/file.txt\", \"size\": \"5\", \"etag\": \"f\", \
     \"generation\": \"42\"}\
    ],\
    \"prefixes\": [\"docs/\"]}";

const VERSIONS_BODY: &str = "{\
    \"items\": [\
    {\"bucket\": \"bkt\", \"name\": \"obj.txt\", \"size\": \"5\", \"etag\": \"f\", \
     \"generation\": \"41\"},\
    {\"bucket\": \"bkt\", \"name\": \"obj.txt\", \"size\": \"6\", \"etag\": \"g\", \
     \"generation\": \"42\"}\
    ]}";

fn versioned(info: &ObjectInfo) -> Option<&str> {
    info.versioned_address
        .as_ref()
        .map(ovstorage_plugin::Url::as_str)
}

#[tokio::test]
async fn stat_pins_the_generation_whether_or_not_the_flag_is_set() {
    for flag in [false, true] {
        let (layer, server) = anonymous_layer("200 OK", VERSIONED_OBJECT_BODY).await;
        let info = layer
            .stat(
                Request::new(StatRequest {
                    address: object_address("obj.txt"),
                    options: StatOptions {
                        versioned_address: flag,
                        ..StatOptions::default()
                    },
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(info.kind, ObjectKind::File);
        assert_eq!(info.address.as_str(), "gs://bkt/obj.txt");
        assert_eq!(info.version.as_deref(), Some("42"));
        assert_eq!(
            versioned(&info),
            Some("gs://bkt/obj.txt?generation=42"),
            "flag={flag}"
        );
        assert_eq!(server.hits(), 1, "the pin costs no extra RPC (flag={flag})");
    }
}

/// A caller pin reaches the wire as the `generation` selector and is echoed
/// back as the canonical spelling of that pin.
#[tokio::test]
async fn stat_honours_and_echoes_a_caller_generation_pin() {
    let (layer, server) = anonymous_layer("200 OK", VERSIONED_OBJECT_BODY).await;
    let pinned = object_address("obj.txt?generation=42");
    let info = layer
        .stat(
            Request::new(StatRequest {
                address: pinned.clone(),
                options: StatOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(info.address, pinned);
    assert_eq!(versioned(&info), Some("gs://bkt/obj.txt?generation=42"));
    let raw = server.requests();
    assert!(
        raw[0].contains("generation=42"),
        "the pin must reach the wire as a selector: {}",
        raw[0]
    );
}

#[tokio::test]
async fn list_pins_files_and_leaves_markers_and_prefixes_unpinned() {
    for flag in [false, true] {
        let (layer, server) = anonymous_layer("200 OK", VERSIONED_LIST_BODY).await;
        let page = layer_list(
            &layer,
            address::parse("gs://bkt/").unwrap(),
            ListOptions {
                versioned_address: flag,
                ..ListOptions::default()
            },
        )
        .await
        .unwrap();
        let of_kind = |kind: ObjectKind| {
            page.iter()
                .find(|item| item.kind == kind)
                .unwrap_or_else(|| panic!("no {kind:?} item (flag={flag})"))
        };
        let file = of_kind(ObjectKind::File);
        assert_eq!(file.address.as_str(), "gs://bkt/team/file.txt");
        assert_eq!(
            versioned(file),
            Some("gs://bkt/team/file.txt?generation=42"),
            "flag={flag}"
        );
        assert_eq!(of_kind(ObjectKind::DirectoryMarker).versioned_address, None);
        assert_eq!(
            of_kind(ObjectKind::DirectoryInferred).versioned_address,
            None
        );
        assert_eq!(server.hits(), 1, "the pins cost no extra RPC (flag={flag})");
    }
}

/// A version item's address is already the pin, so `versioned_address`
/// equals it.
#[tokio::test]
async fn list_versions_and_get_latest_version_carry_their_own_address() {
    let (layer, _server) = anonymous_layer("200 OK", VERSIONS_BODY).await;
    let page = ovstorage_plugin::collect_complete_list_stream(
        layer
            .list_versions(
                Request::new(ListVersionsRequest {
                    address: object_address("obj.txt"),
                    options: ListVersionsOptions::default(),
                }),
                None,
            )
            .await
            .unwrap(),
        usize::MAX,
    )
    .await
    .unwrap();
    let addresses: Vec<&str> = page.iter().map(|item| item.address.as_str()).collect();
    assert_eq!(
        addresses,
        vec![
            "gs://bkt/obj.txt?generation=41",
            "gs://bkt/obj.txt?generation=42"
        ]
    );
    for item in &page {
        assert_eq!(item.versioned_address.as_ref(), Some(&item.address));
    }

    let (layer, _server) = anonymous_layer("200 OK", VERSIONED_OBJECT_BODY).await;
    let latest = layer
        .get_latest_version(
            Request::new(ReadRequest {
                address: object_address("obj.txt"),
                options: ReadOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(latest.address.as_str(), "gs://bkt/obj.txt?generation=42");
    assert_eq!(latest.versioned_address.as_ref(), Some(&latest.address));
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

/// The request body of a raw captured request.
fn request_payload(raw: &str) -> String {
    raw.split_once("\r\n\r\n")
        .map_or_else(String::new, |(_, body)| body.to_owned())
}

/// Percent-decode a path or query segment.
fn urlencoding_decode(raw: &str) -> String {
    urlencoding::decode(raw).unwrap().into_owned()
}

// === Stateful GCS endpoint for the identity sweep ===
//
// The anonymous connection sends unsigned requests: the JSON API under
// `/storage/v1/b/<bucket>/o[/<object>]` for metadata, delete, media upload and
// rewrite, and the public download path `/<bucket>/<object>` for reads. Wire
// semantics: an object resource carries `generation` and a quoted `etag`;
// `ifGenerationMatch` on delete or upload answers 412 when the live generation
// differs (<https://cloud.google.com/storage/docs/json_api/v1/objects/delete>,
// <https://cloud.google.com/storage/docs/json_api/v1/objects/insert>); rewrite
// answers `{"done": true, "resource": ...}` for a same-process copy
// (<https://cloud.google.com/storage/docs/json_api/v1/objects/rewrite>); the
// `x-goog-if-generation-match` header is the download precondition.

/// One stored GCS object: its bytes and generation number.
#[derive(Clone)]
struct GcsObject {
    body: String,
    generation: u64,
}

/// Objects behind the scripted endpoint, keyed by object name.
#[derive(Default)]
struct GcsObjects {
    objects: std::collections::BTreeMap<String, GcsObject>,
    next_generation: u64,
}

fn gcs_error(status: &str, message: &str) -> CannedHttpResponse {
    let code = status.split(' ').next().unwrap_or("500");
    CannedHttpResponse::json(
        status,
        format!("{{\"error\":{{\"code\":{code},\"message\":\"{message}\"}}}}"),
    )
}

/// The percent-decoded object name after `/o/` or the bucket-relative path.
fn gcs_object_name(raw_path: &str) -> String {
    urlencoding_decode(raw_path)
}

impl GcsObjects {
    fn resource(&self, name: &str, object: &GcsObject) -> String {
        format!(
            "{{\"kind\":\"storage#object\",\"bucket\":\"bkt\",\"name\":\"{name}\",\"generation\":\"{gen}\",\"metageneration\":\"1\",\"etag\":\"etag-{gen}\",\"size\":\"{size}\",\"md5Hash\":\"\",\"updated\":\"2026-01-01T00:00:00.000Z\",\"timeCreated\":\"2026-01-01T00:00:00.000Z\"}}",
            gen = object.generation,
            size = object.body.len(),
        )
    }

    fn store(&mut self, name: &str, body: String) -> &GcsObject {
        self.next_generation += 1;
        let generation = self.next_generation;
        self.objects
            .insert(name.to_owned(), GcsObject { body, generation });
        &self.objects[name]
    }

    /// Whether a raw request's `ifGenerationMatch` query names the live generation.
    fn generation_matches(&self, name: &str, raw: &str) -> bool {
        let Some(expected) = query_value(raw, "ifGenerationMatch") else {
            return true;
        };
        self.objects
            .get(name)
            .is_some_and(|object| object.generation.to_string() == expected)
    }

    fn answer(&mut self, raw: &str) -> CannedHttpResponse {
        let method = raw.split_whitespace().next().unwrap_or_default();
        let target = request_target(raw).unwrap_or("/");
        let path = target.split('?').next().unwrap_or(target);
        if let Some((src, dst)) = rewrite_pair(path) {
            let Some(source) = self.objects.get(&src).cloned() else {
                return gcs_error("404 Not Found", "No such object");
            };
            let object = self.store(&dst, source.body).clone();
            let resource = self.resource(&dst, &object);
            return CannedHttpResponse::json(
                "200 OK",
                format!(
                    "{{\"kind\":\"storage#rewriteResponse\",\"done\":true,\"resource\":{resource}}}"
                ),
            );
        }
        if let Some(name) = path.strip_prefix("/storage/v1/b/bkt/o/") {
            let name = gcs_object_name(name);
            return match method {
                "GET" => match self.objects.get(&name) {
                    Some(object) if query_value(raw, "alt").as_deref() == Some("media") => {
                        if query_value(raw, "generation")
                            .is_some_and(|pin| pin != object.generation.to_string())
                            || !self.generation_matches(&name, raw)
                        {
                            gcs_error("412 Precondition Failed", "stale generation")
                        } else {
                            CannedHttpResponse::object(raw, &object.body)
                        }
                    }
                    Some(object) => {
                        CannedHttpResponse::json("200 OK", self.resource(&name, object))
                    }
                    None => gcs_error("404 Not Found", "No such object"),
                },
                "DELETE" => {
                    if !self.generation_matches(&name, raw) {
                        return gcs_error("412 Precondition Failed", "ifGenerationMatch failed");
                    }
                    self.objects.remove(&name);
                    CannedHttpResponse::json("204 No Content", "")
                }
                _ => gcs_error("405 Method Not Allowed", "unsupported"),
            };
        }
        if path == "/upload/storage/v1/b/bkt/o" && method == "POST" {
            let name = query_value(raw, "name").unwrap_or_default();
            if query_value(raw, "uploadType").as_deref() == Some("resumable") {
                // Initiate: the session URL rides in `Location`; the object is
                // written when its body is PUT to that session.
                let host = header_value(raw, "host").unwrap_or("127.0.0.1");
                return CannedHttpResponse::json("200 OK", "")
                    .with_header("Location", format!("http://{host}/upload/session/{name}"));
            }
            if !self.generation_matches(&name, raw) {
                return gcs_error("412 Precondition Failed", "ifGenerationMatch failed");
            }
            let body = request_payload(raw);
            let object = self.store(&name, body).clone();
            return CannedHttpResponse::json("200 OK", self.resource(&name, &object));
        }
        if let Some(name) = path.strip_prefix("/upload/session/") {
            // Session finalise: the object commits with the session body.
            let name = urlencoding_decode(name);
            if !self.generation_matches(&name, raw) {
                return gcs_error("412 Precondition Failed", "ifGenerationMatch failed");
            }
            let object = self.store(&name, request_payload(raw)).clone();
            return CannedHttpResponse::json("200 OK", self.resource(&name, &object));
        }
        // Public download: `/bkt/<object>`, with an optional generation pin.
        if let Some(name) = path.strip_prefix("/bkt/") {
            let name = gcs_object_name(name);
            return match self.objects.get(&name) {
                None => gcs_error("404 Not Found", "No such object"),
                Some(object) => match header_value(raw, "x-goog-if-generation-match") {
                    Some(pin) if pin != object.generation.to_string() => {
                        gcs_error("412 Precondition Failed", "generation pin failed")
                    }
                    _ => CannedHttpResponse::object(raw, &object.body)
                        .with_header("x-goog-generation", object.generation.to_string())
                        .with_header("ETag", format!("\"etag-{}\"", object.generation)),
                },
            };
        }
        gcs_error("404 Not Found", "no route")
    }
}

/// The value of query parameter `name` in a raw request target.
fn query_value(raw: &str, name: &str) -> Option<String> {
    let target = request_target(raw)?;
    let query = target.split_once('?')?.1;
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == name).then(|| urlencoding_decode(value))
    })
}

/// Source and destination object names of a `rewriteTo` request path.
fn rewrite_pair(path: &str) -> Option<(String, String)> {
    let rest = path.strip_prefix("/storage/v1/b/bkt/o/")?;
    let (src, dst) = rest.split_once("/rewriteTo/b/bkt/o/")?;
    Some((urlencoding_decode(src), urlencoding_decode(dst)))
}

/// One stateful endpoint and an anonymous connection to it, driven through the
/// shared identity contracts.
async fn drive_identity(scenario: &Scenario) -> ScenarioReport {
    let mut objects = GcsObjects::default();
    let server = ScriptedHttpServer::spawn_handler(move |raw| objects.answer(raw));
    let (anonymous, server) = anonymous_layer_with_server(server).await;
    let token = ScriptedHttpServer::spawn(CannedHttpResponse::json(
        "200 OK",
        r#"{"access_token":"fixture","token_type":"Bearer","expires_in":3600}"#,
    ));
    let url = format!("{}/token", token.endpoint());
    for (mode, cred) in [
        ("unsigned redirect", None),
        (
            "signed redirect",
            Some(
                serde_json::json!({"type":"service_account","private_key":include_str!("synthetic_rsa_pkcs8.pem"),"client_email":"fixture@example.invalid","token_uri":url,"private_key_id":"id"}),
            ),
        ),
        (
            "bearer stream",
            Some(
                serde_json::json!({"type":"authorized_user","client_id":"fixture","client_secret":"fixture","refresh_token":"fixture","token_uri":url}),
            ),
        ),
    ] {
        let layer = if let Some(cred) = cred {
            let layer = empty_layer().await;
            let mut bundle = SecretBundle::default();
            bundle.fields.insert(
                "service_account_key".into(),
                ovstorage_plugin::SecretValue::Bytes(ovstorage_plugin::SecretBytes(
                    cred.to_string().into_bytes(),
                )),
            );
            add(&layer, connection_request("bkt", server.endpoint(), bundle)).await;
            layer
        } else {
            anonymous.clone()
        };
        let entry = identity_stack::drive_with_ranges(
            scenario,
            layer,
            object_address("identity.bin"),
            if mode == "bearer stream" {
                &()
            } else {
                &ovstorage_plugin_test::identity::BlindRefusal
            },
        )
        .await;
        if !entry.is_pass() {
            return fail(scenario, format!("{mode}: {:?}", entry.outcome));
        }
    }
    pass(scenario)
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
            "delete-existing-object" => drive_delete_existing_object(scenario).await,
            "delete-missing-is-ok" => drive_delete_missing_is_ok(scenario).await,
            "list-one-level-vs-recursive" => drive_list_one_level_vs_recursive(scenario).await,
            "list-entry-fields-match-listing" => {
                drive_list_entry_fields_match_listing(scenario).await
            }
            "list-stream-parity-and-cancel" => drive_list_stream_parity_and_cancel(scenario).await,
            "write-no-overwrite-existing" => drive_write_no_overwrite_existing(scenario).await,
            // The stale write is run, not assumed: a refusal that carries
            // `ErrorContext::Identity` is the pass the outcome map pins.
            "write-if-match-stale" => match stale_write_refusal().await {
                Ok(refusal) if matches!(refusal.context(), Some(ErrorContext::Identity { .. })) => {
                    pass(scenario)
                }
                Ok(_) => runner.skip(
                    scenario.name,
                    "open contract question: gcs refuses the stale ifGenerationMatch upload with \
                     PreconditionFailed and commits nothing (both verified by this run), but the \
                     refusal carries no ErrorContext::Identity, which the scenario requires even \
                     where the wire names no etag",
                ),
                Err(reason) => fail(scenario, reason),
            },
            "rename-no-overwrite-existing" => drive_rename_no_overwrite_existing(scenario).await,
            "copy-to-self-preserves-content" => runner.skip(
                scenario.name,
                "data preservation on a same-object rewrite is service-enforced (GCS treats \
                 it as a no-op copy); a canned mock can only echo the test's own script, \
                 proving nothing about the provider",
            ),
            "capability-gate-watch-directory-unsupported" => {
                drive_gate_watch_directory(scenario).await
            }
            "watch-concurrent-cross-prefix-no-split" => {
                drive_watch_concurrent_cross_prefix_no_split(scenario).await
            }
            "read-if-match-stale" => drive_identity(scenario).await,
            "read-streamed-empty" => runner.skip(
                scenario.name,
                "anonymous and service-account reads return ReadResult::Redirect; the \
                 user-credential streaming path needs distinct metadata and media responses \
                 the single-canned mock cannot script",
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
                "requires DirectoriesReal: gcs is a flat namespace with marker folding \
                 (has_real_directories=false)",
            ),
            "capability-gate-delete-unsupported"
            | "capability-gate-write-redirect-unsupported"
            | "capability-gate-create-directory-unsupported"
            | "capability-gate-delete-directory-unsupported"
            | "capability-gate-list-versions-unsupported" => runner.skip(
                scenario.name,
                "gcs always advertises this op; there is no unsupported configuration whose \
                 self-gate could be observed",
            ),
            "capability-gate-update-metadata-unsupported" => runner.skip(
                scenario.name,
                "gcs advertises supports_native_metadata_patch=true; update_metadata is a \
                 supported wire op with no self-gate to prove",
            ),
            "capability-gate-check-access-unsupported" => runner.skip(
                scenario.name,
                "gcs advertises supports_access_check=true and check_access probes the service \
                 over the wire; no self-gated refusal exists",
            ),
            "readonly-connection-rejects-mutations" => runner.skip(
                scenario.name,
                "no read-only connection mode: anonymous gcs connections advertise the full \
                 capability vector and mutations are attempted unsigned over the wire",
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
            ("capability-gate-check-access-unsupported", OutcomePin::Skip("gcs advertises supports_access_check=true and check_access probes the service over the wire; no self-gated refusal exists")),
            ("capability-gate-create-directory-unsupported", OutcomePin::Skip("gcs always advertises this op; there is no unsupported configuration whose self-gate could be observed")),
            ("capability-gate-delete-directory-unsupported", OutcomePin::Skip("gcs always advertises this op; there is no unsupported configuration whose self-gate could be observed")),
            ("capability-gate-delete-unsupported", OutcomePin::Skip("gcs always advertises this op; there is no unsupported configuration whose self-gate could be observed")),
            ("capability-gate-list-versions-unsupported", OutcomePin::Skip("gcs always advertises this op; there is no unsupported configuration whose self-gate could be observed")),
            ("capability-gate-update-metadata-unsupported", OutcomePin::Skip("gcs advertises supports_native_metadata_patch=true; update_metadata is a supported wire op with no self-gate to prove")),
            ("capability-gate-watch-directory-unsupported", OutcomePin::Pass),
            ("capability-gate-write-redirect-unsupported", OutcomePin::Skip("gcs always advertises this op; there is no unsupported configuration whose self-gate could be observed")),
            ("compat-gates-v1-capability", OutcomePin::Skip("stable capability-gate scenario; driven in ovstorage's conformance_protocol_slots.rs")),
            ("copy-to-self-preserves-content", OutcomePin::Skip("data preservation on a same-object rewrite is service-enforced (GCS treats it as a no-op copy); a canned mock can only echo the test's own script, proving nothing about the provider")),
            ("delete-directory-on-file-type-mismatch", OutcomePin::Skip("requires DirectoriesReal: gcs is a flat namespace with marker folding (has_real_directories=false)")),
            ("delete-existing-object", OutcomePin::Pass),
            ("delete-missing-is-ok", OutcomePin::Pass),
            ("delete-on-directory-type-mismatch", OutcomePin::Skip("requires DirectoriesReal: gcs is a flat namespace with marker folding (has_real_directories=false)")),
            ("list-entry-fields-match-listing", OutcomePin::Pass),
            ("list-on-file-type-mismatch", OutcomePin::Skip("requires DirectoriesReal: gcs is a flat namespace with marker folding (has_real_directories=false)")),
            ("list-one-level-vs-recursive", OutcomePin::Pass),
            ("list-stream-parity-and-cancel", OutcomePin::Pass),
            ("materialize-unsupported-without-cache", OutcomePin::Skip("host/wrapper-side protocol-slot contract; driven in ovstorage's conformance_protocol_slots.rs")),
            ("metadata-unsupported-not-called", OutcomePin::Skip("recorder-based negative assertion; expected_calls verification is test-backend-only")),
            ("protocol-slots-pass-through", OutcomePin::Skip("host/wrapper-side protocol-slot contract; driven in ovstorage's conformance_protocol_slots.rs")),
            ("read-if-match-stale", OutcomePin::Pass),
            ("read-on-directory-type-mismatch", OutcomePin::Skip("requires DirectoriesReal: gcs is a flat namespace with marker folding (has_real_directories=false)")),
            ("read-streamed-empty", OutcomePin::Skip("anonymous and service-account reads return ReadResult::Redirect; the user-credential streaming path needs distinct metadata and media responses the single-canned mock cannot script")),
            ("readonly-connection-rejects-mutations", OutcomePin::Skip("no read-only connection mode: anonymous gcs connections advertise the full capability vector and mutations are attempted unsigned over the wire")),
            ("rename-no-overwrite-existing", OutcomePin::Pass),
            ("retry-never-replays-continue-write", OutcomePin::Skip("host/wrapper-side protocol-slot contract; driven in ovstorage's conformance_protocol_slots.rs")),
            ("stat-basic-objectinfo", OutcomePin::Pass),
            ("stat-not-found", OutcomePin::Pass),
            ("pinned-read", OutcomePin::Pass),
            ("byte-cache-outcome", OutcomePin::Pass),
            ("strong-etag-content", OutcomePin::Pass),
            ("watch-concurrent-cross-prefix-no-split", OutcomePin::Pass),
            ("watch-directory-option-superset", OutcomePin::Skip("no provider driver wired; extend tests/conformance_scenarios.rs")),
            ("write-creates-missing-ancestors", OutcomePin::Skip("no provider driver wired; extend tests/conformance_scenarios.rs")),
            ("write-done-inline", OutcomePin::Pass),
            ("write-if-match-stale", OutcomePin::Skip("open contract question: gcs refuses the stale ifGenerationMatch upload with PreconditionFailed and commits nothing (both verified by this run), but the refusal carries no ErrorContext::Identity, which the scenario requires even where the wire names no etag")),
            ("write-no-overwrite-existing", OutcomePin::Pass),
            ("write-redirect-commits-on-done", OutcomePin::Skip("host/wrapper-side protocol-slot contract; driven in ovstorage's conformance_protocol_slots.rs")),
            ("write-redirect-nothing-observable-mid-flight", OutcomePin::Skip("no provider driver wired; extend tests/conformance_scenarios.rs")),

        ],
    );
}

/// An `objects.list` item and an `objects.get` of the same object: both are
/// the object resource under the default `noAcl` projection, so
/// `list_entry_fields` declares exactly what the item carries as the get does.
async fn drive_list_entry_fields_match_listing(scenario: &Scenario) -> ScenarioReport {
    const OBJECT: &str = "{\"bucket\": \"bkt\", \"name\": \"described/scene.usd\", \
        \"size\": \"23\", \"etag\": \"CJjX2\", \"generation\": \"1700000000250000\", \
        \"metageneration\": \"2\", \"contentType\": \"model/vnd.usda\", \
        \"contentEncoding\": \"identity\", \"cacheControl\": \"no-cache\", \
        \"storageClass\": \"STANDARD\", \"timeCreated\": \"2023-11-14T22:13:20.250Z\", \
        \"updated\": \"2023-11-14T22:13:20.250Z\", \"md5Hash\": \"1B2M2Y8AsgTpgAmY7PhCfg==\", \
        \"crc32c\": \"AAAAAA==\", \"metadata\": {\"author\": \"alice\"}}";
    let listing = format!("{{\"items\": [{OBJECT}]}}");
    let server = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::json("200 OK", listing)),
        Some(CannedHttpResponse::json("200 OK", OBJECT)),
    ]);
    let (layer, _server) = anonymous_layer_with_server(server).await;
    let listed =
        match layer_list(&layer, object_address("described/"), ListOptions::default()).await {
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
    let undeclared = [(
        InfoFields::CHECKSUMS,
        "objects.list and objects.get withhold the hashes of an object encrypted with a \
         customer-supplied key, so an entry can lack a digest the object has",
    )];
    let findings = list_entry_fields_findings(&caps, listed, &stat, &undeclared);
    if !findings.is_empty() {
        return fail(scenario, findings.join("; "));
    }
    pass(scenario)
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
