// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Storage Bucket reads through the Hugging Face layer, driven against a
//! mock Hub and an off-origin store: the bucket root and its capability set,
//! the wire shape of every bucket `stat`, `list` and `read`, the refusals a
//! bucket answers before any request leaves, and how a 401 maps for an
//! anonymous and a tokened connection. A bucket is flat and keeps no history,
//! so nothing here carries a revision, and the object identity is the Xet
//! content hash rather than a git oid or an LFS sha256.

use futures::StreamExt;
use ovstorage_plugin::{
    ByteRange, Capabilities, ChecksumAlgorithm, ConfigValue, ErrorCode, ErrorContext, EtagStrength,
    Extensions, InfoFields, LayerHandle, ListOptions, ListRequest, ListVersionsOptions,
    ListVersionsRequest, ObjectInfo, ObjectKind, ReadOptions, ReadRequest, ReadResult, Request,
    Result, SecretBundle, StatOptions, StatRequest, Url, address,
};
use ovstorage_plugin_huggingface::{__test_only_parse_config, capabilities_for};
use ovstorage_plugin_test::Route;
use serde_json::json;

use crate::support;
use support::mock_hub::{
    BUCKET_CONFIG, MockHub, add_connection, bucket_address, bucket_layer, bucket_layer_with,
    bytes_response, connection_request, empty_layer, json_body, json_response, request_path,
    request_query, route_bytes, route_json, route_redirect, route_status, timestamp, token_bundle,
    with_header,
};

const XET_HASH: &str = "f4f780a6830d4e3dcca3cf91db648d38576561c21dfaa2f445feecb7a560850f";
const README_HASH: &str = "1f2e3d4c5b6a79880011223344556677889900aabbccddeeff00112233445566";
const FILE_MTIME: &str = "2026-08-04T15:55:32.978Z";
const FILE_UPLOADED_AT: &str = "2026-08-04T15:55:34.421Z";
const BUCKET_UPDATED_AT: &str = "2026-08-04T15:58:19.312Z";

const BUCKET_API: &str = "/api/buckets/acme/demo";
const PATHS_INFO: &str = "/api/buckets/acme/demo/paths-info";
const TREE: &str = "/api/buckets/acme/demo/tree";
const RESOLVE_A_BIN: &str = "/buckets/acme/demo/resolve/data/a.bin";

/// The paths-info / tree entry for `data/a.bin`, as the Hub spells it.
fn file_entry(path: &str, size: u64, xet_hash: &str) -> serde_json::Value {
    json!({
        "type": "file",
        "path": path,
        "size": size,
        "xetHash": xet_hash,
        "mtime": FILE_MTIME,
        "mtimeNanos": 978_000_000,
        "uploadedAt": FILE_UPLOADED_AT,
        "contentType": "application/octet-stream",
    })
}

/// The bucket-info document behind `GET /api/buckets/{ns}/{name}`.
fn bucket_info() -> serde_json::Value {
    json!({
        "id": "acme/demo",
        "private": false,
        "createdAt": "2026-08-01T10:00:00.000Z",
        "updatedAt": BUCKET_UPDATED_AT,
        "size": 692,
        "totalFiles": 4,
        "repoType": "bucket",
    })
}

/// The headers a bucket `resolve` 302 carries beside its `Location`.
fn linked_headers(quoted_etag: &str) -> Vec<(&'static str, String)> {
    vec![
        ("x-linked-etag", quoted_etag.to_string()),
        ("x-linked-size", "11".to_string()),
        ("x-xet-hash", XET_HASH.to_string()),
    ]
}

fn resolve_302_route(hub: &MockHub) -> Route {
    let headers = linked_headers(&format!("\"{XET_HASH}\""));
    let borrowed: Vec<(&str, &str)> = headers
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    route_redirect("GET", RESOLVE_A_BIN, &hub.store_url("/xet/f4f7"), &borrowed)
}

async fn stat(layer: &LayerHandle, address: Url) -> Result<ObjectInfo> {
    stat_with(layer, address, StatOptions::default()).await
}

async fn stat_with(layer: &LayerHandle, address: Url, options: StatOptions) -> Result<ObjectInfo> {
    layer
        .stat(Request::new(StatRequest { address, options }), None)
        .await
}

async fn read(layer: &LayerHandle, address: Url, options: ReadOptions) -> Result<ReadResult> {
    layer
        .read(Request::new(ReadRequest { address, options }), None)
        .await
}

/// Open the listing stream through `layer` and drain it, so a refusal at open
/// and a refusal on the first entry surface the same way.
async fn layer_list(
    layer: &LayerHandle,
    prefix: Url,
    options: ListOptions,
) -> Result<Vec<ObjectInfo>> {
    let stream = layer
        .list_stream(Request::new(ListRequest { prefix, options }), None)
        .await?;
    ovstorage_plugin::collect_complete_list_stream(stream, usize::MAX).await
}

fn recursive() -> ListOptions {
    ListOptions {
        recursive: true,
        ..ListOptions::default()
    }
}

async fn drain(result: ReadResult) -> (Vec<u8>, ObjectInfo) {
    match result {
        ReadResult::Stream { mut stream, info } => {
            let mut bytes = Vec::new();
            while let Some(chunk) = stream.next().await {
                bytes.extend_from_slice(&chunk.unwrap());
            }
            (bytes, info)
        }
        ReadResult::Bytes { bytes, info } => (bytes, info),
        other => panic!("expected streamed or buffered bytes, got {other:?}"),
    }
}

/// The capability set an anonymous bucket root advertises: listing, one
/// level and recursive, and nothing else. Spelled out here rather than taken
/// from the plugin, so the contract is pinned independently of how the
/// plugin derives it.
fn bucket_capabilities() -> Capabilities {
    let mut caps = Capabilities::empty();
    caps.supports_list = true;
    caps.supports_recursive_list = true;
    caps
}

/// The set a tokened bucket root advertises: the list bits plus
/// `supports_write`, `supports_write_stream`, `supports_delete`,
/// `writes_are_atomic`, `supports_copy`, `supports_server_side_copy` and
/// `supports_rename`, the seven bits the Hub's batch endpoint backs, no
/// precondition bit, and the watch set: `supports_watch_directory`, the
/// created, modified and deleted kinds, and a lag of thirty seconds.
fn bucket_write_capabilities() -> Capabilities {
    let mut caps = bucket_capabilities();
    caps.supports_write = true;
    caps.supports_write_stream = true;
    caps.supports_delete = true;
    caps.writes_are_atomic = true;
    caps.supports_copy = true;
    caps.supports_server_side_copy = true;
    caps.supports_rename = true;
    caps.supports_watch_directory = true;
    caps.watch_directory_kinds = ovstorage_plugin::ChangeKindSet {
        created: true,
        modified: true,
        deleted: true,
        metadata_changed: false,
    };
    caps.watch_directory_max_lag = Some(std::time::Duration::from_secs(30));
    caps
}

fn metadata<'a>(info: &'a ObjectInfo, key: &str) -> Option<&'a str> {
    info.system_metadata
        .as_ref()
        .and_then(|metadata| metadata.get(key))
        .map(String::as_str)
}

// === Root and configuration ===

/// A bucket connection roots at `hf://buckets/<repo_id>/`. Without a token
/// it advertises exactly the two list bits; with one, the list bits plus
/// the seven batch-backed mutation bits and the watch set, and still no
/// history and no real directories. The tokened add spends its one whoami verify and nothing
/// else.
#[tokio::test]
async fn a_bucket_connection_roots_at_hf_buckets_and_a_token_adds_the_write_bits() {
    let hub = MockHub::start();
    let root = bucket_address("");
    let cx = Extensions::default();

    let anonymous = bucket_layer(&hub, None).await;
    assert_eq!(hub.hub_hits(), 0, "an anonymous add spends no verify");
    let info = anonymous.root_info_for(&root, &cx, None).await.unwrap();
    assert_eq!(info.root.as_str(), "hf://buckets/acme/demo/");
    assert_eq!(info.capabilities, bucket_capabilities());

    let tokened = bucket_layer(&hub, Some("hf_tok")).await;
    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        1,
        "a tokened add spends exactly one whoami verify: {captures:?}"
    );
    assert_eq!(captures[0].method, "GET");
    assert_eq!(captures[0].path, "/api/whoami-v2");
    assert_eq!(captures[0].header("authorization"), Some("Bearer hf_tok"));
    let info = tokened.root_info_for(&root, &cx, None).await.unwrap();
    assert_eq!(info.root.as_str(), "hf://buckets/acme/demo/");
    assert_eq!(info.capabilities, bucket_write_capabilities());
    assert!(!info.capabilities.supports_version_listing);
    assert!(!info.capabilities.has_real_directories);
    assert!(!info.capabilities.supports_no_overwrite_write);
    assert!(!info.capabilities.supports_if_match_write);
    assert!(!info.capabilities.supports_if_match_delete);

    // The installed sets are the ones `capabilities_for` derives: the token
    // is what widens the list set to the write and watch set.
    let config = __test_only_parse_config(
        &connection_request(&hub, BUCKET_CONFIG, SecretBundle::default()).config,
    )
    .unwrap();
    assert_eq!(capabilities_for(&config, true), bucket_capabilities());
    assert_eq!(
        capabilities_for(&config, false),
        bucket_write_capabilities()
    );
    assert_eq!(hub.hub_hits(), 1, "root lookups are local");
}

/// A bucket keeps no git history: a configured revision other than the
/// descriptor default is refused at add, before the verify, for an anonymous
/// and a tokened add alike; the default a host pre-fills is accepted.
#[tokio::test]
async fn a_bucket_connection_with_a_non_default_revision_is_refused_at_add() {
    let hub = MockHub::start();
    let layer = empty_layer().await;
    for credentials in [SecretBundle::default(), token_bundle("hf_tok")] {
        let mut request = connection_request(&hub, BUCKET_CONFIG, credentials);
        request
            .config
            .insert("revision".into(), ConfigValue::String("dev".into()));
        let err = add_connection(&layer, request).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }
    assert_eq!(hub.hub_hits(), 0, "the refusal precedes any verify");

    let mut request = connection_request(&hub, BUCKET_CONFIG, SecretBundle::default());
    request
        .config
        .insert("revision".into(), ConfigValue::String("main".into()));
    let connection = add_connection(&layer, request).await.unwrap();
    assert_eq!(
        connection.current_addresses[0].as_str(),
        "hf://buckets/acme/demo/"
    );
    assert_eq!(hub.hub_hits(), 0);
}

/// No address modifier means anything on a bucket, so every query key is
/// refused on every read slot before a request is built.
#[tokio::test]
async fn a_bucket_address_with_any_modifier_is_invalid_argument_before_any_request() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    for modifier in ["revision=main", "versionId=1"] {
        let file =
            address::parse(&format!("hf://buckets/acme/demo/data/a.bin?{modifier}")).unwrap();
        let prefix = address::parse(&format!("hf://buckets/acme/demo/data/?{modifier}")).unwrap();
        let err = stat(&layer, file.clone()).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "stat ?{modifier}");
        let err = read(&layer, file, ReadOptions::default())
            .await
            .expect_err("a modifier refuses the read");
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "read ?{modifier}");
        let err = layer_list(&layer, prefix, ListOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "list ?{modifier}");
    }
    assert_eq!(
        hub.hub_hits(),
        0,
        "a refused modifier never reaches the wire"
    );
    assert_eq!(hub.store_hits(), 0);
}

// === stat ===

/// The bucket root is a real container: one bucket-info GET, reported as a
/// directory dated by the bucket's last change and carrying its size and
/// file count as system metadata.
#[tokio::test]
async fn bucket_root_stat_reads_bucket_info_as_a_directory() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    hub.script_hub(vec![route_json("GET", BUCKET_API, 200, &bucket_info())]);
    let root = bucket_address("");

    let info = stat(&layer, root.clone()).await.unwrap();

    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 1, "{captures:?}");
    assert_eq!(captures[0].method, "GET");
    assert_eq!(
        captures[0].path, BUCKET_API,
        "no revision segment, no query"
    );
    assert_eq!(info.kind, ObjectKind::Directory);
    assert_eq!(info.address, root);
    assert_eq!(info.mtime, Some(timestamp(BUCKET_UPDATED_AT)));
    assert_eq!(info.etag, None);
    assert_eq!(info.version, None);
    assert_eq!(info.size, None);
    assert!(info.checksums.is_empty());
    assert_eq!(metadata(&info, "hf.bucket.size"), Some("692"));
    assert_eq!(metadata(&info, "hf.bucket.total-files"), Some("4"));
}

/// A file `stat` is one paths-info POST with the bare path: no revision
/// segment in the URL and no `expand` in the body, whatever the stat options
/// ask for. The entry's identity is the Xet hash, strong, with no checksum,
/// no version and no versioned address.
#[tokio::test]
async fn bucket_stat_posts_paths_info_without_a_revision_segment() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    hub.script_hub(vec![route_json(
        "POST",
        PATHS_INFO,
        200,
        &json!([file_entry("data/a.bin", 236, XET_HASH)]),
    )]);
    let address = bucket_address("data/a.bin");

    let info = stat(&layer, address.clone()).await.unwrap();
    let expanded = stat_with(
        &layer,
        address.clone(),
        StatOptions {
            fields: InfoFields::all(),
            versioned_address: true,
        },
    )
    .await
    .unwrap();

    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 2, "{captures:?}");
    for capture in &captures {
        assert_eq!(capture.method, "POST");
        assert_eq!(capture.path, PATHS_INFO, "no revision segment, no query");
        let body = json_body(capture);
        assert_eq!(body, json!({ "paths": ["data/a.bin"] }));
        assert!(
            body.get("expand").is_none(),
            "a bucket has no commit facts to expand"
        );
    }
    for info in [&info, &expanded] {
        assert_eq!(info.kind, ObjectKind::File);
        assert_eq!(info.address, address);
        assert_eq!(info.etag.as_deref(), Some(XET_HASH));
        assert_eq!(info.etag_strength, EtagStrength::Strong);
        assert_eq!(info.size, Some(236));
        assert_eq!(info.mtime, Some(timestamp(FILE_MTIME)));
        assert!(info.checksums.is_empty(), "a Xet hash is not a sha256");
        assert_eq!(info.version, None);
        assert_eq!(info.versioned_address, None);
        assert_eq!(metadata(info, "hf.xet-hash"), Some(XET_HASH));
        assert_eq!(metadata(info, "hf.uploaded-at"), Some(FILE_UPLOADED_AT));
        assert_eq!(
            metadata(info, "content-type"),
            Some("application/octet-stream")
        );
        assert_eq!(
            metadata(info, "hf.content-type"),
            Some("application/octet-stream")
        );
    }
}

/// A slash-terminated address names the prefix, and is answered by the
/// prefix probe alone: one recursive tree page anchored under the prefix
/// (the encoded trailing slash) and bounded to a single entry tells a
/// populated prefix (an inferred directory, at the address as given) from a
/// miss. paths-info, which names files only, is never asked.
#[tokio::test]
async fn bucket_stat_of_a_prefix_probes_one_tree_page_and_is_directory_inferred() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    hub.script_hub(vec![
        route_json("POST", PATHS_INFO, 200, &json!([])),
        route_json(
            "GET",
            &format!("{TREE}/data"),
            200,
            &json!([file_entry("data/a.bin", 236, XET_HASH)]),
        ),
    ]);
    let address = bucket_address("data/");

    let info = stat(&layer, address.clone()).await.unwrap();

    assert_eq!(info.kind, ObjectKind::DirectoryInferred);
    assert_eq!(info.address, address, "the address is reported as given");
    assert_eq!(info.etag, None);
    assert_eq!(info.size, None);
    assert_eq!(info.version, None);
    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        1,
        "one probe and nothing else: {captures:?}"
    );
    assert_eq!(captures[0].method, "GET", "paths-info is never posted");
    assert_eq!(
        request_path(&captures[0]),
        format!("{TREE}/data%2F"),
        "the probe anchors the page under the prefix with an encoded slash"
    );
    assert_eq!(
        request_query(&captures[0]),
        vec![
            ("recursive".to_string(), "true".to_string()),
            ("limit".to_string(), "1".to_string()),
        ],
        "the probe is recursive and bounded to one entry"
    );
}

/// The Hub's tree path is a raw key prefix, so a probe page is evidence of
/// a directory only when its entry lies under `{prefix}/`: a sibling key that
/// merely starts with the prefix is a miss, not an inferred directory.
#[tokio::test]
async fn bucket_stat_of_a_prefix_ignores_a_probe_entry_outside_it() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    hub.script_hub(vec![route_json(
        "GET",
        &format!("{TREE}/data"),
        200,
        &json!([file_entry("database.bin", 236, XET_HASH)]),
    )]);

    let err = stat(&layer, bucket_address("data/")).await.unwrap_err();

    assert_eq!(err.code(), ErrorCode::NotFound);
    assert_eq!(hub.hub_captures().len(), 1, "one probe");
}

/// A bucket is flat, so a key and keys under it as a prefix can both be
/// present: here the file `data/dirfile` beside `data/dirfile/child.txt`.
/// The slash-terminated address names the prefix and reports an inferred
/// directory from the probe alone, never the file of that name, its etag or
/// its size; the slash-less address names the key and reports the file from
/// paths-info alone.
#[tokio::test]
async fn bucket_stat_of_a_slash_terminated_address_never_reports_the_file_of_that_name() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    hub.script_hub(vec![
        route_json(
            "POST",
            PATHS_INFO,
            200,
            &json!([file_entry("data/dirfile", 11, XET_HASH)]),
        ),
        route_json(
            "GET",
            &format!("{TREE}/data/dirfile"),
            200,
            &json!([file_entry("data/dirfile/child.txt", 5, README_HASH)]),
        ),
    ]);

    let prefix = bucket_address("data/dirfile/");
    let info = stat(&layer, prefix.clone()).await.unwrap();
    assert_eq!(info.kind, ObjectKind::DirectoryInferred);
    assert_eq!(info.address, prefix);
    assert_eq!(info.etag, None, "the file's hash is not the prefix's");
    assert_eq!(info.size, None);
    assert_eq!(metadata(&info, "hf.xet-hash"), None);
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 1, "the probe alone: {captures:?}");
    assert_eq!(captures[0].method, "GET");
    assert_eq!(
        request_path(&captures[0]),
        format!("{TREE}/data/dirfile%2F")
    );

    let key = bucket_address("data/dirfile");
    let info = stat(&layer, key.clone()).await.unwrap();
    assert_eq!(info.kind, ObjectKind::File);
    assert_eq!(info.address, key);
    assert_eq!(info.etag.as_deref(), Some(XET_HASH));
    assert_eq!(info.size, Some(11));
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 2, "one further request: {captures:?}");
    assert_eq!(captures[1].method, "POST");
    assert_eq!(captures[1].path, PATHS_INFO);
    assert_eq!(
        json_body(&captures[1]),
        json!({ "paths": ["data/dirfile"] })
    );
}

/// A file's key with a slash appended names a prefix nothing lives under:
/// `NotFound` after the one probe, with paths-info, which would answer the
/// file, never asked.
#[tokio::test]
async fn bucket_stat_of_a_file_with_a_slash_appended_is_not_found() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    hub.script_hub(vec![
        route_json(
            "POST",
            PATHS_INFO,
            200,
            &json!([file_entry("data/a.bin", 236, XET_HASH)]),
        ),
        route_json("GET", TREE, 200, &json!([])),
    ]);

    let err = stat(&layer, bucket_address("data/a.bin/"))
        .await
        .unwrap_err();

    assert_eq!(err.code(), ErrorCode::NotFound);
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 1, "the probe alone: {captures:?}");
    assert_eq!(captures[0].method, "GET", "paths-info is never posted");
    assert_eq!(request_path(&captures[0]), format!("{TREE}/data/a.bin%2F"));
}

/// A slash-less address names the key first: paths-info, which names files
/// only, comes back empty for a prefix, and the probe then tells a populated
/// prefix (an inferred directory, at the slash-less address as given) from a
/// miss.
#[tokio::test]
async fn bucket_stat_of_a_slash_less_prefix_asks_paths_info_then_probes() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    hub.script_hub(vec![
        route_json("POST", PATHS_INFO, 200, &json!([])),
        route_json(
            "GET",
            &format!("{TREE}/data"),
            200,
            &json!([file_entry("data/a.bin", 236, XET_HASH)]),
        ),
    ]);
    let address = bucket_address("data");

    let info = stat(&layer, address.clone()).await.unwrap();

    assert_eq!(info.kind, ObjectKind::DirectoryInferred);
    assert_eq!(info.address, address, "the address is reported as given");
    assert_eq!(info.etag, None);
    assert_eq!(info.size, None);
    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        2,
        "paths-info, then one probe: {captures:?}"
    );
    assert_eq!(captures[0].method, "POST");
    assert_eq!(captures[0].path, PATHS_INFO);
    assert_eq!(json_body(&captures[0]), json!({ "paths": ["data"] }));
    assert_eq!(captures[1].method, "GET");
    assert_eq!(request_path(&captures[1]), format!("{TREE}/data%2F"));
    assert_eq!(
        request_query(&captures[1]),
        vec![
            ("recursive".to_string(), "true".to_string()),
            ("limit".to_string(), "1".to_string()),
        ]
    );
}

/// An empty paths-info answer followed by an empty probe page is a miss.
#[tokio::test]
async fn bucket_stat_of_a_missing_path_is_not_found_after_the_probe() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    hub.script_hub(vec![
        route_json("POST", PATHS_INFO, 200, &json!([])),
        route_json("GET", TREE, 200, &json!([])),
    ]);

    let err = stat(&layer, bucket_address("nope.bin")).await.unwrap_err();

    assert_eq!(err.code(), ErrorCode::NotFound);
    let captures = hub.hub_captures();
    assert_eq!(
        captures.len(),
        2,
        "paths-info, then one probe: {captures:?}"
    );
    assert_eq!(captures[0].path, PATHS_INFO);
    assert_eq!(request_path(&captures[1]), format!("{TREE}/nope.bin%2F"));
    assert_eq!(
        request_query(&captures[1]),
        vec![
            ("recursive".to_string(), "true".to_string()),
            ("limit".to_string(), "1".to_string()),
        ]
    );
}

// === list ===

/// The Hub's bucket tree is recursive by default, so a one-level listing
/// says `recursive=false` out loud (and `sort=path`); a `directory` entry is
/// a collapsed key prefix, delivered as an inferred directory with a
/// trailing-slash address beside the files.
#[tokio::test]
async fn bucket_list_one_level_sends_recursive_false_and_keeps_inferred_directories() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    hub.script_hub(vec![route_json(
        "GET",
        TREE,
        200,
        &json!([
            { "type": "directory", "path": "papers", "uploadedAt": BUCKET_UPDATED_AT },
            file_entry("readme.md", 12, README_HASH),
        ]),
    )]);

    let listed = layer_list(&layer, bucket_address(""), ListOptions::default())
        .await
        .unwrap();

    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 1, "{captures:?}");
    assert_eq!(captures[0].method, "GET");
    assert_eq!(request_path(&captures[0]), TREE);
    assert_eq!(
        request_query(&captures[0]),
        vec![
            ("recursive".to_string(), "false".to_string()),
            ("sort".to_string(), "path".to_string()),
        ]
    );
    let shape: Vec<(&str, ObjectKind)> = listed
        .iter()
        .map(|item| (item.address.as_str(), item.kind))
        .collect();
    assert_eq!(
        shape,
        vec![
            (
                "hf://buckets/acme/demo/papers/",
                ObjectKind::DirectoryInferred
            ),
            ("hf://buckets/acme/demo/readme.md", ObjectKind::File),
        ]
    );
    assert_eq!(listed[0].etag, None);
    assert_eq!(listed[0].size, None);
    assert_eq!(
        listed[0].mtime,
        Some(timestamp(BUCKET_UPDATED_AT)),
        "a prefix is dated by the latest upload beneath it"
    );
    assert_eq!(listed[1].etag.as_deref(), Some(README_HASH));
    assert_eq!(listed[1].etag_strength, EtagStrength::Strong);
    assert_eq!(listed[1].size, Some(12));
    assert!(listed[1].checksums.is_empty());
    assert_eq!(listed[1].version, None);
    assert_eq!(listed[1].versioned_address, None);
}

/// A recursive listing says `recursive=true`, follows the Hub's own
/// `Link: rel="next"` URL on the Hub origin (every entry delivered once), and
/// refuses a `Link` that points at any other origin without contacting it.
#[tokio::test]
async fn bucket_list_recursive_sends_recursive_true_and_follows_same_origin_link_pages() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    let root = bucket_address("");
    let next = hub.hub_url(&format!("{TREE}?cursor=abc&recursive=true&sort=path"));
    hub.script_hub(vec![Route::sequence(
        "GET",
        TREE,
        vec![
            with_header(
                json_response(
                    200,
                    &json!([
                        file_entry("a.txt", 1, XET_HASH),
                        file_entry("data/b.bin", 2, XET_HASH),
                    ]),
                ),
                "link",
                &format!("<{next}>; rel=\"next\""),
            ),
            json_response(200, &json!([file_entry("data/c.bin", 3, XET_HASH)])),
        ],
    )]);

    let listed = layer_list(&layer, root.clone(), recursive()).await.unwrap();

    let entries: Vec<(&str, ObjectKind)> = listed
        .iter()
        .map(|item| (item.address.as_str(), item.kind))
        .collect();
    // A bucket is flat, so the recursive walk carries no directory entries;
    // the layer's fold infers each prefix once from the byte-sorted pages.
    assert_eq!(
        entries,
        vec![
            ("hf://buckets/acme/demo/a.txt", ObjectKind::File),
            (
                "hf://buckets/acme/demo/data/",
                ObjectKind::DirectoryInferred
            ),
            ("hf://buckets/acme/demo/data/b.bin", ObjectKind::File),
            ("hf://buckets/acme/demo/data/c.bin", ObjectKind::File),
        ],
        "both pages concatenate, each entry once, with the inferred prefix"
    );
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 2, "{captures:?}");
    assert_eq!(request_path(&captures[0]), TREE);
    assert_eq!(
        request_query(&captures[0]),
        vec![
            ("recursive".to_string(), "true".to_string()),
            ("sort".to_string(), "path".to_string()),
        ]
    );
    assert_eq!(request_path(&captures[1]), TREE);
    assert_eq!(
        request_query(&captures[1]),
        vec![
            ("cursor".to_string(), "abc".to_string()),
            ("recursive".to_string(), "true".to_string()),
            ("sort".to_string(), "path".to_string()),
        ],
        "the second request is the server's own next URL, verbatim"
    );
    assert_eq!(hub.store_hits(), 0);

    // A next URL on the store's origin is a response header steering the
    // connection's bearer off its endpoint; it is refused, not followed.
    let foreign = hub.store_url(&format!("{TREE}?cursor=abc"));
    hub.script_hub(vec![Route::new(
        "GET",
        TREE,
        with_header(
            json_response(200, &json!([file_entry("a.txt", 1, XET_HASH)])),
            "link",
            &format!("<{foreign}>; rel=\"next\""),
        ),
    )]);
    hub.script_store(vec![route_json(
        "GET",
        "",
        200,
        &json!([file_entry("z.txt", 9, XET_HASH)]),
    )]);

    let err = layer_list(&layer, root, recursive())
        .await
        .expect_err("an off-origin Link is refused");

    assert_ne!(err.code(), ErrorCode::NotFound, "{err:?}");
    assert_eq!(hub.hub_hits(), 1, "the first page is fetched once");
    assert_eq!(
        hub.store_hits(),
        0,
        "the foreign next URL is never contacted"
    );
}

/// A missing prefix lists empty rather than erroring, and the prefix's
/// trailing slash reaches the tree path encoded, anchoring the page under it.
#[tokio::test]
async fn bucket_list_of_a_missing_prefix_is_empty() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    hub.script_hub(vec![route_json("GET", TREE, 200, &json!([]))]);

    let listed = layer_list(&layer, bucket_address("missing/"), ListOptions::default())
        .await
        .unwrap();

    assert!(listed.is_empty(), "{listed:?}");
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 1, "{captures:?}");
    assert_eq!(
        request_path(&captures[0]),
        format!("{TREE}/missing%2F"),
        "the directory is spelled with an encoded trailing slash"
    );
    assert_eq!(
        request_query(&captures[0]),
        vec![
            ("recursive".to_string(), "false".to_string()),
            ("sort".to_string(), "path".to_string()),
        ]
    );
}

// === read ===

/// `read` resolves under `/buckets/<id>/resolve/<path>` (no `/api`, no
/// revision), follows the 302 onto the off-origin store WITHOUT the bearer,
/// and reports the identity from the redirect: the `x-xet-hash` Xet hash as
/// a strong etag, the linked size, no checksum, and `hf.xet-hash` metadata.
#[tokio::test]
async fn bucket_read_follows_the_resolve_302_without_a_bearer_and_reports_the_xet_hash() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some("hf_tok")).await;
    hub.script_hub(vec![resolve_302_route(&hub)]);
    hub.script_store(vec![route_bytes("GET", "/xet/f4f7", 200, b"bucket data")]);
    let address = bucket_address("data/a.bin");

    let (bytes, info) = drain(
        read(&layer, address.clone(), ReadOptions::default())
            .await
            .unwrap(),
    )
    .await;

    assert_eq!(bytes, b"bucket data");
    assert_eq!(info.kind, ObjectKind::File);
    assert_eq!(info.address, address);
    assert_eq!(info.etag.as_deref(), Some(XET_HASH), "the x-xet-hash");
    assert_eq!(info.etag_strength, EtagStrength::Strong);
    assert_eq!(info.size, Some(11), "size is x-linked-size");
    assert!(info.checksums.is_empty());
    assert_eq!(metadata(&info, "hf.xet-hash"), Some(XET_HASH));
    assert_eq!(info.version, None);
    assert_eq!(info.versioned_address, None);

    let hub_captures = hub.hub_captures();
    assert_eq!(hub_captures.len(), 1, "{hub_captures:?}");
    assert_eq!(hub_captures[0].method, "GET");
    assert_eq!(
        hub_captures[0].path, RESOLVE_A_BIN,
        "no /api prefix, no revision segment"
    );
    assert_eq!(
        hub_captures[0].header("authorization"),
        Some("Bearer hf_tok"),
        "the Hub hop carries the bearer"
    );
    let store_captures = hub.store_captures();
    assert_eq!(store_captures.len(), 1, "{store_captures:?}");
    assert_eq!(store_captures[0].method, "GET");
    assert_eq!(store_captures[0].path, "/xet/f4f7");
    assert_eq!(
        store_captures[0].header("authorization"),
        None,
        "the off-origin store hop carries no bearer"
    );
}

/// The Xet hash is 64 hex characters like a sha256, but it is not one: the
/// read publishes it as the etag and as metadata, never as a checksum.
#[tokio::test]
async fn bucket_read_reports_no_sha256_checksum_for_a_xet_hash() {
    assert_eq!(XET_HASH.len(), 64);
    assert!(XET_HASH.chars().all(|ch| ch.is_ascii_hexdigit()));
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    hub.script_hub(vec![resolve_302_route(&hub)]);
    hub.script_store(vec![route_bytes("GET", "/xet/f4f7", 200, b"bucket data")]);

    let (bytes, info) = drain(
        read(&layer, bucket_address("data/a.bin"), ReadOptions::default())
            .await
            .unwrap(),
    )
    .await;

    assert_eq!(bytes, b"bucket data");
    assert_eq!(info.etag.as_deref(), Some(XET_HASH));
    assert!(info.checksums.is_empty(), "{:?}", info.checksums);
    assert!(info.checksums.get(&ChecksumAlgorithm::sha256()).is_none());
    assert_eq!(metadata(&info, "hf.xet-hash"), Some(XET_HASH));
}

/// A `resolve` that answers the bytes directly, without a redirect, is
/// accepted as it is for a repository: identity from the response headers.
#[tokio::test]
async fn bucket_read_accepts_a_direct_200_from_resolve() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    hub.script_hub(vec![Route::new(
        "GET",
        RESOLVE_A_BIN,
        with_header(
            ovstorage_plugin_test::ScriptedResponse::ok(b"inline data"),
            "etag",
            &format!("\"{XET_HASH}\""),
        ),
    )]);

    let (bytes, info) = drain(
        read(&layer, bucket_address("data/a.bin"), ReadOptions::default())
            .await
            .unwrap(),
    )
    .await;

    assert_eq!(bytes, b"inline data");
    assert_eq!(info.kind, ObjectKind::File);
    assert_eq!(info.etag.as_deref(), Some(XET_HASH));
    assert_eq!(info.etag_strength, EtagStrength::Strong);
    assert_eq!(info.size, Some(11));
    assert!(info.checksums.is_empty());
    assert_eq!(hub.hub_hits(), 1);
    assert_eq!(hub.store_hits(), 0);
}

/// The bucket identity is the hash the Hub names in `x-xet-hash`, not the
/// quoted `x-linked-etag` a repository read keys on: when the two differ,
/// the Xet hash is the etag, the metadata and the value `if_match` settles
/// against before the hop.
#[tokio::test]
async fn bucket_read_identity_is_x_xet_hash_even_when_x_linked_etag_differs() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    hub.script_hub(vec![route_redirect(
        "GET",
        RESOLVE_A_BIN,
        &hub.store_url("/xet/f4f7"),
        &[
            ("x-linked-etag", "\"not-the-xet-hash\""),
            ("x-linked-size", "11"),
            ("x-xet-hash", XET_HASH),
        ],
    )]);
    hub.script_store(vec![route_bytes("GET", "/xet/f4f7", 200, b"bucket data")]);

    let (bytes, info) = drain(
        read(
            &layer,
            bucket_address("data/a.bin"),
            ReadOptions {
                if_match: Some(XET_HASH.into()),
                ..ReadOptions::default()
            },
        )
        .await
        .expect("if_match on the Xet hash holds"),
    )
    .await;

    assert_eq!(bytes, b"bucket data");
    assert_eq!(info.etag.as_deref(), Some(XET_HASH));
    assert_eq!(metadata(&info, "hf.xet-hash"), Some(XET_HASH));
    assert_eq!(info.size, Some(11));
    assert!(info.checksums.is_empty());
}

/// `x-xet-hash` alone is a complete bucket identity: a 302 without any
/// `x-linked-etag` still reports the Xet hash as the etag and the metadata.
#[tokio::test]
async fn bucket_read_takes_x_xet_hash_when_x_linked_etag_is_absent() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    hub.script_hub(vec![route_redirect(
        "GET",
        RESOLVE_A_BIN,
        &hub.store_url("/xet/f4f7"),
        &[("x-linked-size", "11"), ("x-xet-hash", XET_HASH)],
    )]);
    hub.script_store(vec![route_bytes("GET", "/xet/f4f7", 200, b"bucket data")]);

    let (_, info) = drain(
        read(&layer, bucket_address("data/a.bin"), ReadOptions::default())
            .await
            .unwrap(),
    )
    .await;

    assert_eq!(info.etag.as_deref(), Some(XET_HASH));
    assert_eq!(info.etag_strength, EtagStrength::Strong);
    assert_eq!(metadata(&info, "hf.xet-hash"), Some(XET_HASH));
    assert_eq!(info.size, Some(11));
}

/// A 302 that names no `x-xet-hash` still carries the hash as its quoted
/// linked etag, which stands in rather than leaving the read without an
/// identity to settle `if_match` against.
#[tokio::test]
async fn bucket_read_falls_back_to_the_linked_etag_without_x_xet_hash() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    let quoted = format!("\"{XET_HASH}\"");
    hub.script_hub(vec![route_redirect(
        "GET",
        RESOLVE_A_BIN,
        &hub.store_url("/xet/f4f7"),
        &[("x-linked-etag", quoted.as_str()), ("x-linked-size", "11")],
    )]);
    hub.script_store(vec![route_bytes("GET", "/xet/f4f7", 200, b"bucket data")]);

    let (_, info) = drain(
        read(&layer, bucket_address("data/a.bin"), ReadOptions::default())
            .await
            .unwrap(),
    )
    .await;

    assert_eq!(info.etag.as_deref(), Some(XET_HASH), "unquoted linked etag");
    assert_eq!(metadata(&info, "hf.xet-hash"), Some(XET_HASH));
}

/// `if_match` settles on the identity the 302 carries: a stale etag fails
/// the precondition, naming the current hash, before the store is touched.
#[tokio::test]
async fn bucket_read_if_match_mismatch_is_precondition_failed_before_the_cdn_hop() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    hub.script_hub(vec![resolve_302_route(&hub)]);
    hub.script_store(vec![route_bytes("GET", "/xet/f4f7", 200, b"bucket data")]);

    let err = read(
        &layer,
        bucket_address("data/a.bin"),
        ReadOptions {
            if_match: Some("stale".into()),
            ..ReadOptions::default()
        },
    )
    .await
    .expect_err("a stale if_match fails the precondition");

    assert_eq!(err.code(), ErrorCode::PreconditionFailed);
    assert_eq!(
        err.context(),
        Some(&ErrorContext::Identity {
            new_etag: Some(XET_HASH.into()),
        })
    );
    assert_eq!(hub.hub_hits(), 1, "one resolve GET");
    assert_eq!(
        hub.store_hits(),
        0,
        "a refused precondition never fetches the bytes"
    );
}

/// A `resolve` 404 is a missing object; the store is never contacted.
#[tokio::test]
async fn bucket_read_of_a_missing_file_is_not_found() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some("hf_tok")).await;
    hub.script_hub(vec![route_status("GET", RESOLVE_A_BIN, 404)]);

    let err = read(&layer, bucket_address("data/a.bin"), ReadOptions::default())
        .await
        .expect_err("a missing file is an error");

    assert_eq!(err.code(), ErrorCode::NotFound);
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 1, "{captures:?}");
    assert_eq!(captures[0].path, RESOLVE_A_BIN);
    assert_eq!(hub.store_hits(), 0);
}

// === Anonymous reads of a public bucket ===

/// A connection without a token and with `read_only` set is the shape a
/// public bucket is read through. Its root advertises exactly the two list
/// bits, whichever way the host types the flag, the add spends no request,
/// and a read through it returns the object.
#[tokio::test]
async fn an_anonymous_read_only_bucket_advertises_the_list_bits_and_reads() {
    let hub = MockHub::start();
    let root = bucket_address("");
    let cx = Extensions::default();

    for value in [ConfigValue::Bool(true), ConfigValue::String("true".into())] {
        let layer = bucket_layer_with(&hub, None, vec![("read_only", value.clone())]).await;
        assert_eq!(
            hub.hub_hits(),
            0,
            "{value:?}: an anonymous add spends no verify"
        );
        let info = layer.root_info_for(&root, &cx, None).await.unwrap();
        assert_eq!(info.root.as_str(), "hf://buckets/acme/demo/");
        assert_eq!(
            info.capabilities,
            bucket_capabilities(),
            "{value:?}: the list bits and nothing else"
        );
        assert!(!info.capabilities.supports_write);
        assert!(!info.capabilities.supports_delete);
        assert!(!info.capabilities.supports_watch_directory);
        assert!(!info.capabilities.supports_version_listing);

        hub.script_hub(vec![resolve_302_route(&hub)]);
        hub.script_store(vec![route_bytes("GET", "/xet/f4f7", 200, b"bucket data")]);
        let (bytes, info) = drain(
            read(&layer, bucket_address("data/a.bin"), ReadOptions::default())
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(bytes, b"bucket data", "{value:?}");
        assert_eq!(info.etag.as_deref(), Some(XET_HASH));
        assert_eq!(info.size, Some(11));
        hub.script_hub(Vec::new());
        hub.script_store(Vec::new());
    }
}

/// A closed byte range on an anonymous read rides both hops as a `Range`
/// header: the Hub's `resolve` and the off-origin store the 302 names. The
/// store's 206 is returned as exactly the requested bytes, and the identity
/// stays the one the redirect carried: the Xet hash and the whole object's
/// size, not the length of the slice.
#[tokio::test]
async fn an_anonymous_bucket_ranged_read_sends_range_on_both_hops_and_returns_the_206() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    hub.script_hub(vec![resolve_302_route(&hub)]);
    hub.script_store(vec![Route::new(
        "GET",
        "/xet/f4f7",
        with_header(
            bytes_response(206, b"cket"),
            "content-range",
            "bytes 2-5/11",
        ),
    )]);
    let address = bucket_address("data/a.bin");

    let (bytes, info) = drain(
        read(
            &layer,
            address.clone(),
            ReadOptions {
                range: Some(ByteRange {
                    start: 2,
                    end_inclusive: Some(5),
                }),
                ..ReadOptions::default()
            },
        )
        .await
        .unwrap(),
    )
    .await;

    assert_eq!(bytes, b"cket", "bytes 2 to 5 of `bucket data`");
    assert_eq!(info.kind, ObjectKind::File);
    assert_eq!(info.address, address);
    assert_eq!(info.etag.as_deref(), Some(XET_HASH));
    assert_eq!(info.etag_strength, EtagStrength::Strong);
    assert_eq!(info.size, Some(11), "the object's size, not the slice's");
    assert!(info.checksums.is_empty());
    assert_eq!(metadata(&info, "hf.xet-hash"), Some(XET_HASH));

    let hub_captures = hub.hub_captures();
    assert_eq!(hub_captures.len(), 1, "{hub_captures:?}");
    assert_eq!(hub_captures[0].method, "GET");
    assert_eq!(hub_captures[0].path, RESOLVE_A_BIN);
    assert_eq!(
        hub_captures[0].header("range"),
        Some("bytes=2-5"),
        "the resolve hop carries the range"
    );
    assert_eq!(hub_captures[0].header("authorization"), None);
    let store_captures = hub.store_captures();
    assert_eq!(store_captures.len(), 1, "{store_captures:?}");
    assert_eq!(store_captures[0].method, "GET");
    assert_eq!(store_captures[0].path, "/xet/f4f7");
    assert_eq!(
        store_captures[0].header("range"),
        Some("bytes=2-5"),
        "the store hop carries the range"
    );
    assert_eq!(store_captures[0].header("authorization"), None);
}

/// An anonymous read of a key a public bucket does not hold: the Hub's
/// `resolve` answers 404, which is `NotFound`. The message carries the
/// supply-a-token hint every anonymous miss carries, the error is not a
/// drivable auth flow, and the store is never contacted.
#[tokio::test]
async fn an_anonymous_bucket_read_of_a_missing_file_is_not_found() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    hub.script_hub(vec![route_status("GET", RESOLVE_A_BIN, 404)]);

    let err = read(&layer, bucket_address("data/a.bin"), ReadOptions::default())
        .await
        .expect_err("a missing file is an error");

    assert_eq!(err.code(), ErrorCode::NotFound, "{err:?}");
    assert!(
        err.message().contains("supply a token"),
        "an anonymous miss carries the hint: {}",
        err.message()
    );
    assert!(
        !matches!(err.context(), Some(ErrorContext::Auth { .. })),
        "a miss must not read as a drivable auth flow: {err:?}"
    );
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 1, "{captures:?}");
    assert_eq!(captures[0].method, "GET");
    assert_eq!(captures[0].path, RESOLVE_A_BIN);
    assert_eq!(captures[0].header("authorization"), None);
    assert_eq!(hub.store_hits(), 0);
}

/// An anonymous connection has no bearer to send: none of the five requests
/// a public bucket is read through carries an `Authorization` header. Those
/// are bucket info, the tree, paths-info and `resolve` on the Hub, and the
/// off-origin store hop behind the 302.
#[tokio::test]
async fn an_anonymous_bucket_connection_sends_no_authorization_on_any_request() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    // The bucket-info path is a prefix of the tree's, so the tree route
    // comes first.
    hub.script_hub(vec![
        route_json(
            "GET",
            TREE,
            200,
            &json!([file_entry("data/a.bin", 11, XET_HASH)]),
        ),
        route_json("GET", BUCKET_API, 200, &bucket_info()),
        route_json(
            "POST",
            PATHS_INFO,
            200,
            &json!([file_entry("data/a.bin", 11, XET_HASH)]),
        ),
        resolve_302_route(&hub),
    ]);
    hub.script_store(vec![route_bytes("GET", "/xet/f4f7", 200, b"bucket data")]);

    let root = stat(&layer, bucket_address("")).await.unwrap();
    assert_eq!(root.kind, ObjectKind::Directory);
    let listed = layer_list(&layer, bucket_address(""), recursive())
        .await
        .unwrap();
    assert!(
        listed
            .iter()
            .any(|item| item.address.as_str() == "hf://buckets/acme/demo/data/a.bin"),
        "{listed:?}"
    );
    let file = stat(&layer, bucket_address("data/a.bin")).await.unwrap();
    assert_eq!(file.size, Some(11));
    let (bytes, _) = drain(
        read(&layer, bucket_address("data/a.bin"), ReadOptions::default())
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(bytes, b"bucket data");

    let hub_captures = hub.hub_captures();
    let requests: Vec<(&str, String)> = hub_captures
        .iter()
        .map(|capture| (capture.method.as_str(), request_path(capture)))
        .collect();
    assert_eq!(
        requests,
        vec![
            ("GET", BUCKET_API.to_string()),
            ("GET", TREE.to_string()),
            ("POST", PATHS_INFO.to_string()),
            ("GET", RESOLVE_A_BIN.to_string()),
        ],
        "info, tree, paths-info and resolve, once each"
    );
    let store_captures = hub.store_captures();
    assert_eq!(store_captures.len(), 1, "{store_captures:?}");
    assert_eq!(store_captures[0].path, "/xet/f4f7");
    for capture in hub_captures.iter().chain(&store_captures) {
        assert_eq!(
            capture.header("authorization"),
            None,
            "{} {} carries no credential",
            capture.method,
            capture.path
        );
    }
}

// === Versions ===

/// A bucket keeps no history: both version slots refuse with `Unsupported`
/// before any request leaves.
#[tokio::test]
async fn bucket_list_versions_and_get_latest_version_are_unsupported_with_zero_hits() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    hub.script_hub(vec![route_json("GET", "", 200, &json!([]))]);

    for address in [bucket_address(""), bucket_address("data/a.bin")] {
        let err = match layer
            .list_versions(
                Request::new(ListVersionsRequest {
                    address: address.clone(),
                    options: ListVersionsOptions::default(),
                }),
                None,
            )
            .await
        {
            Err(err) => err,
            Ok(stream) => ovstorage_plugin::collect_complete_list_stream(stream, usize::MAX)
                .await
                .expect_err("a bucket has no versions to stream"),
        };
        assert_eq!(
            err.code(),
            ErrorCode::Unsupported,
            "list_versions {address}"
        );

        let err = layer
            .get_latest_version(
                Request::new(ReadRequest {
                    address: address.clone(),
                    options: ReadOptions::default(),
                }),
                None,
            )
            .await
            .expect_err("a bucket has no latest version");
        assert_eq!(
            err.code(),
            ErrorCode::Unsupported,
            "get_latest_version {address}"
        );
    }
    assert_eq!(hub.hub_hits(), 0, "the refusal precedes any request");
}

// === 401 mapping ===

/// The Hub answers an anonymous request for a bucket it will not show with
/// 401 where a repository gets 404. An anonymous connection holds nothing to
/// re-verify, so every bucket endpoint's 401 is `NotFound` with the
/// supply-a-token hint, never a drivable auth flow.
#[tokio::test]
async fn an_anonymous_401_on_a_bucket_is_not_found_with_a_token_hint() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, None).await;
    hub.script_hub(vec![
        route_status("GET", "", 401),
        route_status("POST", "", 401),
    ]);

    let root_stat = stat(&layer, bucket_address("")).await.unwrap_err();
    let file_stat = stat(&layer, bucket_address("data/a.bin"))
        .await
        .unwrap_err();
    let list = layer_list(&layer, bucket_address(""), ListOptions::default())
        .await
        .unwrap_err();
    let read = read(&layer, bucket_address("data/a.bin"), ReadOptions::default())
        .await
        .expect_err("a 401 fails the read");

    for (slot, err) in [
        ("stat root", root_stat),
        ("stat file", file_stat),
        ("list", list),
        ("read", read),
    ] {
        assert_eq!(err.code(), ErrorCode::NotFound, "{slot}: {err:?}");
        assert!(
            err.message().contains("supply a token"),
            "{slot} carries the hint: {}",
            err.message()
        );
        assert!(
            !matches!(err.context(), Some(ErrorContext::Auth { .. })),
            "{slot} must not read as a drivable auth flow: {err:?}"
        );
    }
    let captures = hub.hub_captures();
    assert_eq!(captures.len(), 4, "one request per slot: {captures:?}");
    assert_eq!(captures[0].path, BUCKET_API);
    assert_eq!(captures[1].path, PATHS_INFO);
    assert_eq!(request_path(&captures[2]), TREE);
    assert_eq!(captures[3].path, RESOLVE_A_BIN);
}

/// With a token to re-verify, a bucket 401 keeps the repository mapping: the
/// credential was rejected, so the error is `AuthRequired`.
#[tokio::test]
async fn a_tokened_401_on_a_bucket_stays_auth_required() {
    let hub = MockHub::start();
    let layer = bucket_layer(&hub, Some("hf_tok")).await;
    hub.script_hub(vec![
        route_status("GET", "", 401),
        route_status("POST", "", 401),
    ]);

    let err = stat(&layer, bucket_address("")).await.unwrap_err();
    assert_eq!(err.code(), ErrorCode::AuthRequired, "{err:?}");
    assert!(
        !err.message().contains("supply a token"),
        "a tokened connection gets no anonymous hint: {}",
        err.message()
    );
    let err = read(&layer, bucket_address("data/a.bin"), ReadOptions::default())
        .await
        .expect_err("a 401 fails the read");
    assert_eq!(err.code(), ErrorCode::AuthRequired, "{err:?}");
    assert_eq!(hub.store_hits(), 0);
    let captures = hub.hub_captures();
    assert!(
        captures
            .iter()
            .all(|capture| capture.header("authorization") == Some("Bearer hf_tok")),
        "every Hub request carries the bearer: {captures:?}"
    );
}
