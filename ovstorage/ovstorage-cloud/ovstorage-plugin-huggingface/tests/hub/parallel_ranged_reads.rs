// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::support;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use ovstorage::ext::LayerExt;
use ovstorage_plugin::content_cache::URL_KEY;
use ovstorage_plugin::content_cache::reqwest::parallel::{
    MAX_IN_FLIGHT_KEY, PART_BYTES_KEY, PART_HEADER_TIMEOUT, PART_IDLE_TIMEOUT,
};
use ovstorage_plugin::{
    BackendFactory, BackendId, ByteRange, CancellationToken, ConfigValue, ConnectionKey,
    ConnectionRequest, ErrorCode, LayerConfig, LayerConnectionRequest, ReadOptions, ReadResult,
    ReadStream, Request, ResolvedTarget, SecretBundle, UpdateConnectionCredentialsRequest, address,
};
use ovstorage_plugin_huggingface::{
    __test_only_backend, __test_only_parse_config, HfBackend, HfLayerFactory,
};
use ovstorage_plugin_test::{
    CannedHttpResponse, HANG_GUARD, ProxyMode, RangeFault, RangeOrigin, RangeOriginConfig,
    ScriptedForwardProxy, ScriptedHttpServer, request_has_header, request_header_names,
};

const OBJECT: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const OBJECT_SHA256: &str = "011fc2994e39d251141540f87a69092b3f22a86767f7283de7eeedb3897bedf6";
const PART: usize = 8;
const LIMIT: usize = 2;

fn origin_config(object: &[u8]) -> RangeOriginConfig {
    RangeOriginConfig {
        object: Arc::new(object.to_vec()),
        etag: Some("blob".into()),
        ..Default::default()
    }
}

fn connection_config(repo_id: &str, endpoint: &str) -> LayerConfig {
    HashMap::from([
        ("repo_id".into(), ConfigValue::String(repo_id.into())),
        ("endpoint".into(), ConfigValue::String(endpoint.into())),
        (PART_BYTES_KEY.into(), ConfigValue::Int(PART as i64)),
        (MAX_IN_FLIGHT_KEY.into(), ConfigValue::Int(LIMIT as i64)),
    ])
}

fn backend(endpoint: &str, cache: Option<&str>) -> ovstorage_plugin::Result<HfBackend> {
    let mut config = connection_config("acme/demo", endpoint);
    if let Some(cache) = cache {
        config.insert(URL_KEY.into(), ConfigValue::String(cache.into()));
    }
    __test_only_backend(
        __test_only_parse_config(&config)?,
        Some(b"test-token".to_vec()),
    )
}

fn one_slot_backend(endpoint: &str) -> HfBackend {
    let mut config = connection_config("acme/demo", endpoint);
    config.insert(MAX_IN_FLIGHT_KEY.into(), ConfigValue::Int(1));
    __test_only_backend(
        __test_only_parse_config(&config).unwrap(),
        Some(b"test-token".to_vec()),
    )
    .unwrap()
}

fn linked_redirect(url: String, etag: &str) -> CannedHttpResponse {
    CannedHttpResponse::new("302 Found", "")
        .with_header("Location", url)
        .with_header("x-linked-etag", etag)
}

async fn read(
    endpoint: &str,
    cache: Option<&str>,
    start: Option<u64>,
) -> ovstorage_plugin::Result<Vec<u8>> {
    read_from(&backend(endpoint, cache)?, start).await
}

async fn open(
    backend: &HfBackend,
    start: Option<u64>,
    cancel: Option<CancellationToken>,
) -> ovstorage_plugin::Result<ReadStream> {
    let target = ResolvedTarget {
        backend_id: BackendId("huggingface:hf://models/acme/demo/".into()),
        resolved_address: address::parse("hf://models/acme/demo/weights.bin")?,
    };
    let options = ReadOptions {
        range: start.map(|start| ByteRange {
            start,
            end_inclusive: None,
        }),
        ..Default::default()
    };
    let ReadResult::Stream { stream, .. } = backend.read(target, options, cancel).await? else {
        panic!("expected a streamed read");
    };
    Ok(stream)
}

async fn read_from(backend: &HfBackend, start: Option<u64>) -> ovstorage_plugin::Result<Vec<u8>> {
    collect(open(backend, start, None).await?).await
}

async fn collect(mut stream: ReadStream) -> ovstorage_plugin::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        bytes.extend_from_slice(&chunk?);
    }
    Ok(bytes)
}

/// A part whose body goes silent on a connection that stays open resumes
/// after the fetcher's idle budget. The Hugging Face client has no read
/// timeout of its own, so without that budget the read would wait forever.
#[tokio::test]
async fn a_part_whose_body_stalls_resumes_after_the_idle_budget() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        faults: vec![RangeFault::StallPart(2)],
        ..origin_config(OBJECT)
    })
    .await;
    let started = std::time::Instant::now();
    let bytes = tokio::time::timeout(HANG_GUARD, read(origin.endpoint(), None, None))
        .await
        .expect("the stalled part must resume within the idle budget")
        .unwrap();
    assert_eq!(bytes, OBJECT);
    assert!(started.elapsed() >= PART_IDLE_TIMEOUT);
    assert_eq!(
        origin.ranged_request_count(),
        OBJECT.len().div_ceil(PART),
        "every part once, and the stalled part again"
    );
}

/// A part that holds the only origin slot and gets no response headers
/// gives the slot back after the header budget and is retried. The Hugging
/// Face client has no timeout of its own, so without that budget the read,
/// and every other split read of the origin, would wait forever.
#[tokio::test]
async fn a_part_without_response_headers_releases_its_slot_and_retries() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        faults: vec![RangeFault::WithholdHeadersOnPart(2)],
        ..origin_config(OBJECT)
    })
    .await;
    let backend = one_slot_backend(origin.endpoint());
    let started = std::time::Instant::now();
    let bytes = tokio::time::timeout(HANG_GUARD, read_from(&backend, None))
        .await
        .expect("the part must give its slot back within the header budget")
        .unwrap();
    assert_eq!(bytes, OBJECT);
    assert!(started.elapsed() >= PART_HEADER_TIMEOUT);
    assert_eq!(
        origin.ranged_request_count(),
        OBJECT.len().div_ceil(PART),
        "every part once, and the withheld part again"
    );
}

#[tokio::test]
async fn cancelling_a_parked_read_releases_the_only_slot() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        faults: vec![RangeFault::StallPart(1)],
        ..origin_config(OBJECT)
    })
    .await;
    let backend = one_slot_backend(origin.endpoint());
    let cancel = CancellationToken::new();
    let mut stream = open(&backend, None, Some(cancel.clone())).await.unwrap();
    assert!(!stream.next().await.unwrap().unwrap().is_empty());
    origin.wait_for_in_flight_ranged(1).await;
    cancel.cancel();
    origin.wait_for_in_flight_ranged(0).await;
    let second = tokio::time::timeout(HANG_GUARD, read_from(&backend, None))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(second, OBJECT);
    assert!(origin.ranged_request_count() > 1);
    assert_eq!(
        stream.next().await.unwrap().unwrap_err().code(),
        ErrorCode::Cancelled
    );
    assert!(stream.next().await.is_none());
}

#[tokio::test]
async fn whole_object_parts_overlap_within_limit_and_carry_bearer() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        bytes_per_tick: 1,
        tick: Duration::from_millis(3),
        ..origin_config(OBJECT)
    })
    .await;
    assert_eq!(read(origin.endpoint(), None, None).await.unwrap(), OBJECT);
    let peak = origin.max_in_flight_ranged();
    assert!(
        (2..=LIMIT).contains(&peak),
        "peak concurrent ranges: {peak}"
    );
    let requests = origin.requests();
    assert_eq!(requests[0].range, None);
    for request in &requests {
        assert_eq!(request.target, "/acme/demo/resolve/main/weights.bin");
        assert_eq!(request.header("authorization"), Some("Bearer test-token"));
    }
    let mut ranges = Vec::new();
    for part in &requests[1..] {
        assert_eq!(part.header("if-match"), Some("\"blob\""));
        ranges.push(part.range.unwrap());
    }
    ranges.sort_unstable();
    assert_eq!(
        ranges,
        [
            (8, Some(15)),
            (16, Some(23)),
            (24, Some(31)),
            (32, Some(35))
        ]
    );
}

// The Hub serves a whole GET and a successful probe, then moves the next range.
fn hub_after_probe(
    object: &[u8],
    etag: &str,
    initial_redirect: Option<CannedHttpResponse>,
    responses: impl IntoIterator<Item = CannedHttpResponse>,
) -> ScriptedHttpServer {
    let initial = CannedHttpResponse::new("200 OK", str::from_utf8(object).unwrap())
        .with_header("ETag", etag)
        .truncate_body_after(PART);
    let probe = CannedHttpResponse::new(
        "206 Partial Content",
        str::from_utf8(&object[PART..2 * PART]).unwrap(),
    )
    .with_header("Content-Range", format!("bytes 8-15/{}", object.len()))
    .with_header("ETag", etag);
    ScriptedHttpServer::spawn_sequence(
        initial_redirect
            .into_iter()
            .chain([initial, probe])
            .chain(responses)
            .map(Some)
            .collect(),
    )
}

#[tokio::test]
async fn committed_hub_part_follows_a_relative_redirect_under_its_original_guard() {
    let object = &OBJECT[..3 * PART];
    // Git blob ID and SHA-256 of these 24 bytes.
    let git_oid = "bd15045f6ce8ff75747562173640456a394412c8";
    let sha256 = "93b0cabf8668e0c534c52a568957499e12a284f59d97dc9b2725ef836804875b";
    let suffix = str::from_utf8(&object[2 * PART..]).unwrap();
    for (original_tag, final_tag, final_suffix, initial_link, succeeds) in [
        (git_oid, git_oid, suffix, None, true),
        (sha256, sha256, suffix, None, true),
        (git_oid, "changed", suffix, None, false),
        ("blob", "blob", "XXXXXXXX", None, false),
        ("blob", "blob", "XXXXXXXX", Some(sha256), false),
    ] {
        let original_etag = format!("\"{original_tag}\"");
        let redirect = CannedHttpResponse::new("307 Temporary Redirect", "")
            .with_header("Location", "/renamed/object");
        let replacement = CannedHttpResponse::new("206 Partial Content", final_suffix)
            .with_header("Content-Range", "bytes 16-23/24")
            .with_header("ETag", format!("\"{final_tag}\""));
        let initial_redirect = initial_link.map(|hash| linked_redirect("/original".into(), hash));
        let hub = hub_after_probe(
            object,
            &original_etag,
            initial_redirect,
            [redirect, replacement],
        );
        let result = tokio::time::timeout(
            HANG_GUARD,
            read_from(&one_slot_backend(hub.endpoint()), None),
        )
        .await
        .unwrap();
        if succeeds {
            assert_eq!(result.unwrap(), object);
        } else {
            assert_eq!(result.unwrap_err().code(), ErrorCode::ObjectModified);
        }
        let requests = hub.requests();
        assert_eq!(requests.len(), 4 + usize::from(initial_link.is_some()));
        assert!(requests.last().unwrap().starts_with("GET /renamed/object "));
        for request in &requests[requests.len() - 2..] {
            assert!(request_has_header(
                request,
                "Authorization",
                "Bearer test-token"
            ));
            assert!(request_has_header(request, "Range", "bytes=16-23"));
            assert!(request_has_header(request, "If-Match", &original_etag));
        }
    }
}

#[tokio::test]
async fn committed_hub_part_follows_a_linked_cdn_redirect_without_the_hub_bearer() {
    let etag = format!("\"{OBJECT_SHA256}\"");
    for (cached, linked) in [
        (false, OBJECT_SHA256),
        (false, "different"),
        (true, OBJECT_SHA256),
    ] {
        let cdn = RangeOrigin::spawn(RangeOriginConfig {
            etag: Some(OBJECT_SHA256.into()),
            ..origin_config(OBJECT)
        })
        .await;
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
            upstream: cdn.endpoint().into(),
        });
        let next = if cached {
            "https://cdn.example/bytes".into()
        } else {
            cdn.url("bytes")
        };
        let hub = hub_after_probe(OBJECT, &etag, None, [linked_redirect(next, linked)]);
        let result = tokio::time::timeout(
            HANG_GUARD,
            read(hub.endpoint(), cached.then(|| proxy.endpoint()), None),
        )
        .await
        .unwrap();
        if linked != OBJECT_SHA256 {
            assert_eq!(result.unwrap_err().code(), ErrorCode::ObjectModified);
            assert!(cdn.requests().is_empty());
            continue;
        }
        assert_eq!(result.unwrap(), OBJECT);
        let requests = cdn.requests();
        if cached {
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].range, Some((16, Some(35))));
            assert_eq!(proxy.requests().len(), 1);
        } else {
            assert_eq!(requests.len(), 3);
        }
        for request in &requests {
            assert_eq!(request.header("authorization"), None);
            assert_eq!(request.header("if-match"), Some(etag.as_str()));
        }
    }
}

#[tokio::test]
async fn open_ended_reads_keep_the_original_range_when_part_headers_select_the_bytes() {
    let start = 6;
    for vary in ["Range", "If-Match"] {
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            extra_headers: vec![("Vary".into(), vary.into())],
            faults: vec![RangeFault::CorruptPart(2)],
            ..origin_config(OBJECT)
        })
        .await;
        assert_eq!(
            read(origin.endpoint(), None, Some(start)).await.unwrap(),
            &OBJECT[start as usize..]
        );
        let requests = origin.requests();
        assert_eq!(requests.len(), 1, "Vary: {vary}");
        assert_eq!(requests[0].range, Some((start, None)));
    }
}

#[tokio::test]
async fn an_open_hub_read_cannot_fetch_parts_with_a_replacement_bearer() {
    use support::mock_hub::{add_connection, empty_layer, token_bundle};

    let replacement = vec![b'!'; OBJECT.len()];
    for varies in [true, false] {
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            varied_object: varies.then(|| {
                (
                    "Authorization".into(),
                    "Bearer hf_B".into(),
                    Arc::new(replacement.clone()),
                )
            }),
            etag: None,
            last_modified: Some((
                "Sun, 06 Nov 1994 08:49:37 GMT".into(),
                "Sun, 06 Nov 1994 08:50:37 GMT".into(),
            )),
            metadata_route: Some(("/resolve/".into(), r#"{"name":"tester"}"#.into())),
            stall_full_body_after: (!varies).then_some(PART),
            ..origin_config(OBJECT)
        })
        .await;
        let layer = empty_layer().await;
        let mut config = connection_config("acme/demo", origin.endpoint());
        config.insert(MAX_IN_FLIGHT_KEY.into(), ConfigValue::Int(1));
        let connection = add_connection(
            &layer,
            ConnectionRequest {
                backend_kind: "huggingface".into(),
                config,
                credentials: token_bundle("hf_A"),
                persist: false,
                display_name: None,
            },
        )
        .await
        .unwrap();
        let url = address::parse("hf://models/acme/demo/weights.bin").unwrap();
        let (mut stream, _) = layer
            .read_stream(url.clone(), ReadOptions::default(), None)
            .await
            .unwrap();
        if !varies {
            // Only the accepted probe can deliver bytes past the stalled prefix.
            let mut bytes = Vec::new();
            tokio::time::timeout(HANG_GUARD, async {
                while bytes.len() < 2 * PART {
                    bytes.extend_from_slice(&stream.next().await.unwrap().unwrap());
                }
            })
            .await
            .expect("the stream delivers the first complete range");
            assert_eq!(bytes, &OBJECT[..2 * PART]);
        }
        layer
            .update_connection_credentials(
                Request::new(UpdateConnectionCredentialsRequest {
                    key: ConnectionKey {
                        target: "huggingface".into(),
                        id: connection.id,
                    },
                    credentials: token_bundle("hf_B"),
                }),
                None,
            )
            .await
            .unwrap();
        if varies {
            assert_eq!(collect(stream).await.unwrap(), OBJECT);
            assert_eq!(origin.ranged_request_count(), 0);
        } else {
            // The file did not change, so a retried read under the new token
            // can succeed.
            assert_eq!(
                collect(stream).await.unwrap_err().code(),
                ErrorCode::Transient
            );
            // One more part may already be in flight under the first token.
            assert!((1..=2).contains(&origin.ranged_request_count()));
        }
        let requests = origin.requests();
        let resolves: Vec<_> = requests
            .iter()
            .filter(|r| r.target.contains("/resolve/"))
            .collect();
        assert_eq!(resolves.len(), 1 + origin.ranged_request_count());
        assert!(
            resolves
                .iter()
                .all(|r| r.header("authorization") == Some("Bearer hf_A"))
        );
        if varies {
            let (bytes, _) = layer
                .read_bytes(url, ReadOptions::default(), None)
                .await
                .unwrap();
            assert_eq!(bytes, replacement);
        }
    }
}

/// A probe that finds the Hub credentials changed since the read began
/// declines, so the original response finishes the read rather than failing it.
#[tokio::test]
async fn a_probe_after_a_credential_update_declines_to_the_original_response() {
    use support::mock_hub::{add_connection, empty_layer, token_bundle};

    let origin = RangeOrigin::spawn(RangeOriginConfig {
        faults: vec![RangeFault::StallPart(1)],
        bytes_per_tick: 1,
        tick: Duration::from_millis(40),
        metadata_route: Some(("/resolve/".into(), r#"{"name":"tester"}"#.into())),
        ..origin_config(OBJECT)
    })
    .await;
    let layer = empty_layer().await;
    let mut config = connection_config("acme/demo", origin.endpoint());
    config.insert(MAX_IN_FLIGHT_KEY.into(), ConfigValue::Int(1));
    let connection = add_connection(
        &layer,
        ConnectionRequest {
            backend_kind: "huggingface".into(),
            config,
            credentials: token_bundle("hf_A"),
            persist: false,
            display_name: None,
        },
    )
    .await
    .unwrap();
    let url = address::parse("hf://models/acme/demo/weights.bin").unwrap();
    // The first read's probe takes the only part slot and stalls there.
    let (mut holder, _) = layer
        .read_stream(url.clone(), ReadOptions::default(), None)
        .await
        .unwrap();
    assert!(!holder.next().await.unwrap().unwrap().is_empty());
    origin.wait_for_in_flight_ranged(1).await;
    // The second read starts under the first token, and its probe waits for
    // that slot.
    let (reader, _) = layer
        .read_stream(url, ReadOptions::default(), None)
        .await
        .unwrap();
    let reader = tokio::spawn(collect(reader));
    tokio::time::sleep(Duration::from_millis(50)).await;
    layer
        .update_connection_credentials(
            Request::new(UpdateConnectionCredentialsRequest {
                key: ConnectionKey {
                    target: "huggingface".into(),
                    id: connection.id,
                },
                credentials: token_bundle("hf_B"),
            }),
            None,
        )
        .await
        .unwrap();
    drop(holder);
    let bytes = tokio::time::timeout(HANG_GUARD, reader)
        .await
        .expect("the original response finishes the read")
        .unwrap()
        .unwrap();
    assert_eq!(bytes, OBJECT);
    assert_eq!(
        origin.ranged_request_count(),
        1,
        "the second read's probe is never sent under the new token"
    );
}

#[tokio::test]
async fn direct_parts_verify_the_whole_objects_content_md5_at_eof() {
    for corrupt in [false, true] {
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            extra_headers: vec![("Content-MD5".into(), "bSKGMBJlUS8Bl4HMDOejnw==".into())],
            faults: if corrupt {
                vec![RangeFault::CorruptPart(2)]
            } else {
                vec![]
            },
            ..origin_config(OBJECT)
        })
        .await;
        let backend = backend(origin.endpoint(), None).unwrap();
        let mut stream = open(&backend, None, None).await.unwrap();
        let mut bytes = Vec::new();
        while bytes.len() < OBJECT.len() {
            bytes.extend_from_slice(&stream.next().await.unwrap().unwrap());
        }
        assert_eq!(bytes.len(), OBJECT.len());
        if corrupt {
            assert_ne!(bytes, OBJECT);
            assert_eq!(
                stream.next().await.unwrap().unwrap_err().code(),
                ErrorCode::ContentChecksumMismatch
            );
        } else {
            assert_eq!(bytes, OBJECT);
        }
        assert!(stream.next().await.is_none());
        let requests = origin.requests();
        assert_eq!(requests[0].range, None);
        for part in &requests[1..] {
            assert_eq!(part.header("if-match"), Some("\"blob\""));
        }
        assert_eq!(
            origin.ranged_request_count(),
            OBJECT.len().div_ceil(PART) - 1
        );
    }
}

#[tokio::test]
async fn linked_lfs_sha256_takes_precedence_over_the_cdns_content_md5() {
    let cdn = RangeOrigin::spawn(RangeOriginConfig {
        // The CDN advertises the MD5 of an empty body.
        extra_headers: vec![("Content-MD5".into(), "1B2M2Y8AsgTpgAmY7PhCfg==".into())],
        ..origin_config(OBJECT)
    })
    .await;
    let hub = ScriptedHttpServer::spawn(linked_redirect(cdn.url("/download"), OBJECT_SHA256));
    assert_eq!(read(hub.endpoint(), None, None).await.unwrap(), OBJECT);
    assert_eq!(cdn.ranged_request_count(), OBJECT.len().div_ceil(PART) - 1);
}

#[tokio::test]
async fn corrupt_lfs_part_reports_checksum_mismatch_after_the_full_body() {
    for start in [None, Some(0)] {
        let cdn = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![RangeFault::CorruptPart(3)],
            ..origin_config(OBJECT)
        })
        .await;
        let hub = ScriptedHttpServer::spawn(linked_redirect(cdn.url("/download"), OBJECT_SHA256));
        let backend = backend(hub.endpoint(), None).unwrap();
        let mut stream = open(&backend, start, None).await.unwrap();
        let mut bytes = Vec::new();
        while bytes.len() < OBJECT.len() {
            bytes.extend_from_slice(&stream.next().await.unwrap().unwrap());
        }
        assert_eq!(bytes.len(), OBJECT.len());
        assert_ne!(bytes, OBJECT);
        assert_eq!(
            stream.next().await.unwrap().unwrap_err().code(),
            ErrorCode::ContentChecksumMismatch
        );
        assert!(stream.next().await.is_none());
        assert_eq!(
            cdn.ranged_request_count(),
            OBJECT.len().div_ceil(PART) - 1 + usize::from(start.is_some())
        );
    }
}

#[tokio::test]
async fn split_bucket_read_keeps_the_xet_hash_as_metadata() {
    let xet_hash = "ab".repeat(32);
    let cdn = RangeOrigin::spawn(origin_config(OBJECT)).await;
    let hub = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("302 Found", "")
            .with_header("Location", cdn.url("/bucket"))
            .with_header("x-xet-hash", &xet_hash),
    );
    let mut config = connection_config("acme/demo", hub.endpoint());
    config.insert("repo_type".into(), ConfigValue::String("bucket".into()));
    let backend = __test_only_backend(__test_only_parse_config(&config).unwrap(), None).unwrap();
    let target = ResolvedTarget {
        backend_id: BackendId("huggingface:hf://buckets/acme/demo/".into()),
        resolved_address: address::parse("hf://buckets/acme/demo/weights.bin").unwrap(),
    };
    let ReadResult::Stream { stream, info } = backend
        .read(target, ReadOptions::default(), None)
        .await
        .unwrap()
    else {
        panic!("expected a streamed bucket read");
    };
    assert!(info.checksums.is_empty());
    assert_eq!(
        info.system_metadata.unwrap().get("hf.xet-hash"),
        Some(&xet_hash)
    );
    assert_eq!(collect(stream).await.unwrap(), OBJECT);
    assert_eq!(cdn.ranged_request_count(), OBJECT.len().div_ceil(PART) - 1);
}

/// The Xet CDN lists CORS selectors in `Vary` on its 200 and its 206. The
/// client sends none of those headers, so they cannot select another
/// representation for a part, and the read still splits.
#[tokio::test]
async fn cdn_reads_split_under_the_cdns_cors_vary_selectors() {
    let cdn = RangeOrigin::spawn(RangeOriginConfig {
        extra_headers: vec![(
            "vary".into(),
            "origin, access-control-request-method, access-control-request-headers".into(),
        )],
        ..origin_config(OBJECT)
    })
    .await;
    let hub = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("302 Found", "")
            .with_header("Location", cdn.url("/bucket"))
            .with_header("x-xet-hash", "ab".repeat(32)),
    );
    let mut config = connection_config("acme/demo", hub.endpoint());
    config.insert("repo_type".into(), ConfigValue::String("bucket".into()));
    let backend = __test_only_backend(__test_only_parse_config(&config).unwrap(), None).unwrap();
    let target = ResolvedTarget {
        backend_id: BackendId("huggingface:hf://buckets/acme/demo/".into()),
        resolved_address: address::parse("hf://buckets/acme/demo/weights.bin").unwrap(),
    };
    let ReadResult::Stream { stream, .. } = backend
        .read(target, ReadOptions::default(), None)
        .await
        .unwrap()
    else {
        panic!("expected a streamed bucket read");
    };
    assert_eq!(collect(stream).await.unwrap(), OBJECT);
    assert_eq!(cdn.ranged_request_count(), OBJECT.len().div_ceil(PART) - 1);
}

#[tokio::test]
async fn open_ended_parts_use_the_settled_cdn_url_without_the_hub_token() {
    let cdn = RangeOrigin::spawn(origin_config(OBJECT)).await;
    let path = "/download?signature=grant";
    let hub = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("302 Found", "")
            .with_header("Location", cdn.url(path))
            .with_header("x-linked-etag", OBJECT_SHA256),
    );
    assert_eq!(
        read(hub.endpoint(), None, Some(6)).await.unwrap(),
        &OBJECT[6..]
    );
    assert_eq!(hub.hits(), 1);
    assert!(request_has_header(
        &hub.requests()[0],
        "authorization",
        "Bearer test-token"
    ));
    let requests = cdn.requests();
    assert_eq!(requests[0].range, Some((6, None)));
    let mut ranges = Vec::new();
    for request in &requests {
        assert_eq!(request.target, path);
        assert_eq!(request.header("authorization"), None);
    }
    for part in &requests[1..] {
        assert_eq!(part.header("if-match"), Some("\"blob\""));
        ranges.push(part.range.unwrap());
    }
    ranges.sort_unstable();
    assert_eq!(ranges, [(14, Some(21)), (22, Some(29)), (30, Some(35))]);
}

#[tokio::test]
async fn cdn_reads_without_a_linked_identity_finish_on_the_original_response() {
    for (start, path, first_followup) in [
        (None, "/download?Expires=4102444800&Signature=grant", 1),
        (Some(6), "/opaque-grant/download", 2),
    ] {
        // The CDN accepts the initial GET and refuses the first follow-up range.
        let cdn = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![RangeFault::Forbid403OnPart(first_followup)],
            ..origin_config(OBJECT)
        })
        .await;
        let hub = ScriptedHttpServer::spawn(
            CannedHttpResponse::new("302 Found", "").with_header("Location", cdn.url(path)),
        );
        assert_eq!(
            read(hub.endpoint(), None, start).await.unwrap(),
            &OBJECT[start.unwrap_or(0) as usize..]
        );
        assert_eq!(hub.hits(), 1);
        let requests = cdn.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].range, start.map(|offset| (offset, None)));
        assert_eq!(requests[0].target, path);
        assert_eq!(requests[0].header("authorization"), None);
    }
}

#[tokio::test]
async fn a_forbidden_cdn_probe_finishes_on_the_original_response_without_renewal() {
    let cdn = RangeOrigin::spawn(RangeOriginConfig {
        faults: vec![RangeFault::Forbid403OnPart(1)],
        ..origin_config(OBJECT)
    })
    .await;
    let hub = ScriptedHttpServer::spawn(linked_redirect(cdn.url("download"), OBJECT_SHA256));
    assert_eq!(read(hub.endpoint(), None, None).await.unwrap(), OBJECT);
    assert_eq!(hub.hits(), 1);
    let requests = cdn.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].range, None);
    assert_eq!(requests[1].range, Some((8, Some(15))));
    assert_eq!(requests[1].header("if-match"), Some("\"blob\""));
}

#[tokio::test]
async fn rejected_committed_cdn_part_renews_its_guarded_range_for_the_original_object() {
    for (fault, linked_etag, cdn_etag) in [
        (RangeFault::Forbid403OnPart(2), OBJECT_SHA256, "blob"),
        (RangeFault::Redirect307OnPart(2), OBJECT_SHA256, "blob"),
        (
            RangeFault::Forbid403OnPart(2),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "blob",
        ),
        (
            RangeFault::Forbid403OnPart(2),
            OBJECT_SHA256,
            "different-wire-etag",
        ),
    ] {
        let stale = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![fault],
            ..origin_config(OBJECT)
        })
        .await;
        let fresh = RangeOrigin::spawn(RangeOriginConfig {
            etag: Some(cdn_etag.into()),
            ..origin_config(OBJECT)
        })
        .await;
        let hub = ScriptedHttpServer::spawn_sequence(vec![
            Some(linked_redirect(stale.url("/opaque/stale"), OBJECT_SHA256)),
            Some(linked_redirect(fresh.url("/opaque/fresh"), linked_etag)),
        ]);
        let backend = one_slot_backend(hub.endpoint());
        let result = read_from(&backend, None).await;

        let original = stale.requests();
        assert_eq!(original.len(), 3);
        assert_eq!(original[1].range, Some((8, Some(15))));
        assert_eq!(original[2].range, Some((16, Some(23))));
        let renewals = hub.requests();
        assert_eq!(
            renewals.len(),
            2,
            "expected one Hub renewal for {fault:?}: {result:?}"
        );
        let renewed = fresh.requests();
        assert!(request_has_header(&renewals[1], "Range", "bytes=16-23"));
        assert!(renewals.iter().all(|r| request_has_header(
            r,
            "Authorization",
            "Bearer test-token"
        )));
        assert!(
            original
                .iter()
                .chain(&renewed)
                .all(|r| r.header("authorization").is_none())
        );
        assert!(renewals.iter().all(|req| {
            request_header_names(req)
                .iter()
                .all(|key| !key.eq_ignore_ascii_case("if-match"))
        }));
        if linked_etag != OBJECT_SHA256 {
            assert_eq!(result.unwrap_err().code(), ErrorCode::ObjectModified);
            assert!(renewed.is_empty());
        } else {
            assert_eq!(renewed[0].range, original[2].range);
            for part in &renewed {
                assert_eq!(part.header("if-match"), Some("\"blob\""));
            }
            if cdn_etag == "blob" {
                assert_eq!(result.unwrap(), OBJECT);
                assert_eq!(renewed.len(), 3);
            } else {
                assert_eq!(result.unwrap_err().code(), ErrorCode::ObjectModified);
                assert_eq!(renewed.len(), 1);
            }
        }
    }
}

#[tokio::test]
async fn a_range_scoped_replacement_is_renewed_for_the_next_part() {
    for (refusal, targeted_failure) in [
        (RangeFault::Forbid403OnPart(2), None),
        (RangeFault::Gone410OnPart(2), None),
        (RangeFault::Reject416OnPart(2), None),
        (
            RangeFault::Gone410OnPart(2),
            Some((RangeFault::Gone410OnPart(1), ErrorCode::NotFound)),
        ),
        (
            RangeFault::Reject416OnPart(2),
            Some((RangeFault::Reject416OnPart(1), ErrorCode::Transient)),
        ),
    ] {
        let stale = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![RangeFault::Forbid403OnPart(2)],
            ..origin_config(OBJECT)
        })
        .await;
        // The grant for 16-23 refuses the next part, 24-31.
        let scoped = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![refusal],
            ..origin_config(OBJECT)
        })
        .await;
        let fresh = RangeOrigin::spawn(RangeOriginConfig {
            faults: targeted_failure
                .map(|(fault, _)| fault)
                .into_iter()
                .collect(),
            ..origin_config(OBJECT)
        })
        .await;
        let hub = ScriptedHttpServer::spawn_sequence(vec![
            Some(linked_redirect(stale.url("/original"), OBJECT_SHA256)),
            Some(linked_redirect(scoped.url("/signed/16-23"), OBJECT_SHA256)),
            Some(linked_redirect(fresh.url("/replacement"), OBJECT_SHA256)),
        ]);
        let result = read_from(&one_slot_backend(hub.endpoint()), None).await;
        if let Some((_, expected)) = targeted_failure {
            assert_eq!(result.unwrap_err().code(), expected);
            assert_eq!(fresh.ranged_request_count(), 1);
        } else {
            assert_eq!(result.unwrap(), OBJECT);
        }
        let hub_requests = hub.requests();
        assert_eq!(hub_requests.len(), 3);
        assert!(request_has_header(&hub_requests[1], "Range", "bytes=16-23"));
        assert!(request_has_header(&hub_requests[2], "Range", "bytes=24-31"));
        let scoped_parts = scoped.requests();
        let fresh_parts = fresh.requests();
        assert_eq!(scoped_parts.len(), 2);
        assert_eq!(scoped_parts[0].range, Some((16, Some(23))));
        assert_eq!(scoped_parts[1].range, Some((24, Some(31))));
        assert_eq!(fresh_parts[0].range, scoped_parts[1].range);
        for part in scoped_parts.iter().chain(&fresh_parts) {
            assert_eq!(part.header("if-match"), Some("\"blob\""));
            assert_eq!(part.header("authorization"), None);
        }
    }
}

#[tokio::test]
async fn reads_from_distinct_stale_origins_share_the_replacement_cdns_only_slot() {
    let stale_config = RangeOriginConfig {
        faults: vec![RangeFault::Forbid403OnPart(2)],
        stall_full_body_after: Some(PART),
        ..origin_config(OBJECT)
    };
    let first = RangeOrigin::spawn(stale_config.clone()).await;
    let second = RangeOrigin::spawn(stale_config).await;
    let fresh = RangeOrigin::spawn(RangeOriginConfig {
        bytes_per_tick: 1,
        tick: Duration::from_millis(5),
        ..origin_config(OBJECT)
    })
    .await;
    let hub = ScriptedHttpServer::spawn_sequence(vec![
        Some(linked_redirect(first.url("/original"), OBJECT_SHA256)),
        Some(linked_redirect(second.url("/original"), OBJECT_SHA256)),
        Some(linked_redirect(fresh.url("/replacement"), OBJECT_SHA256)),
    ]);
    let backend = one_slot_backend(hub.endpoint());
    // Settle both initial responses before either read requests a range.
    let mut a = open(&backend, None, None).await.unwrap();
    let mut b = open(&backend, None, None).await.unwrap();
    // Deliver both probes and park the consumers while the next parts renew.
    tokio::time::timeout(HANG_GUARD, async {
        for stream in [&mut a, &mut b] {
            let mut delivered = Vec::new();
            while delivered.len() < 2 * PART {
                delivered.extend_from_slice(&stream.next().await.unwrap().unwrap());
            }
            assert_eq!(delivered, &OBJECT[..2 * PART]);
        }
    })
    .await
    .expect("both streams deliver their accepted probe");
    tokio::time::timeout(HANG_GUARD, async {
        while fresh.ranged_request_count() < 2 {
            tokio::task::yield_now().await;
        }
        fresh.wait_for_in_flight_ranged(0).await;
    })
    .await
    .expect("both committed parts reach the replacement CDN before the reads drain");
    assert_eq!(
        fresh.requests().iter().map(|r| r.range).collect::<Vec<_>>(),
        [Some((16, Some(23))); 2]
    );
    let (a, b) = tokio::time::timeout(HANG_GUARD, async {
        tokio::try_join!(collect(a), collect(b))
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(a, &OBJECT[2 * PART..]);
    assert_eq!(b, &OBJECT[2 * PART..]);
    assert_eq!(first.ranged_request_count(), 2);
    assert_eq!(second.ranged_request_count(), 2);
    assert_eq!(hub.hits(), 4);
    assert_eq!(
        fresh.ranged_request_count(),
        2 * (OBJECT.len().div_ceil(PART) - 2)
    );
    assert_eq!(fresh.max_in_flight_ranged(), 1);
}

#[tokio::test]
async fn renewed_grant_follows_hub_and_cdn_hops() {
    let stale = RangeOrigin::spawn(RangeOriginConfig {
        faults: vec![RangeFault::Forbid403OnPart(2)],
        ..origin_config(OBJECT)
    })
    .await;
    let fresh = RangeOrigin::spawn(origin_config(OBJECT)).await;
    let redirect = |url| CannedHttpResponse::new("302 Found", "").with_header("Location", url);
    let initial_cdn_hop = ScriptedHttpServer::spawn(redirect(stale.url("stale")));
    let cdn_hop = ScriptedHttpServer::spawn(redirect(fresh.url("bytes")));
    let hub = ScriptedHttpServer::spawn_sequence(vec![
        Some(
            redirect(initial_cdn_hop.endpoint().to_owned())
                .with_header("x-linked-etag", OBJECT_SHA256),
        ),
        Some(redirect("/renamed/resolve".into())),
        Some(redirect(cdn_hop.endpoint().to_owned()).with_header("x-linked-etag", OBJECT_SHA256)),
    ]);
    let backend = one_slot_backend(hub.endpoint());
    let body = tokio::time::timeout(HANG_GUARD, read_from(&backend, None))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(body, OBJECT);
    assert_eq!(initial_cdn_hop.hits(), 1);
    let requests = hub.requests();
    assert!(requests[2].starts_with("GET /renamed/resolve "));
    assert!(
        requests
            .iter()
            .all(|r| request_has_header(r, "Authorization", "Bearer test-token"))
    );
    let cdn_requests = cdn_hop.requests();
    assert_eq!(cdn_requests.len(), 1);
    let hop = &cdn_requests[0];
    assert!(request_has_header(hop, "Range", "bytes=16-23"));
    assert!(request_has_header(hop, "If-Match", "\"blob\""));
    assert!(
        request_header_names(hop)
            .iter()
            .all(|k| !k.eq_ignore_ascii_case("authorization"))
    );
    let parts = fresh.requests();
    assert_eq!(parts.len(), OBJECT.len().div_ceil(PART) - 2);
    for final_request in parts {
        assert_eq!(final_request.header("authorization"), None);
        assert_eq!(final_request.header("if-match"), Some("\"blob\""));
    }
}

#[tokio::test]
async fn concurrent_reads_share_the_connection_limit() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        bytes_per_tick: 1,
        tick: Duration::from_millis(3),
        ..origin_config(OBJECT)
    })
    .await;
    let backend = backend(origin.endpoint(), None).unwrap();
    let (a, b) = tokio::try_join!(read_from(&backend, None), read_from(&backend, None)).unwrap();
    assert_eq!(a, OBJECT);
    assert_eq!(b, OBJECT);
    assert!((2..=LIMIT).contains(&origin.max_in_flight_ranged()));
}

#[tokio::test]
async fn repository_connections_on_one_layer_share_the_origin_limit() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        bytes_per_tick: 1,
        tick: Duration::from_millis(3),
        ..origin_config(OBJECT)
    })
    .await;
    let layer = HfLayerFactory::default()
        .create_backend("huggingface", &LayerConfig::new(), None)
        .await
        .unwrap();
    for repo in ["acme/first", "acme/second"] {
        let connection = ConnectionRequest {
            backend_kind: "huggingface".into(),
            config: connection_config(repo, origin.endpoint()),
            credentials: SecretBundle::default(),
            persist: false,
            display_name: None,
        };
        layer
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "huggingface".into(),
                    connection,
                }),
                None,
            )
            .await
            .unwrap();
    }
    let read = |repo: &str| {
        let url = address::parse(&format!("hf://models/{repo}/weights.bin")).unwrap();
        layer.read_bytes(url, ReadOptions::default(), None)
    };
    let ((a, _), (b, _)) = tokio::try_join!(read("acme/first"), read("acme/second")).unwrap();
    assert_eq!(a, OBJECT);
    assert_eq!(b, OBJECT);
    assert_eq!(
        origin.ranged_request_count(),
        2 * (OBJECT.len().div_ceil(PART) - 1)
    );
    assert_eq!(origin.max_in_flight_ranged(), LIMIT);
}

#[tokio::test]
async fn a_transient_part_refusal_retries_only_that_range() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        faults: vec![RangeFault::Unavailable503OnPart(1)],
        ..origin_config(OBJECT)
    })
    .await;
    assert_eq!(read(origin.endpoint(), None, None).await.unwrap(), OBJECT);
    let requests = origin.requests();
    assert_eq!(requests.len(), OBJECT.len().div_ceil(PART) + 1);
    assert_eq!(requests[1].range, Some((8, Some(15))));
    assert_eq!(requests[2].range, requests[1].range);
}

#[tokio::test]
async fn another_read_probes_during_retry_after_with_one_origin_slot() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        bytes_per_tick: PART,
        tick: Duration::from_millis(1),
        faults: vec![RangeFault::Throttle429OnPart(2)],
        ..origin_config(OBJECT)
    })
    .await;
    let backend = one_slot_backend(origin.endpoint());
    let mut first = open(&backend, None, None).await.unwrap();
    let mut prefix = Vec::new();
    while prefix.len() < 2 * PART {
        prefix.extend_from_slice(&first.next().await.unwrap().unwrap());
    }
    assert_eq!(prefix, &OBJECT[..2 * PART]);
    // The probe succeeded. The next range is committed and must be retried.
    tokio::time::pause();
    let paused_at = tokio::time::Instant::now();
    let second = async {
        while origin.ranged_request_count() < 2 {
            tokio::task::yield_now().await;
        }
        // Pacing keeps the original body pending until the clock advances.
        // Only the second read's closed range can arrive at this offset.
        read_from(&backend, Some(1)).await
    };
    let observe_backoff = async {
        // Keep real loopback I/O running with Retry-After frozen until the second probe arrives.
        let wall_deadline = std::time::Instant::now() + HANG_GUARD;
        while !origin
            .requests()
            .iter()
            .any(|request| request.range == Some((9, Some(16))))
        {
            assert!(
                std::time::Instant::now() < wall_deadline,
                "second probe did not reach the origin during the committed part's backoff"
            );
            tokio::task::yield_now().await;
        }
        assert_eq!(tokio::time::Instant::now(), paused_at);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::resume();
    };
    let reads = async { tokio::try_join!(collect(first), second) };
    let (reads, ()) = tokio::join!(tokio::time::timeout(HANG_GUARD, reads), observe_backoff);
    let (first, second) = reads.unwrap().unwrap();
    assert_eq!(first, &OBJECT[2 * PART..]);
    assert_eq!(second, &OBJECT[1..]);
    let closed: Vec<_> = origin
        .requests()
        .into_iter()
        .filter_map(|request| request.range)
        .filter(|(_, end)| end.is_some())
        .collect();
    assert_eq!(closed[0], (8, Some(15)));
    assert_eq!(closed[1], (16, Some(23)));
    assert_eq!(closed[2], (9, Some(16)));
    assert!(closed[3..].contains(&closed[1]));
}

#[tokio::test]
async fn declined_probe_delivers_original_body_once() {
    for fault in [
        RangeFault::ServeFullBodyOnPart(1),
        RangeFault::ChangeTotalOnPart(1),
        RangeFault::ShiftRangeOnPart(1),
        RangeFault::Reject416OnPart(1),
        RangeFault::Reject400OnPart(1),
    ] {
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![fault],
            ..origin_config(OBJECT)
        })
        .await;
        assert_eq!(read(origin.endpoint(), None, None).await.unwrap(), OBJECT);
        assert_eq!(origin.requests().len(), 2);
        assert_eq!(origin.ranged_request_count(), 1);
    }
}

#[tokio::test]
async fn changed_part_etag_fails_the_stream() {
    let origin = RangeOrigin::spawn(RangeOriginConfig {
        faults: vec![RangeFault::ChangeEtagOnPart(2)],
        ..origin_config(OBJECT)
    })
    .await;
    assert_eq!(
        read(origin.endpoint(), None, None)
            .await
            .unwrap_err()
            .code(),
        ErrorCode::ObjectModified
    );
}

#[tokio::test]
async fn failed_part_precondition_is_object_modified() {
    let hub = ScriptedHttpServer::spawn_sequence(vec![
        Some(
            CannedHttpResponse::new("200 OK", std::str::from_utf8(OBJECT).unwrap())
                .with_header("ETag", "\"blob\""),
        ),
        Some(CannedHttpResponse::new("412 Precondition Failed", "")),
    ]);
    assert_eq!(
        read(hub.endpoint(), None, None).await.unwrap_err().code(),
        ErrorCode::ObjectModified
    );
}

#[tokio::test]
async fn one_part_uses_only_the_initial_request() {
    let origin = RangeOrigin::spawn(origin_config(&OBJECT[..PART])).await;
    assert_eq!(
        read(origin.endpoint(), None, None).await.unwrap(),
        &OBJECT[..PART]
    );
    assert_eq!(origin.requests().len(), 1);
}

#[tokio::test]
async fn direct_cdn_renewed_onto_the_cache_fetches_one_guarded_suffix() {
    for etag in ["blob", "changed"] {
        let stale = RangeOrigin::spawn(RangeOriginConfig {
            stall_full_body_after: Some(PART),
            faults: vec![RangeFault::Forbid403OnPart(2)],
            ..origin_config(OBJECT)
        })
        .await;
        let fresh = RangeOrigin::spawn(RangeOriginConfig {
            etag: Some(etag.into()),
            ..origin_config(OBJECT)
        })
        .await;
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
            upstream: fresh.endpoint().into(),
        });
        let hub = ScriptedHttpServer::spawn_sequence(vec![
            Some(linked_redirect(stale.url("object"), OBJECT_SHA256)),
            Some(linked_redirect(
                "https://cdn.example/renewed".into(),
                OBJECT_SHA256,
            )),
        ]);
        let mut config = connection_config("acme/demo", hub.endpoint());
        config.insert(URL_KEY.into(), ConfigValue::String(proxy.endpoint().into()));
        config.insert(MAX_IN_FLIGHT_KEY.into(), ConfigValue::Int(1));
        let backend =
            __test_only_backend(__test_only_parse_config(&config).unwrap(), None).unwrap();
        let result = tokio::time::timeout(HANG_GUARD, read_from(&backend, None))
            .await
            .expect("the renewed grant serves the unread suffix");
        assert_eq!(stale.ranged_request_count(), 2);
        let proxied = proxy.requests();
        assert_eq!(proxied.len(), 1);
        assert!(request_has_header(&proxied[0], "Range", "bytes=16-35"));
        assert!(request_has_header(&proxied[0], "If-Match", "\"blob\""));
        if etag == "blob" {
            assert_eq!(result.unwrap(), OBJECT);
        } else {
            assert_eq!(result.unwrap_err().code(), ErrorCode::ObjectModified);
        }
    }
}

#[tokio::test]
async fn cache_routed_final_hop_uses_one_stream() {
    let cdn = RangeOrigin::spawn(origin_config(OBJECT)).await;
    let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
        upstream: cdn.endpoint().into(),
    });
    let hub = ScriptedHttpServer::spawn(linked_redirect(
        "https://cdn.example/download?signature=grant".into(),
        OBJECT_SHA256,
    ));
    assert_eq!(
        read(hub.endpoint(), Some(proxy.endpoint()), None)
            .await
            .unwrap(),
        OBJECT
    );
    assert_eq!(hub.hits(), 1);
    assert_eq!(proxy.requests().len(), 1);
    let requests = cdn.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].range, None);
    assert_eq!(requests[0].header("authorization"), None);
}
