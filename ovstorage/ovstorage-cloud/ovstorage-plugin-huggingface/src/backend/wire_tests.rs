// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Wire-level behavior against a scripted loopback hub. These pin the
//! range/stream/pin plumbing the conformance sweep's registry scenarios do
//! not reach.

use std::collections::HashMap;

use futures::StreamExt;
use ovstorage_plugin::*;
use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

use crate::backend::HfBackend;
use crate::backend::read::MAX_RESOLVE_HOPS;
use crate::errors::map_reqwest_error;
use crate::http::build_http_client;
use crate::{__test_only_backend, __test_only_parse_config};

fn backend_for(server: &ScriptedHttpServer, token: Option<&str>) -> HfBackend {
    backend_for_endpoint(server.endpoint(), token)
}

fn backend_for_endpoint(endpoint: &str, token: Option<&str>) -> HfBackend {
    let mut config = HashMap::new();
    config.insert("repo_id".into(), ConfigValue::String("acme/demo".into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint.into()));
    let config = __test_only_parse_config(&config).unwrap();
    __test_only_backend(config, token.map(|token| token.as_bytes().to_vec())).unwrap()
}

/// A loopback origin that answers one `resolve` GET with headers promising
/// a large body but writes only `prefix` bytes and then holds the socket
/// open, so `read`'s stream yields the prefix (proving it did not buffer
/// the whole object) and then pends — the shape both the streaming and
/// cancellation invariants need. Returns the endpoint; the listener thread
/// keeps the connection alive until the process exits.
fn spawn_one_chunk_then_stall(prefix: &'static [u8], promised_len: usize) -> String {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let header =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {promised_len}\r\nETag: \"e\"\r\n\r\n");
            if stream.write_all(header.as_bytes()).is_err() {
                continue;
            }
            let _ = stream.write_all(prefix);
            let _ = stream.flush();
            // Hold the body open so the stream pends after the prefix.
            std::thread::sleep(std::time::Duration::from_secs(30));
        }
    });
    endpoint
}

fn target(address: &str) -> ResolvedTarget {
    ResolvedTarget {
        backend_id: BackendId("huggingface:test".into()),
        resolved_address: address::parse(address).unwrap(),
    }
}

fn ranged(start: u64, end_inclusive: Option<u64>) -> ReadOptions {
    ReadOptions {
        range: Some(ByteRange {
            start,
            end_inclusive,
        }),
        ..ReadOptions::default()
    }
}

#[tokio::test]
async fn ranged_read_uses_content_range_total_for_size() {
    let server = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("206 Partial Content", "bcde")
            .with_header("Content-Range", "bytes 1-4/100")
            .with_header("ETag", "\"e1\""),
    );
    let backend = backend_for(&server, None);
    let result = backend
        .read(
            target("hf://models/acme/demo/data.bin"),
            ranged(1, Some(4)),
            None,
        )
        .await
        .unwrap();
    match result {
        ReadResult::Bytes { bytes, info } => {
            assert_eq!(bytes, b"bcde", "the 206 body is returned as-is");
            assert_eq!(info.size, Some(100), "size is the Content-Range total");
            assert_eq!(info.etag.as_deref(), Some("e1"));
            assert_eq!(info.etag_strength, EtagStrength::Strong);
        }
        other => panic!("a closed range buffers, got {other:?}"),
    }
    let raw = server.requests();
    assert!(
        ovstorage_plugin_test::request_has_header(&raw[0], "range", "bytes=1-4"),
        "the range must ride the wire: {}",
        raw[0]
    );
}

/// A `Range` request answered `200` is dropped with `Unsupported` before
/// buffering — an ignored open-ended `bytes=N-` has no cap.
#[tokio::test]
async fn ranged_read_rejects_200_full_body() {
    for range in [ranged(0, Some(3)), ranged(5, None)] {
        let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "full body"));
        let backend = backend_for(&server, None);
        let err = backend
            .read(target("hf://models/acme/demo/data.bin"), range, None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unsupported);
    }
}

#[tokio::test]
async fn open_ended_read_returns_stream_not_bytes() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "hello"));
    let backend = backend_for(&server, None);
    let result = backend
        .read(
            target("hf://models/acme/demo/data.bin"),
            ReadOptions::default(),
            None,
        )
        .await
        .unwrap();
    match result {
        ReadResult::Stream { mut stream, info } => {
            assert_eq!(info.size, Some(5));
            let mut drained = Vec::new();
            while let Some(chunk) = stream.next().await {
                drained.extend_from_slice(&chunk.unwrap());
            }
            assert_eq!(drained, b"hello");
        }
        other => panic!("an open-ended read must stream, got {other:?}"),
    }
}

#[tokio::test]
async fn if_match_mismatch_fails_with_precondition_failed_before_bytes() {
    let server = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("200 OK", "hello").with_header("ETag", "\"current\""),
    );
    let backend = backend_for(&server, None);
    let err = backend
        .read(
            target("hf://models/acme/demo/data.bin"),
            ReadOptions {
                if_match: Some("stale".into()),
                ..ReadOptions::default()
            },
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::PreconditionFailed);
    match err.context() {
        Some(ErrorContext::Identity { new_etag }) => {
            assert_eq!(new_etag.as_deref(), Some("current"));
        }
        other => panic!("expected identity context, got {other:?}"),
    }
}

#[tokio::test]
async fn read_over_max_bytes_is_read_cap_exceeded() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "0123456789"));
    let backend = backend_for(&server, None);
    let err = backend
        .read(
            target("hf://models/acme/demo/data.bin"),
            ReadOptions {
                max_bytes: Some(4),
                ..ReadOptions::default()
            },
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ReadCapExceeded);
}

/// A large closed range with a small `max_bytes` must not allocate the
/// whole range before enforcing the cap: the buffer is bounded by
/// `max_bytes`, and the overrun is reported.
#[tokio::test]
async fn a_large_closed_range_is_capped_by_max_bytes_while_buffering() {
    let body: String = "0123456789".repeat(1000); // 10_000 bytes
    let server = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("206 Partial Content", body)
            .with_header("Content-Range", "bytes 0-9999/10000"),
    );
    let backend = backend_for(&server, None);
    let err = backend
        .read(
            target("hf://models/acme/demo/data.bin"),
            ReadOptions {
                range: Some(ByteRange {
                    start: 0,
                    end_inclusive: Some(9_999),
                }),
                max_bytes: Some(16),
                ..ReadOptions::default()
            },
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(
        err.code(),
        ErrorCode::ReadCapExceeded,
        "a range far larger than max_bytes is refused, not fully buffered"
    );
}

/// The pin selects the wire revision on every read-family endpoint.
#[tokio::test]
async fn pinned_revision_rides_wire_paths() {
    let server = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::json(
            "200 OK",
            r#"[{"type":"file","oid":"f1","size":5,"path":"obj.txt"}]"#,
        )),
        Some(CannedHttpResponse::new("200 OK", "hello")),
        Some(CannedHttpResponse::json(
            "200 OK",
            r#"[{"type":"file","oid":"f1","size":5,"path":"obj.txt"}]"#,
        )),
    ]);
    let backend = backend_for(&server, None);
    let pinned = "hf://models/acme/demo/obj.txt?revision=abc123";
    backend
        .stat(target(pinned), StatOptions::default(), None)
        .await
        .unwrap();
    backend
        .read(target(pinned), ReadOptions::default(), None)
        .await
        .unwrap();
    backend
        .list(
            target("hf://models/acme/demo/?revision=abc123"),
            ListOptions::default(),
            None,
        )
        .await
        .unwrap();
    let raw = server.requests();
    assert!(raw[0].contains("/paths-info/abc123"), "stat: {}", raw[0]);
    assert!(
        raw[1].contains("/resolve/abc123/obj.txt"),
        "read: {}",
        raw[1]
    );
    assert!(raw[2].contains("/tree/abc123"), "list: {}", raw[2]);
}

/// A pinned-prefix listing emits pinned children — an unpinned child
/// address would silently resolve to head.
#[tokio::test]
async fn a_pinned_list_emits_pinned_children() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::json(
        "200 OK",
        r#"[
            {"type":"directory","oid":"d1","size":0,"path":"team"},
            {"type":"file","oid":"a1","size":3,"path":"a.txt"}
        ]"#,
    ));
    let backend = backend_for(&server, None);
    let items = backend
        .list(
            target("hf://models/acme/demo/?revision=abc123"),
            ListOptions::default(),
            None,
        )
        .await
        .unwrap();
    let addresses: Vec<&str> = items.iter().map(|item| item.address.as_str()).collect();
    assert_eq!(
        addresses,
        vec![
            "hf://models/acme/demo/team/?revision=abc123",
            "hf://models/acme/demo/a.txt?revision=abc123",
        ]
    );
}

/// A slashed-ref pin re-encodes under the children's form-urlencoding
/// (`refs/pr/1` → `refs%2Fpr%2F1`), so the containment guard must compare
/// against the normalized spelling — not the caller's raw one — or every
/// child of the pinned prefix is dropped.
#[tokio::test]
async fn a_pinned_list_with_a_slashed_ref_keeps_its_children() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::json(
        "200 OK",
        r#"[{"type":"file","oid":"a1","size":3,"path":"a.txt"}]"#,
    ));
    let backend = backend_for(&server, None);
    let items = backend
        .list(
            target("hf://models/acme/demo/?revision=refs/pr/1"),
            ListOptions::default(),
            None,
        )
        .await
        .unwrap();
    let addresses: Vec<&str> = items.iter().map(|item| item.address.as_str()).collect();
    assert_eq!(
        addresses,
        vec!["hf://models/acme/demo/a.txt?revision=refs%2Fpr%2F1"],
        "children survive the containment guard and carry the pin"
    );
    let raw = server.requests();
    assert!(raw[0].contains("/tree/refs%2Fpr%2F1"), "wire: {}", raw[0]);
}

/// A same-origin (often relative) resolve redirect — the non-LFS
/// resolve-cache path on the real Hub — is followed in-plugin, rebuilding
/// the request so the bearer rides every hop.
#[tokio::test]
async fn a_relative_same_origin_redirect_is_followed_with_the_bearer() {
    let server = ScriptedHttpServer::spawn_sequence(vec![
        Some(
            CannedHttpResponse::new("307 Temporary Redirect", "")
                .with_header("Location", "/api/resolve-cache/acme/demo/blob"),
        ),
        Some(CannedHttpResponse::new("200 OK", "hello").with_header("ETag", "\"e1\"")),
    ]);
    let backend = backend_for(&server, Some("hf_tok"));
    let result = backend
        .read(
            target("hf://models/acme/demo/config.json"),
            ReadOptions::default(),
            None,
        )
        .await
        .unwrap();
    match result {
        ReadResult::Stream { mut stream, info } => {
            assert_eq!(info.size, Some(5));
            let mut drained = Vec::new();
            while let Some(chunk) = stream.next().await {
                drained.extend_from_slice(&chunk.unwrap());
            }
            assert_eq!(drained, b"hello");
        }
        other => panic!("the followed read must stream, got {other:?}"),
    }
    let raw = server.requests();
    assert_eq!(raw.len(), 2, "resolve + followed hop: {raw:?}");
    assert!(
        raw[1].starts_with("GET /api/resolve-cache/acme/demo/blob"),
        "the relative Location resolves against the origin: {}",
        raw[1]
    );
    assert!(
        ovstorage_plugin_test::request_has_header(&raw[1], "authorization", "Bearer hf_tok"),
        "the bearer rides the same-origin hop: {}",
        raw[1]
    );
}

#[tokio::test]
async fn a_same_origin_redirect_loop_fails_after_the_hop_cap() {
    // The single-response script repeats its tail, so every request
    // answers the same relative redirect.
    let server = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("302 Found", "").with_header("Location", "/loop"),
    );
    let backend = backend_for(&server, None);
    let err = backend
        .read(
            target("hf://models/acme/demo/config.json"),
            ReadOptions::default(),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Transient);
    assert_eq!(
        server.hits() as u32,
        MAX_RESOLVE_HOPS + 1,
        "the chain is bounded"
    );
}

#[tokio::test]
async fn commits_map_to_a_newest_first_version_page() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::json(
        "200 OK",
        r#"[
            {"id":"c2","title":"newer","date":"2026-02-02T00:00:00.000Z",
             "authors":[{"user":"alice"}]},
            {"id":"c1","title":"older","date":"2026-01-01T00:00:00.000Z","authors":[]}
        ]"#,
    ));
    let backend = backend_for(&server, None);
    let versions = backend
        .list_versions(
            target("hf://models/acme/demo/obj.txt"),
            ListVersionsOptions::default(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(versions.len(), 2);
    assert_eq!(
        versions[0].address.as_str(),
        "hf://models/acme/demo/obj.txt?revision=c2"
    );
    assert_eq!(versions[0].version.as_deref(), Some("c2"));
    assert_eq!(versions[0].modified_by.as_deref(), Some("alice"));
    assert!(versions[0].mtime.is_some());
    assert!(
        versions[0].etag.is_none() && versions[0].size.is_none(),
        "per-commit file facts are unknown and never fabricated"
    );
    assert_eq!(
        versions[1].address.as_str(),
        "hf://models/acme/demo/obj.txt?revision=c1"
    );
    for version in &versions {
        assert_eq!(
            version.versioned_address.as_ref(),
            Some(&version.address),
            "a version's own address is already the pin"
        );
    }
    // The caller's own pin never compresses OR filters the history: the
    // walk always starts from the connection's default revision (a sha
    // pin's ancestry would omit every commit newer than it).
    let pinned = backend
        .list_versions(
            target("hf://models/acme/demo/obj.txt?revision=c1"),
            ListVersionsOptions::default(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(pinned.len(), 2);
    let raw = server.requests();
    assert!(
        raw[1].contains("/commits/main"),
        "the walk ignores the address pin: {}",
        raw[1]
    );
}

#[tokio::test]
async fn get_latest_version_pins_the_head_sha() {
    let server = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::json("200 OK", r#"{"sha":"deadbeef"}"#)),
        Some(CannedHttpResponse::json(
            "200 OK",
            r#"[{"type":"file","oid":"f1","size":5,"path":"obj.txt"}]"#,
        )),
    ]);
    let backend = backend_for(&server, None);
    let info = backend
        .get_latest_version(target("hf://models/acme/demo/obj.txt"), None)
        .await
        .unwrap();
    assert_eq!(
        info.address.as_str(),
        "hf://models/acme/demo/obj.txt?revision=deadbeef",
        "an unpinned input gains the resolved sha"
    );
    assert_eq!(info.version.as_deref(), Some("deadbeef"));
    assert_eq!(
        info.versioned_address.as_ref(),
        Some(&info.address),
        "the pinned address is also the versioned address"
    );
}

const LAST_COMMIT_SHA: &str = "0123456789abcdef0123456789abcdef01234567";

/// Under the flag, stat asks the Hub for commit facts and pins the entry
/// to the commit that last touched it, replacing any ref the caller spelled.
#[tokio::test]
async fn stat_with_versioned_address_sends_expand_and_pins_the_last_commit() {
    let body = format!(
        r#"[{{"type":"file","oid":"f1","size":5,"path":"obj.txt","lastCommit":{{"id":"{LAST_COMMIT_SHA}","title":"t","date":"2026-01-01T00:00:00.000Z"}}}}]"#
    );
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", body));
    let backend = backend_for(&server, None);
    let flagged = StatOptions {
        versioned_address: true,
        ..StatOptions::default()
    };
    let pinned = format!("hf://models/acme/demo/obj.txt?revision={LAST_COMMIT_SHA}");

    let info = backend
        .stat(
            target("hf://models/acme/demo/obj.txt"),
            flagged.clone(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        info.versioned_address.as_ref().map(Url::as_str),
        Some(pinned.as_str())
    );
    assert_eq!(
        info.address.as_str(),
        "hf://models/acme/demo/obj.txt",
        "the address itself is untouched"
    );

    // A ref pin selects the wire revision but can move, so the answer
    // still pins the commit.
    let info = backend
        .stat(
            target("hf://models/acme/demo/obj.txt?revision=main"),
            flagged.clone(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        info.versioned_address.as_ref().map(Url::as_str),
        Some(pinned.as_str())
    );

    // An immutable sha the caller already spelled is the pin, whatever
    // commit the expanded entry reports.
    let caller_sha = "fedcba9876543210fedcba9876543210fedcba98";
    let info = backend
        .stat(
            target(&format!(
                "hf://models/acme/demo/obj.txt?revision={caller_sha}"
            )),
            flagged,
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        info.versioned_address.as_ref().map(Url::as_str),
        Some(format!("hf://models/acme/demo/obj.txt?revision={caller_sha}").as_str())
    );

    let raw = server.requests();
    assert_eq!(raw.len(), 3);
    for request in &raw {
        assert!(
            request.contains(r#""expand":true"#),
            "the flag sends expand: {request}"
        );
    }
}

/// Without the flag the Hub is not asked for commit facts, so the only pin
/// that can be reported is one the caller already spelled, and only when
/// it is immutable: a sha is echoed, a ref is not.
#[tokio::test]
async fn stat_without_the_flag_echoes_only_an_immutable_sha_pin() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::json(
        "200 OK",
        r#"[{"type":"file","oid":"f1","size":5,"path":"obj.txt"}]"#,
    ));
    let backend = backend_for(&server, None);
    let sha_pinned = format!("hf://models/acme/demo/obj.txt?revision={LAST_COMMIT_SHA}");
    let cases: [(&str, Option<&str>); 4] = [
        (sha_pinned.as_str(), Some(sha_pinned.as_str())),
        ("hf://models/acme/demo/obj.txt?revision=refs/pr/1", None),
        ("hf://models/acme/demo/obj.txt?revision=main", None),
        ("hf://models/acme/demo/obj.txt", None),
    ];
    for (address, expected) in cases {
        let info = backend
            .stat(target(address), StatOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(
            info.versioned_address.as_ref().map(Url::as_str),
            expected,
            "{address}"
        );
    }
    for request in server.requests() {
        assert!(
            request.contains(r#""expand":false"#),
            "no flag, no expand: {request}"
        );
    }
}

/// A flagged listing pins each file to its last commit and asks the Hub
/// for commit facts on the tree walk; directories carry no pin.
#[tokio::test]
async fn list_with_versioned_address_pins_files_and_leaves_directories_none() {
    let body = format!(
        r#"[
            {{"type":"directory","oid":"d1","size":0,"path":"team","lastCommit":{{"id":"{LAST_COMMIT_SHA}"}}}},
            {{"type":"file","oid":"a1","size":3,"path":"a.txt","lastCommit":{{"id":"{LAST_COMMIT_SHA}"}}}}
        ]"#
    );
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", body));
    let backend = backend_for(&server, None);
    let flagged = ListOptions {
        versioned_address: true,
        ..ListOptions::default()
    };
    let pinned = format!("hf://models/acme/demo/a.txt?revision={LAST_COMMIT_SHA}");

    let items = backend
        .list(target("hf://models/acme/demo/"), flagged.clone(), None)
        .await
        .unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].kind, ObjectKind::Directory);
    assert_eq!(items[0].versioned_address, None);
    assert_eq!(
        items[1].versioned_address.as_ref().map(Url::as_str),
        Some(pinned.as_str())
    );

    // The streamed walk asks for the same facts.
    let mut stream = backend
        .list_stream(target("hf://models/acme/demo/"), flagged, None)
        .await
        .unwrap();
    let mut streamed = Vec::new();
    while let Some(item) = stream.next().await {
        streamed.push(item.unwrap());
    }
    assert_eq!(streamed.len(), 2);
    assert_eq!(streamed[0].versioned_address, None);
    assert_eq!(
        streamed[1].versioned_address.as_ref().map(Url::as_str),
        Some(pinned.as_str())
    );

    let raw = server.requests();
    assert_eq!(raw.len(), 2);
    for request in &raw {
        assert!(
            request.contains("expand=true"),
            "the flag sends expand: {request}"
        );
    }
}

#[tokio::test]
async fn get_latest_version_resolves_a_mutable_pin_to_the_immutable_sha() {
    let server = ScriptedHttpServer::spawn_sequence(vec![
        Some(CannedHttpResponse::json("200 OK", r#"{"sha":"deadbeef"}"#)),
        Some(CannedHttpResponse::json(
            "200 OK",
            r#"[{"type":"file","oid":"f1","size":5,"path":"obj.txt"}]"#,
        )),
    ]);
    let backend = backend_for(&server, None);
    let info = backend
        .get_latest_version(target("hf://models/acme/demo/obj.txt?revision=v1.0"), None)
        .await
        .unwrap();
    assert_eq!(
        info.address.as_str(),
        "hf://models/acme/demo/obj.txt?revision=deadbeef",
        "a mutable ref pin is resolved to the immutable sha it names now"
    );
    assert_eq!(info.version.as_deref(), Some("deadbeef"));
    let raw = server.requests();
    assert!(
        raw[0].contains("/revision/v1.0"),
        "resolves the caller ref: {}",
        raw[0]
    );
    assert!(
        raw[1].contains("/paths-info/deadbeef"),
        "reads the entry AT the resolved sha, not the mutable ref: {}",
        raw[1]
    );
}

#[tokio::test]
async fn pinned_nonexistent_revision_maps_to_not_found() {
    let server = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("404 Not Found", "")
            .with_header("x-error-code", "RevisionNotFound"),
    );
    let backend = backend_for(&server, None);
    let err = backend
        .get_latest_version(target("hf://models/acme/demo/obj.txt?revision=gone"), None)
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::NotFound);
    assert!(err.message().contains("RevisionNotFound"));
}

#[tokio::test]
async fn read_on_a_directory_address_is_invalid_argument() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", ""));
    let backend = backend_for(&server, None);
    for address in ["hf://models/acme/demo/", "hf://models/acme/demo/weights/"] {
        let err = backend
            .read(target(address), ReadOptions::default(), None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{address}");
    }
    assert_eq!(server.hits(), 0, "refused before the wire");
}

#[tokio::test]
async fn stat_on_a_directory_reports_directory_kind() {
    let server = ScriptedHttpServer::spawn(CannedHttpResponse::json(
        "200 OK",
        r#"[{"type":"directory","oid":"d1","size":0,"path":"weights"}]"#,
    ));
    let backend = backend_for(&server, None);
    // The trailing slash is a hint; paths-info answers the real kind for
    // either spelling.
    let info = backend
        .stat(
            target("hf://models/acme/demo/weights/"),
            StatOptions::default(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(info.kind, ObjectKind::Directory);
    assert_eq!(info.size, None);
    let raw = server.requests();
    assert!(
        raw[0].contains("\"weights\""),
        "the lookup path drops the trailing slash: {}",
        raw[0]
    );
}

#[tokio::test]
async fn stat_on_the_repo_root_is_a_directory_with_the_head_sha() {
    let server =
        ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", r#"{"sha":"deadbeef"}"#));
    let backend = backend_for(&server, None);
    let info = backend
        .stat(
            target("hf://models/acme/demo/"),
            StatOptions::default(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(info.kind, ObjectKind::Directory);
    assert_eq!(info.version.as_deref(), Some("deadbeef"));
    let raw = server.requests();
    assert!(raw[0].contains("/revision/main"), "repo info: {}", raw[0]);
}

/// A backend on `origin` whose storage-origin client rides `cache`. The
/// endpoint is `origin`'s `https` form, the only kind a cache can fetch;
/// a request that fell back to the origin would open TLS to its plaintext
/// port and still count as a hit there.
fn cached_backend_for(origin: &ScriptedHttpServer, cache: &str) -> HfBackend {
    let endpoint = origin.endpoint().replacen("http://", "https://", 1);
    cached_backend_at(&endpoint, cache)
}

/// A backend at `endpoint` whose storage-origin client rides `cache`.
fn cached_backend_at(endpoint: &str, cache: &str) -> HfBackend {
    let mut config = HashMap::new();
    config.insert("repo_id".into(), ConfigValue::String("acme/demo".into()));
    config.insert("endpoint".into(), ConfigValue::String(endpoint.into()));
    config.insert(
        ovstorage_plugin::content_cache::URL_KEY.into(),
        ConfigValue::String(cache.into()),
    );
    let config = __test_only_parse_config(&config).unwrap();
    __test_only_backend(config, None).unwrap()
}

/// A cache that accepts every connection and drops it unanswered is the
/// failed hop: the read reports it once as `Transient`. The request stays
/// on the cache route; the origin receives no fallback traffic.
#[tokio::test]
async fn an_unavailable_content_cache_returns_once_without_origin_fallback() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "origin bytes"));
    let dead_cache = ScriptedHttpServer::spawn_sequence(vec![None]);
    let backend = cached_backend_for(&origin, dead_cache.endpoint());
    let err = backend
        .read(
            target("hf://models/acme/demo/weights/model.bin"),
            ReadOptions::default(),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Transient);
    assert_eq!(
        dead_cache.hits(),
        1,
        "the host owns retries; the plugin sends one request"
    );
    assert_eq!(
        origin.hits(),
        0,
        "a cache outage never falls back to origin"
    );
}

#[tokio::test]
async fn a_closed_content_cache_port_is_transient_without_origin_fallback() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "origin bytes"));
    let down_cache = ovstorage_plugin_test::ScriptedForwardProxy::spawn_down();
    let backend = cached_backend_for(&origin, &down_cache);
    let err = backend
        .read(
            target("hf://models/acme/demo/weights/model.bin"),
            ReadOptions::default(),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Transient);
    assert_eq!(
        origin.hits(),
        0,
        "a cache outage never falls back to origin"
    );
}

/// A cache fetches what it is sent with a scheme of its own choosing, and
/// a plain-`http` origin looks the same on the proxy hop as a rewritten
/// `https` one, so no cache can reach it reliably. A plain-`http` Hub
/// endpoint (a local mirror, say) therefore never meets the cache: here
/// the cache is down and the read still succeeds, straight from the
/// origin.
#[tokio::test]
async fn a_plain_http_endpoint_goes_direct_while_a_cache_is_configured() {
    let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "origin bytes"));
    let down_cache = ovstorage_plugin_test::ScriptedForwardProxy::spawn_down();
    let backend = cached_backend_at(origin.endpoint(), &down_cache);
    let result = backend
        .read(
            target("hf://models/acme/demo/weights/model.bin"),
            ReadOptions::default(),
            None,
        )
        .await
        .expect("a plain-http endpoint is read direct");
    let ReadResult::Stream { mut stream, .. } = result else {
        panic!("an open-ended read must stream, got {result:?}");
    };
    let mut drained = Vec::new();
    while let Some(chunk) = stream.next().await {
        drained.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(drained, b"origin bytes");
    assert_eq!(origin.hits(), 1, "the read went straight to the origin");
}

#[tokio::test]
async fn reqwest_error_message_carries_no_request_url() {
    // Unroutable port: the connect error's Display would append the URL
    // (path and query included) unless `.without_url()` strips it.
    let client = build_http_client(true, None).unwrap();
    let err = client
        .get("http://127.0.0.1:9/secret-path?token=hush")
        .send()
        .await
        .expect_err("port 9 must refuse");
    let mapped = map_reqwest_error(err);
    assert_eq!(mapped.code(), ErrorCode::Transient);
    assert!(
        !mapped.message().contains("secret-path") && !mapped.message().contains("hush"),
        "the URL must not reach the message: {}",
        mapped.message()
    );
}

/// The read seam yields its first bytes before the whole object arrives —
/// proving `read` streams rather than buffering. The origin promises a
/// large body but sends only a prefix and stalls; if `read` buffered, this
/// would hang instead of yielding the prefix.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_yields_before_the_body_is_complete() {
    let endpoint = spawn_one_chunk_then_stall(b"first-chunk", 1_000_000);
    let backend = backend_for_endpoint(&endpoint, None);
    let result = backend
        .read(
            target("hf://models/acme/demo/big.bin"),
            ReadOptions::default(),
            None,
        )
        .await
        .unwrap();
    let ReadResult::Stream { mut stream, info } = result else {
        panic!("a whole-object read must stream");
    };
    assert_eq!(info.size, Some(1_000_000), "size is the promised total");
    let first = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
        .await
        .expect("read must yield the prefix without waiting for the whole body")
        .expect("a chunk arrives")
        .expect("the chunk is not an error");
    assert_eq!(&first[..], b"first-chunk");
}

/// Host cancellation drives all the way through `HfBackend::read`: the
/// origin yields one prefix then stalls, and the cancel surfaces as
/// `Cancelled` on the next poll rather than hanging.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_stream_surfaces_cancel_after_the_first_chunk() {
    let endpoint = spawn_one_chunk_then_stall(b"prefix", 1_000_000);
    let backend = backend_for_endpoint(&endpoint, None);
    let token = CancellationToken::new();
    let result = backend
        .read(
            target("hf://models/acme/demo/big.bin"),
            ReadOptions::default(),
            Some(token.clone()),
        )
        .await
        .unwrap();
    let ReadResult::Stream { mut stream, .. } = result else {
        panic!("a whole-object read must stream");
    };
    let first = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
        .await
        .expect("the prefix arrives promptly")
        .expect("a chunk arrives")
        .expect("the chunk is not an error");
    assert_eq!(&first[..], b"prefix");
    token.cancel();
    let next = tokio::time::timeout(std::time::Duration::from_secs(5), stream.next())
        .await
        .expect("cancel must wake the stalled stream")
        .expect("cancel yields an item");
    assert_eq!(next.unwrap_err().code(), ErrorCode::Cancelled);
}
