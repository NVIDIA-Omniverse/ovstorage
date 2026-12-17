// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Regression coverage for the Azure plugin's precondition contracts.
//!
//! Mirrors the S3 plugin's `tests/s3_objects/precondition.rs` shape. Each test
//! exercises one of the systemic enforcement contracts the Azure
//! plugin honors (see `git show f1e1643 79ae38a 49bd04f 972530b
//! 8b32818` for the underlying services-client review that motivated
//! them). The intent is twofold: prove the production code refuses
//! caller input that the Azure wire can't enforce, and pin behaviors
//! that were already correct so a future refactor cannot silently
//! regress them.
//!
//! Azure's `If-Match` / `x-ms-source-if-match` carries an ETag only
//! (mirrors S3 in that respect); `size`, `mtime`, `version` are not
//! enforceable on the wire and the helper refuses them at every entry
//! point.

use std::time::Duration;

use ovstorage_plugin::{
    ByteRange, CopyOptions, ErrorCode, ReadOptions, ReadResult, RenameOptions, WriteOptions,
};

use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

/// Azure and Azurite stamp `x-ms-request-id` on every response; the acceptance
/// counter requires it, so a fixture standing in for the service sends it.
const AZURE_REQUEST_ID: &str = "5e4d6c0e-201e-0042-3a1f-1f0b7c000000";

use crate::support;
use support::{
    ProbeResponse, build_backend, build_backend_with_endpoint, build_hns_backend_with_endpoint,
    build_hns_backend_with_product_probe_deadline, spawn_capture_server, spawn_stat_probe_server,
    target,
};

const EMPTY_LIST_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<EnumerationResults ServiceEndpoint="http://127.0.0.1/" ContainerName="bkt">
  <Prefix>missing/</Prefix>
  <Delimiter>/</Delimiter>
  <Blobs />
  <NextMarker />
</EnumerationResults>"#;

const DESCENDANT_LIST_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<EnumerationResults ServiceEndpoint="http://127.0.0.1/" ContainerName="bkt">
  <Prefix>dir/</Prefix>
  <Delimiter>/</Delimiter>
  <Blobs>
    <Blob>
      <Name>dir/file.txt</Name>
      <Properties>
        <Last-Modified>Mon, 01 Jan 2024 00:00:00 GMT</Last-Modified>
        <Etag>0x8DC0A</Etag>
        <Content-Length>1</Content-Length>
      </Properties>
    </Blob>
  </Blobs>
  <NextMarker />
</EnumerationResults>"#;

const MARKER_LIST_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<EnumerationResults ServiceEndpoint="http://127.0.0.1/" ContainerName="bkt">
  <Prefix>dir/</Prefix>
  <Delimiter>/</Delimiter>
  <Blobs>
    <Blob>
      <Name>dir/</Name>
      <Properties>
        <Last-Modified>Mon, 01 Jan 2024 00:00:00 GMT</Last-Modified>
        <Etag>0xMARKER</Etag>
        <Content-Length>0</Content-Length>
      </Properties>
    </Blob>
  </Blobs>
  <NextMarker />
</EnumerationResults>"#;

// === Conditional precondition enforcement ===
//
// The SPI's `if_match` is a single opaque etag string. These tests pin
// that the etag-only precondition path is accepted (not rejected) at
// the SPI entry points.

/// Sanity guard: etag-only `if_match` is the supported precondition
/// shape and must NOT be rejected. Exercised via `read` because the
/// read path produces a `ReadResult::Redirect` without touching the
/// wire, so no HTTP fixture is needed.
#[tokio::test]
async fn read_accepts_etag_only_if_match() {
    let backend = build_backend("acct", "bkt");
    backend
        .read(
            target("acct", "bkt", "x"),
            ReadOptions {
                if_match: Some("abc".into()),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("etag-only if_match must be accepted");
}

// === HNS directory refusal on read ===
//
// `Layer::read` owes a directory address `InvalidArgument` wherever
// `has_real_directories` is advertised, which for azure is exactly
// `hierarchical_namespace`. The rest of `read` mints a signed URL without
// touching the service, so the kind verdict costs one `getStatus` HEAD —
// bought on HNS connections only, and only ever able to turn a read into
// the contract's refusal.

/// The HNS `getStatus` verdict `directory` refuses the read with the
/// contract's `InvalidArgument` and `list()` guidance, and the refusal costs
/// exactly the one preflight RPC.
#[tokio::test]
async fn read_on_hns_directory_refuses_with_list_guidance() {
    let server = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("200 OK", "").with_header("x-ms-resource-type", "directory"),
    );
    let backend = build_hns_backend_with_endpoint("acct", "bkt", server.endpoint());
    let err = backend
        .read(target("acct", "bkt", "dir"), ReadOptions::default(), None)
        .await
        .expect_err("a directory address must be refused");
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert!(
        err.message().contains("list()"),
        "refusal must carry list() guidance: {}",
        err.message()
    );
    assert_eq!(server.hits(), 1, "the refusal costs one preflight");
}

/// A file verdict passes through to the redirect the slot has always
/// returned, having spent exactly one preflight RPC.
#[tokio::test]
async fn read_on_hns_file_redirects_after_one_preflight() {
    let server = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("200 OK", "").with_header("x-ms-resource-type", "file"),
    );
    let backend = build_hns_backend_with_endpoint("acct", "bkt", server.endpoint());
    let result = backend
        .read(
            target("acct", "bkt", "obj.txt"),
            ReadOptions::default(),
            None,
        )
        .await
        .expect("a file address still reads");
    assert!(matches!(result, ReadResult::Redirect { .. }));
    assert_eq!(server.hits(), 1, "one preflight, then the signed URL");
}

/// A preflight the service REFUSES is no verdict: the read proceeds to the
/// redirect exactly as it would have without the probe, so a SAS scoped
/// narrower than the DFS path cannot turn a readable object into a failed read.
/// (The transport-failure arm is covered separately, below.) The directory case rides on the same branch: with
/// no verdict the plugin cannot tell a directory from a file, so it signs, and
/// the contract text says so rather than claiming a refusal it cannot make.
#[tokio::test]
async fn read_on_hns_redirects_when_the_preflight_is_refused() {
    let server = ScriptedHttpServer::spawn(
        CannedHttpResponse::xml("403 Forbidden", "<Error/>")
            .with_header("x-ms-error-code", "AuthorizationPermissionMismatch"),
    );
    let backend = build_hns_backend_with_endpoint("acct", "bkt", server.endpoint());
    let result = backend
        .read(
            target("acct", "bkt", "obj.txt"),
            ReadOptions::default(),
            None,
        )
        .await
        .expect("a refused preflight must not fail the read");
    assert!(matches!(result, ReadResult::Redirect { .. }));
    assert_eq!(server.hits(), 1);
}

/// The other arm of "no verdict": a preflight that never gets a response at
/// all. `hns_reports_directory` has a distinct `Err(error)` arm for a transport
/// failure, and a regression that propagated it would turn a network blip into
/// a failed read of a perfectly readable object.
#[tokio::test]
async fn read_on_hns_redirects_when_the_preflight_cannot_connect() {
    // A port with nothing behind it: `send` fails before any response.
    let backend = build_hns_backend_with_endpoint("acct", "bkt", "http://127.0.0.1:1");
    let result = backend
        .read(
            target("acct", "bkt", "obj.txt"),
            ReadOptions::default(),
            None,
        )
        .await
        .expect("a preflight that cannot connect must not fail the read");
    assert!(matches!(result, ReadResult::Redirect { .. }));
}

/// The third arm of "no verdict", and the expensive one: a `dfs` host that
/// accepts the connection and then never answers. Azure provisions private
/// endpoints per sub-resource, and the `privatelink.dfs` zone does not exist
/// on an account published on `blob` alone — so the public `dfs` address is
/// what resolves, and a VNet with no egress, or a firewall that drops rather
/// than rejects, blackholes it. A probe with no deadline of its own inherits
/// the 60s data-path client timeout, which holds a read that reaches the
/// service nowhere else for a full minute before failing open and signing the
/// same redirect. The bound is what keeps that cost proportionate; the probe
/// answers `false` either way.
///
/// The clock is paused, so the assertions read virtual time: the wait is the
/// probe's deadline, not the suite's runtime.
#[tokio::test(start_paused = true)]
async fn read_on_hns_bounds_a_preflight_that_never_answers() {
    // Accept the connection and hold it open, writing nothing back: `send`
    // neither succeeds nor fails, it just never returns.
    //
    // `bind` happens before the accepting thread exists, so the kernel
    // completes the handshake out of the listen backlog and the probe faces an
    // established connection whether or not the thread has reached `accept`.
    // The measurement does not rest on winning that race: a connect still in
    // flight leaves the probe with no answer too, and either way the only timer
    // the paused clock can reach is a deadline.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a blackhole listener");
    let endpoint = format!(
        "http://{}",
        listener.local_addr().expect("listener address")
    );
    std::thread::spawn(move || {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept() {
            held.push(stream);
        }
    });

    let backend = build_hns_backend_with_product_probe_deadline("acct", "bkt", &endpoint);
    let started = tokio::time::Instant::now();
    let result = backend
        .read(
            target("acct", "bkt", "obj.txt"),
            ReadOptions::default(),
            None,
        )
        .await
        .expect("a preflight that never answers must not fail the read");
    let waited = started.elapsed();

    assert!(matches!(result, ReadResult::Redirect { .. }));
    assert!(
        waited < Duration::from_secs(30),
        "the probe must have a deadline well short of the 60s data-path timeout, waited {waited:?}"
    );
    // The lower bound is what makes the upper bound mean something. Without it
    // a `read` that skipped the probe entirely — or one that reached a host
    // refusing the connection outright, which the sibling test above covers —
    // would satisfy this test while proving nothing about a deadline.
    assert!(
        waited >= Duration::from_secs(1),
        "the read must have waited on a probe and given up on it, not skipped it: {waited:?}"
    );
}

/// The kind probe addresses the DFS path the way this backend creates
/// directories: without the trailing slash. The host canonicalizes a directory
/// address WITH one, so a verbatim probe would ask about `/bkt/dir/` — a path
/// `create_directory` never writes — and, failing open, sign a redirect for a
/// directory anyway.
#[tokio::test]
async fn the_hns_kind_probe_normalizes_a_trailing_slash() {
    let server = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("200 OK", "")
            .with_header("x-ms-resource-type", "directory")
            .with_header("x-ms-request-id", AZURE_REQUEST_ID),
    );
    let backend = build_hns_backend_with_endpoint("acct", "bkt", server.endpoint());
    let err = backend
        .read(target("acct", "bkt", "dir/"), ReadOptions::default(), None)
        .await
        .expect_err("the slash spelling is a directory too");
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    let probe = server.requests().first().cloned().expect("one probe");
    assert!(
        probe.contains("/bkt/dir?action=getStatus"),
        "the probe must address the slash-free DFS path: {probe}"
    );
}

/// The control that pins the cost: a flat-namespace connection advertises no
/// real directories, owes no kind verdict, and reaches the wire zero times.
#[tokio::test]
async fn read_on_flat_namespace_issues_no_preflight() {
    let server = ScriptedHttpServer::spawn(
        CannedHttpResponse::new("200 OK", "").with_header("x-ms-resource-type", "directory"),
    );
    let backend = build_backend_with_endpoint("acct", "bkt", server.endpoint());
    let result = backend
        .read(target("acct", "bkt", "dir"), ReadOptions::default(), None)
        .await
        .expect("a flat read never asks the service anything");
    assert!(matches!(result, ReadResult::Redirect { .. }));
    assert_eq!(server.hits(), 0, "flat namespaces pay nothing");
}

// === write_redirect size-hint requirement ===

#[tokio::test]
async fn write_redirect_unknown_size_returns_unsupported() {
    // Without `size_hint`, the plugin can't supply a finite
    // `Content-Length` for the presigned PUT (and on the staged path
    // can't enumerate block IDs up front), so it refuses — rather than
    // assuming `AZURE_BLOCK_BLOB_MAX_BYTES`, which would produce
    // mismatches at the follower — and the host routes through write_stream.
    let backend = build_backend("acct", "bkt");
    let err = backend
        .write_redirect(
            target("acct", "bkt", "x"),
            WriteOptions {
                size_hint: None,
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("missing size_hint must be refused");
    assert_eq!(err.code(), ErrorCode::Unsupported);
}

// === Range validation ===

#[tokio::test]
async fn read_range_inverted_returns_invalid_argument() {
    let backend = build_backend("acct", "bkt");
    let err = backend
        .read(
            target("acct", "bkt", "x"),
            ReadOptions {
                range: Some(ByteRange {
                    start: 100,
                    end_inclusive: Some(50),
                }),
                ..Default::default()
            },
            None,
        )
        .await
        .expect_err("inverted range must error");
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
}

// === Flat namespace stat directory proof ===
//
// On flat Azure Blob accounts, a trailing-slash marker HEAD can prove
// `DirectoryMarker`. A marker miss must not invent an inferred
// directory; it must run a bounded list probe and only infer a
// directory when a descendant is visible. If the probe itself sees the
// marker, the marker still wins.

#[tokio::test]
async fn stat_missing_trailing_slash_without_descendants_returns_not_found() {
    use ovstorage_plugin::StatOptions;

    let (endpoint, capture) = spawn_stat_probe_server(ProbeResponse::ok(EMPTY_LIST_BODY));
    let backend = build_backend_with_endpoint("acct", "bkt", &endpoint);
    let err = backend
        .stat(
            target("acct", "bkt", "missing/"),
            StatOptions::default(),
            None,
        )
        .await
        .expect_err("missing marker and empty prefix probe must be NotFound");
    assert_eq!(err.code(), ErrorCode::NotFound);
    let requests = capture.snapshot();
    assert!(
        requests.iter().any(|r| r.raw.starts_with("GET ")),
        "marker miss must issue a bounded List Blobs probe"
    );
}

#[tokio::test]
async fn stat_trailing_slash_marker_seen_during_prefix_probe_returns_marker() {
    use ovstorage_plugin::{ObjectKind, StatOptions};

    let (endpoint, capture) = spawn_stat_probe_server(ProbeResponse::ok(MARKER_LIST_BODY));
    let backend = build_backend_with_endpoint("acct", "bkt", &endpoint);
    let info = backend
        .stat(target("acct", "bkt", "dir/"), StatOptions::default(), None)
        .await
        .expect("marker returned by the bounded prefix probe must classify as marker");
    assert_eq!(info.kind, ObjectKind::DirectoryMarker);
    assert_eq!(info.etag.as_deref(), Some("0xMARKER"));
    let requests = capture.snapshot();
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.raw.starts_with("HEAD "))
            .count(),
        1,
        "the prefix-probe marker row is already enough; no retry HEAD needed"
    );
}

#[tokio::test]
async fn bare_missing_exact_and_fallback_slash_both_return_not_found() {
    use ovstorage_plugin::StatOptions;

    let (endpoint, _capture) = spawn_stat_probe_server(ProbeResponse::ok(EMPTY_LIST_BODY));
    let backend = build_backend_with_endpoint("acct", "bkt", &endpoint);
    let err = backend
        .stat(
            target("acct", "bkt", "missing"),
            StatOptions::default(),
            None,
        )
        .await
        .expect_err("exact missing blob must be NotFound");
    assert_eq!(err.code(), ErrorCode::NotFound);
    let err = backend
        .stat(
            target("acct", "bkt", "missing/"),
            StatOptions::default(),
            None,
        )
        .await
        .expect_err("dispatcher fallback slash probe must also be NotFound");
    assert_eq!(err.code(), ErrorCode::NotFound);
}

#[tokio::test]
async fn stat_trailing_slash_without_marker_with_descendant_is_inferred() {
    use ovstorage_plugin::{ObjectKind, StatOptions};

    let (endpoint, _capture) = spawn_stat_probe_server(ProbeResponse::ok(DESCENDANT_LIST_BODY));
    let backend = build_backend_with_endpoint("acct", "bkt", &endpoint);
    let info = backend
        .stat(target("acct", "bkt", "dir/"), StatOptions::default(), None)
        .await
        .expect("descendant prefix probe must infer a directory");
    assert_eq!(info.kind, ObjectKind::DirectoryInferred);
}

#[tokio::test]
async fn stat_trailing_slash_propagates_prefix_probe_permission_error() {
    use ovstorage_plugin::StatOptions;

    let (endpoint, _capture) =
        spawn_stat_probe_server(ProbeResponse::failure(403, "Forbidden", String::new()));
    let backend = build_backend_with_endpoint("acct", "bkt", &endpoint);
    let err = backend
        .stat(
            target("acct", "bkt", "missing/"),
            StatOptions::default(),
            None,
        )
        .await
        .expect_err("prefix probe permission errors must not be guessed as missing/inferred");
    assert_eq!(err.code(), ErrorCode::PermissionDenied);
}

// === Copy emits source-side x-ms-source-if-match ===

#[tokio::test]
async fn copy_emits_source_if_match() {
    // Azure's conditional-copy uses `x-ms-source-if-match` on the
    // source side. If the plugin ever bound `if_match` to the
    // destination's `If-Match` instead, a same-key overwrite would
    // atomic-mutate on the *new* object's current state rather than
    // the caller's expected source identity. Pin both: header
    // present, and with the ETag-quoted value the caller supplied.
    let (endpoint, capture, _) = spawn_capture_server();
    // Spin a backend whose blob host points at the fake server.
    let backend = build_backend_with_endpoint("acct", "bkt", &endpoint);

    let _ = backend
        .copy(
            target("acct", "bkt", "src.txt"),
            target("acct", "bkt", "dst.txt"),
            CopyOptions {
                if_source: Some("abc123".into()),
                ..Default::default()
            },
            None,
        )
        .await;

    let requests = capture.snapshot();
    let put = requests
        .iter()
        .find(|r| r.raw.starts_with("PUT "))
        .expect("expected a PUT for Copy Blob");
    assert!(
        put.has_header("x-ms-source-if-match"),
        "copy must emit source-side x-ms-source-if-match; raw:\n{}",
        put.raw,
    );
    let value = put
        .header_value("x-ms-source-if-match")
        .expect("conditional header should be readable");
    assert_eq!(
        value, "\"abc123\"",
        "conditional value must quote the ETag the caller supplied",
    );
    // Negative: must NOT bind the same conditional on the destination
    // side (would be `If-Match`).
    assert!(
        !put.has_header("if-match"),
        "destination-side If-Match must not leak when caller asked for source-side conditional; raw:\n{}",
        put.raw,
    );
}

// === if_match enforcement on reads: etag passes through to redirect URL ===

#[tokio::test]
async fn read_with_if_match_etag_passes_through_to_redirect_url() {
    // The read path returns `ReadResult::Redirect`. When the caller
    // sets an etag-only `if_match`, the plugin signs an `If-Match`
    // header into the request so the upstream Azure honors the
    // precondition. Pin that the header is on the request handed back
    // to the host follower.
    let backend = build_backend("acct", "bkt");
    let result = backend
        .read(
            target("acct", "bkt", "x.txt"),
            ReadOptions {
                if_match: Some("\"abc\"".into()),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("read should succeed (returns SAS redirect)");
    let redirect = match result {
        ReadResult::Redirect(r) => r,
        other => panic!("expected ReadResult::Redirect, got {other:?}"),
    };
    let if_match = redirect
        .request
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("if-match"))
        .map(|(_, v)| v.clone());
    assert_eq!(
        if_match.as_deref(),
        Some("\"abc\""),
        "read redirect must carry the quoted If-Match conditional",
    );
}

// === write_stream propagates source errors ===

#[tokio::test]
async fn write_stream_propagates_source_error() {
    // The block-staging path in `write_stream` must propagate a
    // mid-upload body-source error rather than dropping it (no
    // `filter_map(|i| i.ok())` antipattern): the first chunk lands in
    // the staging buffer below the 4 MiB block size, the second
    // iteration returns the error, and the function returns Err
    // before any block is committed.
    use ovstorage_plugin::{BodyStream, Error, Result};
    let backend = build_backend("acct", "bkt");
    let chunks: Vec<Result<Vec<u8>>> = vec![
        Ok(b"first chunk".to_vec()),
        Err(Error::new(ErrorCode::Transient, "synthetic source error")),
    ];
    let body = BodyStream::from_iter(chunks.into_iter());
    let err = backend
        .write_stream(
            target("acct", "bkt", "partial.bin"),
            body,
            WriteOptions::default(),
            None,
        )
        .await
        .expect_err("write_stream must NOT silently succeed");
    // The body source's `Transient` propagates through; only the
    // negative-space contract matters here.
    assert_ne!(err.code(), ErrorCode::Cancelled);
}

// === list_versions paging ===

#[tokio::test]
async fn list_versions_requests_versions_without_a_caller_window() {
    // list_versions asks Azure REST for `include=versions` and follows the
    // service's `NextMarker` privately. No caller-supplied window or marker
    // exists on the surface, so the first request carries neither
    // `maxresults` nor `marker`.
    let (endpoint, capture, _) = spawn_capture_server();
    let backend = build_backend_with_endpoint("acct", "bkt", &endpoint);
    if let Ok(stream) = backend
        .list_versions(
            target("acct", "bkt", "blob.bin"),
            ovstorage_plugin::ListVersionsOptions::default(),
            None,
        )
        .await
    {
        let _ = ovstorage_plugin::collect_complete_list_stream(stream, usize::MAX).await;
    }
    let requests = capture.snapshot();
    let get = requests
        .iter()
        .find(|r| r.raw.starts_with("GET "))
        .expect("expected a GET for list_versions");
    let line = get.raw.lines().next().unwrap_or("");
    assert!(
        line.contains("include=versions"),
        "list_versions must request version-listing; raw line:\n{line}",
    );
    assert!(
        !line.contains("maxresults=") && !line.contains("marker="),
        "no caller window or marker crosses the surface; raw line:\n{line}",
    );
}

// === versioned_address ===
//
// Azurite 3.36.0 implements no blob versioning, so these are wire-shape
// assertions against scripted fixtures: which query the flag adds, which extra
// calls it buys, where the pin comes from, and where it is never produced.
mod versioned_address_wire {
    use super::*;
    use ovstorage_plugin::{InfoFields, ListOptions, ObjectInfo, ObjectKind, StatOptions};

    /// One `include=versions` page: a superseded and a current version of the
    /// same blob.
    const VERSIONED_LIST_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<EnumerationResults ServiceEndpoint="http://127.0.0.1/" ContainerName="bkt">
  <Prefix>dir/</Prefix>
  <Blobs>
    <Blob>
      <Name>dir/a.bin</Name>
      <Properties><Etag>0xA1</Etag><Content-Length>1</Content-Length></Properties>
      <VersionId>v-a1</VersionId>
      <IsCurrentVersion>false</IsCurrentVersion>
    </Blob>
    <Blob>
      <Name>dir/a.bin</Name>
      <Properties><Etag>0xA2</Etag><Content-Length>2</Content-Length></Properties>
      <VersionId>v-a2</VersionId>
      <IsCurrentVersion>true</IsCurrentVersion>
    </Blob>
  </Blobs>
  <NextMarker />
</EnumerationResults>"#;

    /// One delimiter page: a marker, two files and a BlobPrefix, no version
    /// ids (the service never includes them alongside a delimiter).
    const DELIMITED_LIST_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<EnumerationResults ServiceEndpoint="http://127.0.0.1/" ContainerName="bkt">
  <Prefix>dir/</Prefix>
  <Delimiter>/</Delimiter>
  <Blobs>
    <Blob>
      <Name>dir/</Name>
      <Properties><Etag>0xM</Etag><Content-Length>0</Content-Length></Properties>
    </Blob>
    <Blob>
      <Name>dir/a.bin</Name>
      <Properties><Etag>0xA</Etag><Content-Length>1</Content-Length></Properties>
    </Blob>
    <Blob>
      <Name>dir/b.bin</Name>
      <Properties><Etag>0xB</Etag><Content-Length>2</Content-Length></Properties>
    </Blob>
    <BlobPrefix><Name>dir/sub/</Name></BlobPrefix>
  </Blobs>
  <NextMarker />
</EnumerationResults>"#;

    /// One DFS `List Paths` page.
    const DFS_LIST_BODY: &str = r#"{"paths": [
  { "name": "dir/a.bin", "contentLength": "1", "etag": "0xA" },
  { "name": "dir/sub", "isDirectory": "true" }
]}"#;

    fn versioned(info: &ObjectInfo) -> Option<&str> {
        info.versioned_address
            .as_ref()
            .map(ovstorage_plugin::Url::as_str)
    }

    fn list_page(body: &str) -> CannedHttpResponse {
        CannedHttpResponse::xml("200 OK", body).with_header("x-ms-request-id", AZURE_REQUEST_ID)
    }

    /// A `Get Blob Properties` answer from a versioned container.
    fn blob_properties(version_id: &str) -> CannedHttpResponse {
        CannedHttpResponse::new("200 OK", "")
            .with_header("x-ms-request-id", AZURE_REQUEST_ID)
            .with_header("ETag", "\"0xHEAD\"")
            .with_header("Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT")
            .with_header("x-ms-version-id", version_id)
    }

    fn request_lines(server: &ScriptedHttpServer) -> Vec<String> {
        server
            .requests()
            .iter()
            .map(|raw| raw.lines().next().unwrap_or("").to_string())
            .collect()
    }

    #[tokio::test]
    async fn list_reads_user_metadata_with_list_permission_alone() {
        const BODY: &str = r#"<EnumerationResults><Blobs>
<Blob><Name>dir/a.bin</Name><Metadata><Owner>A &amp; B</Owner><Blob> value </Blob><Empty/></Metadata></Blob>
<Blob><Name>dir/b.bin</Name></Blob>
</Blobs></EnumerationResults>"#;
        for recursive in [false, true] {
            let server = ScriptedHttpServer::spawn_sequence(vec![
                Some(list_page(BODY)),
                Some(CannedHttpResponse::new("403 Forbidden", "")),
            ]);
            let backend = build_backend_with_endpoint("acct", "bkt", server.endpoint());
            let items = backend
                .list(
                    target("acct", "bkt", "dir/"),
                    ListOptions {
                        fields: InfoFields::USER_METADATA,
                        recursive,
                        ..Default::default()
                    },
                    None,
                )
                .await
                .unwrap();
            assert_eq!(items[0].address.as_str(), "azure://acct/bkt/dir/a.bin");
            let metadata = items[0].user_metadata.as_ref().unwrap();
            assert_eq!(metadata["owner"], "A & B");
            assert_eq!(metadata["blob"], " value ");
            assert_eq!(metadata["empty"], "");
            assert!(items[1].user_metadata.is_none());
            let lines = request_lines(&server);
            assert_eq!(lines.len(), 1);
            assert!(lines[0].starts_with("GET "));
            assert!(lines[0].contains("include=metadata"));
            assert!(!lines[0].contains("versions"));
        }
    }

    #[tokio::test]
    async fn recursive_list_combines_version_and_metadata_includes() {
        let body = VERSIONED_LIST_BODY.replace(
            "<VersionId>v-a2",
            "<Metadata><owner>alice</owner></Metadata><VersionId>v-a2",
        );
        for (fields, versioned_address) in [
            (InfoFields::VERSION | InfoFields::USER_METADATA, false),
            (InfoFields::all(), false),
            (InfoFields::all(), true),
        ] {
            let server = ScriptedHttpServer::spawn(list_page(&body));
            let backend = build_backend_with_endpoint("acct", "bkt", server.endpoint());
            let items = backend
                .list(
                    target("acct", "bkt", "dir/"),
                    ListOptions {
                        fields,
                        recursive: true,
                        versioned_address,
                    },
                    None,
                )
                .await
                .unwrap();
            let lines = request_lines(&server);
            assert_eq!(lines.len(), 1);
            assert!(lines[0].contains("include=versions%2Cmetadata"));
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].version.as_deref(), Some("v-a2"));
            assert_eq!(items[0].user_metadata.as_ref().unwrap()["owner"], "alice");
        }
    }

    #[tokio::test]
    async fn requesting_the_version_field_selects_the_versioned_flat_listing() {
        for (fields, recursive) in [
            (InfoFields::VERSION, false),
            (InfoFields::all(), false),
            (InfoFields::VERSION, true),
        ] {
            let responses = if recursive {
                vec![Some(list_page(VERSIONED_LIST_BODY))]
            } else {
                vec![
                    Some(list_page(DELIMITED_LIST_BODY)),
                    Some(blob_properties("v-a2")),
                    Some(blob_properties("v-b2")),
                ]
            };
            let server = ScriptedHttpServer::spawn_sequence(responses);
            let backend = build_backend_with_endpoint("acct", "bkt", server.endpoint());
            let items = backend
                .list(
                    target("acct", "bkt", "dir/"),
                    ListOptions {
                        fields,
                        recursive,
                        ..Default::default()
                    },
                    None,
                )
                .await
                .unwrap();
            let versions: Vec<_> = items
                .iter()
                .filter(|item| item.kind == ObjectKind::File)
                .map(|item| item.version.as_deref().unwrap())
                .collect();
            let lines = request_lines(&server);
            if recursive {
                assert_eq!(versions, ["v-a2"]);
                assert_eq!(lines.len(), 1);
                assert!(lines[0].contains("include=versions"));
            } else {
                assert_eq!(versions, ["v-a2", "v-b2"]);
                assert_eq!(lines.len(), 3);
                assert!(lines[0].contains("delimiter="));
                assert!(lines[1..].iter().all(|line| line.starts_with("HEAD ")));
            }
        }
    }

    #[tokio::test]
    async fn recursive_list_with_the_flag_requests_include_versions_and_keeps_the_current() {
        let server = ScriptedHttpServer::spawn(list_page(VERSIONED_LIST_BODY));
        let backend = build_backend_with_endpoint("acct", "bkt", server.endpoint());
        let items = backend
            .list(
                target("acct", "bkt", "dir/"),
                ListOptions {
                    recursive: true,
                    versioned_address: true,
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("flagged recursive list");
        let lines = request_lines(&server);
        assert_eq!(
            lines.len(),
            1,
            "one page request, no per-blob lookups: {lines:?}"
        );
        assert!(lines[0].starts_with("GET "), "{}", lines[0]);
        assert!(lines[0].contains("include=versions"), "{}", lines[0]);
        assert!(!lines[0].contains("delimiter="), "{}", lines[0]);
        assert_eq!(items.len(), 1, "only the current version is listed");
        assert_eq!(items[0].address.as_str(), "azure://acct/bkt/dir/a.bin");
        assert_eq!(items[0].etag.as_deref(), Some("0xA2"));
        assert_eq!(items[0].version.as_deref(), Some("v-a2"));
        assert_eq!(
            versioned(&items[0]),
            Some("azure://acct/bkt/dir/a.bin?versionid=v-a2")
        );
    }

    /// The service omits `IsCurrentVersion` on every version but the current
    /// one. Only the version marked current is listed: an older version of a
    /// live blob, and every version of a deleted blob, are not.
    #[tokio::test]
    async fn recursive_list_with_the_flag_lists_only_the_version_marked_current() {
        const BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<EnumerationResults ServiceEndpoint="http://127.0.0.1/" ContainerName="bkt">
  <Prefix>dir/</Prefix>
  <Blobs>
    <Blob>
      <Name>dir/a.bin</Name>
      <Properties><Etag>0xA1</Etag><Content-Length>1</Content-Length></Properties>
      <VersionId>v-a1</VersionId>
    </Blob>
    <Blob>
      <Name>dir/a.bin</Name>
      <Properties><Etag>0xA2</Etag><Content-Length>2</Content-Length></Properties>
      <VersionId>v-a2</VersionId>
      <IsCurrentVersion>true</IsCurrentVersion>
    </Blob>
    <Blob>
      <Name>dir/gone.bin</Name>
      <Properties><Etag>0xG1</Etag><Content-Length>1</Content-Length></Properties>
      <VersionId>v-g1</VersionId>
    </Blob>
  </Blobs>
  <NextMarker />
</EnumerationResults>"#;
        let server = ScriptedHttpServer::spawn(list_page(BODY));
        let backend = build_backend_with_endpoint("acct", "bkt", server.endpoint());
        let items = backend
            .list(
                target("acct", "bkt", "dir/"),
                ListOptions {
                    recursive: true,
                    versioned_address: true,
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("flagged recursive list");
        let listed: Vec<(&str, Option<&str>, Option<&str>)> = items
            .iter()
            .map(|item| (item.address.as_str(), item.etag.as_deref(), versioned(item)))
            .collect();
        assert_eq!(
            listed,
            vec![(
                "azure://acct/bkt/dir/a.bin",
                Some("0xA2"),
                Some("azure://acct/bkt/dir/a.bin?versionid=v-a2"),
            )]
        );
    }

    #[tokio::test]
    async fn recursive_versioned_list_continues_after_a_page_of_old_versions() {
        const OLD_PAGE: &str = r#"<EnumerationResults><Blobs>
<Blob><Name>dir/a.bin</Name><VersionId>v-a1</VersionId><Properties><Content-Length>1</Content-Length></Properties></Blob>
<Blob><Name>dir/gone/</Name><VersionId>v-g1</VersionId><Properties><Content-Length>0</Content-Length></Properties></Blob>
</Blobs><NextMarker>next-page</NextMarker></EnumerationResults>"#;
        let server = ScriptedHttpServer::spawn_sequence(vec![
            Some(list_page(OLD_PAGE)),
            Some(list_page(VERSIONED_LIST_BODY)),
        ]);
        let backend = build_backend_with_endpoint("acct", "bkt", server.endpoint());
        let items = backend
            .list(
                target("acct", "bkt", "dir/"),
                ListOptions {
                    recursive: true,
                    versioned_address: true,
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("list through a filtered page");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].address.as_str(), "azure://acct/bkt/dir/a.bin");
        assert_eq!(
            versioned(&items[0]),
            Some("azure://acct/bkt/dir/a.bin?versionid=v-a2")
        );
        let lines = request_lines(&server);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines.iter().all(|line| line.contains("include=versions")));
        assert!(!lines[0].contains("marker="), "{}", lines[0]);
        assert!(lines[1].contains("marker=next-page"), "{}", lines[1]);
    }

    #[tokio::test]
    async fn non_recursive_list_with_the_flag_heads_each_file_and_pins_from_the_header() {
        let server = ScriptedHttpServer::spawn_sequence(vec![
            Some(list_page(DELIMITED_LIST_BODY)),
            Some(blob_properties("v-a")),
            Some(blob_properties("v-b")),
        ]);
        let backend = build_backend_with_endpoint("acct", "bkt", server.endpoint());
        let items = backend
            .list(
                target("acct", "bkt", "dir/"),
                ListOptions {
                    recursive: false,
                    versioned_address: true,
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("flagged non-recursive list");
        let lines = request_lines(&server);
        assert_eq!(
            lines.len(),
            3,
            "one page request plus one HEAD per file entry: {lines:?}"
        );
        assert!(lines[0].starts_with("GET "), "{}", lines[0]);
        assert!(lines[0].contains("delimiter="), "{}", lines[0]);
        assert!(!lines[0].contains("include="), "{}", lines[0]);
        assert!(
            lines[1].starts_with("HEAD ") && lines[1].contains("/bkt/dir/a.bin"),
            "{}",
            lines[1]
        );
        assert!(
            lines[2].starts_with("HEAD ") && lines[2].contains("/bkt/dir/b.bin"),
            "{}",
            lines[2]
        );

        let at = |address: &str| {
            items
                .iter()
                .find(|item| item.address.as_str() == address)
                .unwrap_or_else(|| panic!("no item at {address}"))
        };
        let a = at("azure://acct/bkt/dir/a.bin");
        assert_eq!(
            versioned(a),
            Some("azure://acct/bkt/dir/a.bin?versionid=v-a")
        );
        assert_eq!(a.version.as_deref(), Some("v-a"));
        assert_eq!(
            a.etag.as_deref(),
            Some("0xHEAD"),
            "the HEAD's facts replace the listing's, so they describe the version the pin names"
        );
        let b = at("azure://acct/bkt/dir/b.bin");
        assert_eq!(
            versioned(b),
            Some("azure://acct/bkt/dir/b.bin?versionid=v-b")
        );
        assert_eq!(b.version.as_deref(), Some("v-b"));
        let marker = at("azure://acct/bkt/dir/");
        assert_eq!(marker.kind, ObjectKind::DirectoryMarker);
        assert_eq!(marker.versioned_address, None);
        let prefix = at("azure://acct/bkt/dir/sub/");
        assert_eq!(prefix.kind, ObjectKind::DirectoryInferred);
        assert_eq!(prefix.versioned_address, None);
    }

    #[tokio::test]
    async fn buffered_non_recursive_versioned_list_requires_file_properties() {
        let denied = CannedHttpResponse::new("403 Forbidden", "")
            .with_header("x-ms-request-id", AZURE_REQUEST_ID);
        for (fields, versioned_address, properties, expected) in [
            (
                InfoFields::VERSION,
                false,
                denied.clone(),
                ErrorCode::PermissionDenied,
            ),
            (
                InfoFields::all(),
                false,
                denied.clone(),
                ErrorCode::PermissionDenied,
            ),
            (
                InfoFields::empty(),
                true,
                denied,
                ErrorCode::PermissionDenied,
            ),
            (
                InfoFields::empty(),
                true,
                blob_properties("v-b").with_header("x-ms-resource-type", "directory"),
                ErrorCode::ObjectModified,
            ),
        ] {
            let server = ScriptedHttpServer::spawn_sequence(vec![
                Some(list_page(DELIMITED_LIST_BODY)),
                Some(blob_properties("v-a")),
                Some(properties),
            ]);
            let backend = build_backend_with_endpoint("acct", "bkt", server.endpoint());
            let err = backend
                .list(
                    target("acct", "bkt", "dir/"),
                    ListOptions {
                        fields,
                        versioned_address,
                        ..Default::default()
                    },
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(err.code(), expected);
        }
    }

    #[tokio::test]
    async fn list_without_the_flag_sends_no_include_and_buys_no_lookups() {
        for recursive in [false, true] {
            let server = ScriptedHttpServer::spawn(list_page(DELIMITED_LIST_BODY));
            let backend = build_backend_with_endpoint("acct", "bkt", server.endpoint());
            let items = backend
                .list(
                    target("acct", "bkt", "dir/"),
                    ListOptions {
                        recursive,
                        ..Default::default()
                    },
                    None,
                )
                .await
                .expect("unflagged list");
            let lines = request_lines(&server);
            assert_eq!(lines.len(), 1, "recursive={recursive}: {lines:?}");
            assert!(!lines[0].contains("include="), "{}", lines[0]);
            assert_eq!(items.len(), 4, "recursive={recursive}");
            assert!(
                items.iter().all(|item| item.versioned_address.is_none()),
                "recursive={recursive}"
            );
        }
    }

    #[tokio::test]
    async fn stat_pins_from_the_version_id_header_whatever_the_flag_says() {
        for flag in [false, true] {
            let server = ScriptedHttpServer::spawn(blob_properties("v-9"));
            let backend = build_backend_with_endpoint("acct", "bkt", server.endpoint());
            let info = backend
                .stat(
                    target("acct", "bkt", "blob.bin"),
                    StatOptions {
                        versioned_address: flag,
                        ..Default::default()
                    },
                    None,
                )
                .await
                .expect("stat");
            assert_eq!(info.kind, ObjectKind::File);
            assert_eq!(info.version.as_deref(), Some("v-9"));
            assert_eq!(
                versioned(&info),
                Some("azure://acct/bkt/blob.bin?versionid=v-9"),
                "flag={flag}"
            );
            assert_eq!(server.hits(), 1, "the pin costs no extra RPC (flag={flag})");
        }
    }

    #[tokio::test]
    async fn stat_echoes_a_caller_pin_as_its_canonical_spelling() {
        let server = ScriptedHttpServer::spawn(blob_properties("v-3"));
        let backend = build_backend_with_endpoint("acct", "bkt", server.endpoint());
        let info = backend
            .stat(
                target("acct", "bkt", "blob.bin?versionid=v-3"),
                StatOptions::default(),
                None,
            )
            .await
            .expect("pinned stat");
        assert_eq!(
            info.address.as_str(),
            "azure://acct/bkt/blob.bin?versionid=v-3"
        );
        assert_eq!(
            versioned(&info),
            Some("azure://acct/bkt/blob.bin?versionid=v-3")
        );
        let lines = request_lines(&server);
        assert!(
            lines[0].contains("versionid=v-3"),
            "the pin must reach the wire: {}",
            lines[0]
        );
    }

    #[tokio::test]
    async fn stat_without_a_version_id_header_reports_no_pin() {
        let server = ScriptedHttpServer::spawn(
            CannedHttpResponse::new("200 OK", "")
                .with_header("x-ms-request-id", AZURE_REQUEST_ID)
                .with_header("ETag", "\"0x1\""),
        );
        let backend = build_backend_with_endpoint("acct", "bkt", server.endpoint());
        let info = backend
            .stat(
                target("acct", "bkt", "blob.bin"),
                StatOptions::default(),
                None,
            )
            .await
            .expect("stat");
        assert_eq!(info.version, None);
        assert_eq!(info.versioned_address, None);
    }

    #[tokio::test]
    async fn stat_trailing_slash_marker_reports_no_pin() {
        let server = ScriptedHttpServer::spawn(blob_properties("v-m"));
        let backend = build_backend_with_endpoint("acct", "bkt", server.endpoint());
        let info = backend
            .stat(target("acct", "bkt", "dir/"), StatOptions::default(), None)
            .await
            .expect("marker stat");
        assert_eq!(info.kind, ObjectKind::DirectoryMarker);
        assert_eq!(info.version.as_deref(), Some("v-m"));
        assert_eq!(info.versioned_address, None);
    }

    #[tokio::test]
    async fn get_latest_version_carries_its_own_address() {
        let server = ScriptedHttpServer::spawn(blob_properties("v-7"));
        let backend = build_backend_with_endpoint("acct", "bkt", server.endpoint());
        let info = backend
            .get_latest_version(target("acct", "bkt", "blob.bin"), None)
            .await
            .expect("get_latest_version");
        assert_eq!(
            info.address.as_str(),
            "azure://acct/bkt/blob.bin?versionid=v-7"
        );
        assert_eq!(info.versioned_address.as_ref(), Some(&info.address));
    }

    /// The DFS tier reports no version id: a flagged HNS listing issues its one
    /// `List Paths` request and no lookups, and an HNS `stat` never pins even
    /// when a fixture volunteers the header.
    #[tokio::test]
    async fn hns_list_and_stat_report_no_pin() {
        let server = ScriptedHttpServer::spawn(
            CannedHttpResponse::json("200 OK", DFS_LIST_BODY)
                .with_header("x-ms-request-id", AZURE_REQUEST_ID),
        );
        let backend = build_hns_backend_with_endpoint("acct", "bkt", server.endpoint());
        let items = backend
            .list(
                target("acct", "bkt", "dir/"),
                ListOptions {
                    recursive: false,
                    versioned_address: true,
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("flagged HNS list");
        let lines = request_lines(&server);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(!lines[0].contains("include="), "{}", lines[0]);
        assert_eq!(items.len(), 2);
        assert!(items.iter().all(|item| item.versioned_address.is_none()));

        let server = ScriptedHttpServer::spawn(blob_properties("v-hns"));
        let backend = build_hns_backend_with_endpoint("acct", "bkt", server.endpoint());
        let info = backend
            .stat(
                target("acct", "bkt", "dir/a.bin"),
                StatOptions {
                    versioned_address: true,
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("HNS stat");
        assert_eq!(info.versioned_address, None);
    }

    // --- write and copy results ---
    //
    // A container with versioning names the version a `Put Blob`, a
    // `Put Block List` or a `Copy Blob` created in `x-ms-version-id` on that
    // response, so the result carries the pin `stat` reports for the same
    // version, without a second request.

    /// The key every write path below commits, as its address spells it:
    /// nested prefixes, and a space and a `%` that the canonical address
    /// percent-encodes.
    const WRITTEN_KEY: &str = "nested/dir%20one/100%25.bin";
    /// A version id as the service spells it; its colons are escaped in a pin.
    const WRITTEN_VERSION: &str = "2024-01-01T00:00:00.1234567Z";
    const WRITTEN_PIN: &str = "azure://acct/bkt/nested/dir%20one/100%25.bin\
        ?versionid=2024-01-01T00%3A00%3A00.1234567Z";

    /// Each way a `WriteResult` is produced.
    #[derive(Clone, Copy, Debug)]
    enum WritePath {
        /// `write`: one `Put Blob`.
        PutBlob,
        /// `write_stream` of a known small size: one `Put Blob`.
        StreamedPutBlob,
        /// `write_stream` of an unknown size: `Put Block`, `Put Block List`.
        StreamedBlockList,
        /// `write_redirect` up to 256 MiB: the follower's `Put Blob` is the
        /// commit and `continue_write` reads its captured headers.
        RedirectPutBlob,
        /// `write_redirect` above 256 MiB: `continue_write` sends
        /// `Put Block List`.
        RedirectBlockList,
        /// `copy` that completes inside the `Copy Blob` call.
        CopyBlob,
    }

    const WRITE_PATHS: [WritePath; 6] = [
        WritePath::PutBlob,
        WritePath::StreamedPutBlob,
        WritePath::StreamedBlockList,
        WritePath::RedirectPutBlob,
        WritePath::RedirectBlockList,
        WritePath::CopyBlob,
    ];

    fn with_version(response: CannedHttpResponse, version_id: Option<&str>) -> CannedHttpResponse {
        match version_id {
            Some(version_id) => response.with_header("x-ms-version-id", version_id),
            None => response,
        }
    }

    /// The answer to a request that commits a blob.
    fn committed(version_id: Option<&str>) -> CannedHttpResponse {
        with_version(
            CannedHttpResponse::new("201 Created", "")
                .with_header("x-ms-request-id", AZURE_REQUEST_ID)
                .with_header("ETag", "\"0xWRITTEN\"")
                .with_header("Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT"),
            version_id,
        )
    }

    /// A `Copy Blob` answer that completes the copy.
    fn copy_status(
        status_line: &str,
        copy_status: &str,
        version_id: Option<&str>,
    ) -> CannedHttpResponse {
        with_version(
            CannedHttpResponse::new(status_line, "")
                .with_header("x-ms-request-id", AZURE_REQUEST_ID)
                .with_header("ETag", "\"0xCOPIED\"")
                .with_header("x-ms-copy-status", copy_status),
            version_id,
        )
    }

    fn done(step: ovstorage_plugin::Result<ovstorage_plugin::WriteStep>) -> ObjectInfo {
        match step.expect("the operation completes") {
            ovstorage_plugin::WriteStep::Done(result) => result.info,
            ovstorage_plugin::WriteStep::Redirects(_) => panic!("expected a completed write"),
        }
    }

    /// Run `path` against a container that names `version_id` on the response
    /// that commits the blob.
    async fn written(
        path: WritePath,
        key: &str,
        version_id: Option<&str>,
        hierarchical_namespace: bool,
    ) -> ObjectInfo {
        use ovstorage_plugin::{BodyStream, RedirectResult, RedirectResultBatch};

        let script = match path {
            // `Put Block` names no version; `Put Block List` does.
            WritePath::StreamedBlockList => {
                vec![Some(committed(None)), Some(committed(version_id))]
            }
            WritePath::CopyBlob => vec![Some(copy_status("202 Accepted", "success", version_id))],
            _ => vec![Some(committed(version_id))],
        };
        let server = ScriptedHttpServer::spawn_sequence(script);
        let backend = if hierarchical_namespace {
            build_hns_backend_with_endpoint("acct", "bkt", server.endpoint())
        } else {
            build_backend_with_endpoint("acct", "bkt", server.endpoint())
        };
        let destination = target("acct", "bkt", key);
        let body = || BodyStream::from_iter([Ok(b"payload".to_vec())].into_iter());
        match path {
            WritePath::PutBlob => {
                backend
                    .write(
                        destination,
                        b"payload".to_vec(),
                        WriteOptions::default(),
                        None,
                    )
                    .await
                    .expect("Put Blob")
                    .info
            }
            WritePath::StreamedPutBlob => {
                backend
                    .write_stream(
                        destination,
                        body(),
                        WriteOptions {
                            size_hint: Some(7),
                            ..WriteOptions::default()
                        },
                        None,
                    )
                    .await
                    .expect("streamed Put Blob")
                    .info
            }
            WritePath::StreamedBlockList => {
                backend
                    .write_stream(destination, body(), WriteOptions::default(), None)
                    .await
                    .expect("streamed Put Block List")
                    .info
            }
            WritePath::RedirectPutBlob => {
                let batch = backend
                    .write_redirect(
                        destination.clone(),
                        WriteOptions {
                            size_hint: Some(7),
                            ..WriteOptions::default()
                        },
                        None,
                    )
                    .await
                    .expect("single Put Blob redirect");
                assert!(
                    batch.redirects[0]
                        .result_capture
                        .headers
                        .iter()
                        .any(|header| header.eq_ignore_ascii_case("x-ms-version-id")),
                    "the redirect must ask the follower to capture the version header"
                );
                let mut captured_headers = vec![("etag".to_string(), "\"0xWRITTEN\"".to_string())];
                if let Some(version_id) = version_id {
                    captured_headers.push(("x-ms-version-id".into(), version_id.into()));
                }
                let results = RedirectResultBatch {
                    results: vec![RedirectResult {
                        status_code: 201,
                        captured_headers,
                        captured_body: Vec::new(),
                    }],
                };
                done(
                    backend
                        .continue_write(destination, batch, results, None, None)
                        .await,
                )
            }
            WritePath::RedirectBlockList => {
                // 300 MiB clears the 256 MiB staged threshold.
                let batch = backend
                    .write_redirect(
                        destination.clone(),
                        WriteOptions {
                            size_hint: Some(300 * 1024 * 1024),
                            ..WriteOptions::default()
                        },
                        None,
                    )
                    .await
                    .expect("staged redirect");
                let results = RedirectResultBatch {
                    results: batch
                        .redirects
                        .iter()
                        .map(|_| RedirectResult {
                            status_code: 201,
                            captured_headers: vec![("etag".into(), "\"block-etag\"".into())],
                            captured_body: Vec::new(),
                        })
                        .collect(),
                };
                done(
                    backend
                        .continue_write(destination, batch, results, None, None)
                        .await,
                )
            }
            WritePath::CopyBlob => done(
                backend
                    .copy(
                        target("acct", "bkt", "source.bin"),
                        destination,
                        CopyOptions::default(),
                        None,
                    )
                    .await,
            ),
        }
    }

    #[tokio::test]
    async fn write_and_copy_results_pin_the_version_the_response_names() {
        let server = ScriptedHttpServer::spawn(blob_properties(WRITTEN_VERSION));
        let stat = build_backend_with_endpoint("acct", "bkt", server.endpoint())
            .stat(
                target("acct", "bkt", WRITTEN_KEY),
                StatOptions {
                    versioned_address: true,
                    ..Default::default()
                },
                None,
            )
            .await
            .expect("flagged stat");
        assert_eq!(versioned(&stat), Some(WRITTEN_PIN));

        for path in WRITE_PATHS {
            let info = written(path, WRITTEN_KEY, Some(WRITTEN_VERSION), false).await;
            assert_eq!(info.version.as_deref(), Some(WRITTEN_VERSION), "{path:?}");
            assert_eq!(
                info.versioned_address, stat.versioned_address,
                "{path:?}: the result's pin is the address stat reports for that version"
            );
            assert_eq!(info.address, stat.address, "{path:?}");
        }
    }

    #[tokio::test]
    async fn write_and_copy_results_carry_no_pin_without_a_version_id() {
        for path in WRITE_PATHS {
            let info = written(path, WRITTEN_KEY, None, false).await;
            assert_eq!(info.version, None, "{path:?}");
            assert_eq!(info.versioned_address, None, "{path:?}");
        }
    }

    /// `stat` reports no pin on an HNS account and none for a directory
    /// marker, so a write result reports none there either, even when a
    /// fixture volunteers the header.
    #[tokio::test]
    async fn hns_and_directory_marker_write_results_carry_no_pin() {
        for path in WRITE_PATHS {
            let info = written(path, WRITTEN_KEY, Some(WRITTEN_VERSION), true).await;
            assert_eq!(info.versioned_address, None, "{path:?} on an HNS account");
        }
        let marker = written(WritePath::PutBlob, "dir/", Some(WRITTEN_VERSION), false).await;
        assert_eq!(marker.version.as_deref(), Some(WRITTEN_VERSION));
        assert_eq!(marker.versioned_address, None);
    }

    // --- a copy the service finishes asynchronously ---
    //
    // `Copy Blob` answers `x-ms-copy-status: pending` with the copy's id, and
    // the plugin polls the destination's properties until they report how
    // that copy ended. Those properties are mutable: they describe the last
    // copy to the blob, and a later write clears them. A poll speaks for this
    // copy only when it carries this copy's id.

    /// The id of the copy under test, and of a later copy to its destination.
    const COPY_ID: &str = "1f812371-a41d-49e6-b123-f4b542e851c5";
    const OTHER_COPY_ID: &str = "36650d67-05c9-4a24-9a7d-a2213e53caf6";
    const PENDING_PIN: &str = "azure://acct/bkt/dst.bin?versionid=v-copy";

    /// The copy properties and the version one response reports, each present
    /// or absent.
    #[derive(Clone, Copy, Debug)]
    struct CopyProperties {
        copy_id: Option<&'static str>,
        copy_status: Option<&'static str>,
        version_id: Option<&'static str>,
    }

    fn reports(
        copy_id: Option<&'static str>,
        copy_status: Option<&'static str>,
        version_id: Option<&'static str>,
    ) -> CopyProperties {
        CopyProperties {
            copy_id,
            copy_status,
            version_id,
        }
    }

    fn copy_properties_response(
        status_line: &str,
        etag: &str,
        properties: CopyProperties,
    ) -> CannedHttpResponse {
        let headers = [
            ("x-ms-copy-id", properties.copy_id),
            ("x-ms-copy-status", properties.copy_status),
            ("x-ms-version-id", properties.version_id),
        ];
        headers.into_iter().fold(
            CannedHttpResponse::new(status_line, "")
                .with_header("x-ms-request-id", AZURE_REQUEST_ID)
                .with_header("ETag", etag),
            |response, (name, value)| match value {
                Some(value) => response.with_header(name, value),
                None => response,
            },
        )
    }

    /// What the caller of a pending copy receives.
    #[derive(Clone, Copy, Debug)]
    enum Outcome {
        /// A result, carrying this pin or none.
        Done(Option<&'static str>),
        /// No result: an error of this code whose message contains this text.
        Failed(ErrorCode, &'static str),
    }

    /// The error of a copy that returns no result: its code, the text that
    /// says what happened, the request id in place of provider text, and no
    /// copy id.
    fn assert_copy_error(case: &str, error: &ovstorage_plugin::Error, code: ErrorCode, text: &str) {
        assert_eq!(error.code(), code, "{case}: {error:?}");
        let message = error.message();
        assert!(message.contains(text), "{case}: {message}");
        assert!(
            message.contains(&format!("request_id={AZURE_REQUEST_ID}")),
            "{case}: the message carries the request id: {message}"
        );
        for copy_id in [COPY_ID, OTHER_COPY_ID] {
            assert!(
                !message.contains(copy_id),
                "{case}: the message quotes a copy id: {message}"
            );
        }
        if code == ErrorCode::CommitAmbiguous {
            // The copy may or may not have landed: the caller is told to look
            // before copying again and is handed no etag to retry with.
            assert!(
                message.contains("the outcome of this copy is unknown"),
                "{case}: {message}"
            );
            assert_eq!(error.context(), None, "{case}");
            let next_action = error.next_action().unwrap_or_default();
            assert!(
                next_action.starts_with("Inspect the destination before copying again"),
                "{case}: {next_action:?}"
            );
        }
    }

    struct PendingCopy {
        case: &'static str,
        /// The `Copy Blob` answer.
        copy: CopyProperties,
        /// The `Get Blob Properties` answers, in order. The last one repeats.
        polls: Vec<CopyProperties>,
        outcome: Outcome,
        /// Requests the copy sends: the `Copy Blob` and its polls.
        requests: usize,
    }

    #[tokio::test]
    async fn pending_copy_completes_only_on_a_poll_that_names_this_copy() {
        let this = Some(COPY_ID);
        let other = Some(OTHER_COPY_ID);
        let pending = reports(this, Some("pending"), Some("v-copy"));
        let completed = reports(this, Some("success"), Some("v-copy"));
        // The destination was modified by another operation: by a later
        // copy, whose id the poll carries, or by a write, which clears it.
        let copied_over = "its properties report another copy";
        let written_over = "its properties report no copy";
        let cases = vec![
            PendingCopy {
                case: "the poll completes this copy at the version Copy Blob named",
                copy: pending,
                polls: vec![completed],
                outcome: Outcome::Done(Some(PENDING_PIN)),
                requests: 2,
            },
            PendingCopy {
                case: "this copy stays pending across a poll",
                copy: pending,
                polls: vec![pending, completed],
                outcome: Outcome::Done(Some(PENDING_PIN)),
                requests: 3,
            },
            PendingCopy {
                case: "this copy completes at another version",
                copy: pending,
                polls: vec![reports(this, Some("success"), Some("v-later"))],
                outcome: Outcome::Done(None),
                requests: 2,
            },
            PendingCopy {
                case: "this copy completes and the poll names no version",
                copy: pending,
                polls: vec![reports(this, Some("success"), None)],
                outcome: Outcome::Done(None),
                requests: 2,
            },
            PendingCopy {
                case: "the Copy Blob response named no version",
                copy: reports(this, Some("pending"), None),
                polls: vec![completed],
                outcome: Outcome::Done(None),
                requests: 2,
            },
            // The version and the status match; the copy id does not.
            PendingCopy {
                case: "another copy replaced the destination",
                copy: pending,
                polls: vec![reports(other, Some("success"), Some("v-copy"))],
                outcome: Outcome::Failed(ErrorCode::CommitAmbiguous, copied_over),
                requests: 2,
            },
            // Another copy's pending status is not this copy's: the plugin
            // stops there and never reaches the completion scripted after it.
            PendingCopy {
                case: "another copy to the destination is pending",
                copy: pending,
                polls: vec![reports(other, Some("pending"), Some("v-later")), completed],
                outcome: Outcome::Failed(ErrorCode::CommitAmbiguous, copied_over),
                requests: 2,
            },
            PendingCopy {
                case: "another copy to the destination failed",
                copy: pending,
                polls: vec![reports(other, Some("failed"), None)],
                outcome: Outcome::Failed(ErrorCode::CommitAmbiguous, copied_over),
                requests: 2,
            },
            // A `Put Blob` over the destination clears every copy property.
            PendingCopy {
                case: "a write replaced the destination",
                copy: pending,
                polls: vec![reports(None, None, Some("v-later"))],
                outcome: Outcome::Failed(ErrorCode::CommitAmbiguous, written_over),
                requests: 2,
            },
            // Nothing ties a poll to this copy, so none is sent, although the
            // one scripted here reports a completed copy.
            PendingCopy {
                case: "the Copy Blob response names no copy id",
                copy: reports(None, Some("pending"), Some("v-copy")),
                polls: vec![completed],
                outcome: Outcome::Failed(ErrorCode::CommitAmbiguous, "without a copy id"),
                requests: 1,
            },
            PendingCopy {
                case: "the Copy Blob response names an empty copy id",
                copy: reports(Some(""), Some("pending"), Some("v-copy")),
                polls: vec![reports(Some(""), Some("success"), Some("v-copy"))],
                outcome: Outcome::Failed(ErrorCode::CommitAmbiguous, "without a copy id"),
                requests: 1,
            },
            PendingCopy {
                case: "this copy failed",
                copy: pending,
                polls: vec![reports(this, Some("failed"), None)],
                outcome: Outcome::Failed(ErrorCode::Internal, "Azure copy failed"),
                requests: 2,
            },
            PendingCopy {
                case: "this copy was aborted",
                copy: pending,
                polls: vec![reports(this, Some("aborted"), None)],
                outcome: Outcome::Failed(ErrorCode::Internal, "Azure copy aborted"),
                requests: 2,
            },
            PendingCopy {
                case: "the poll names this copy without a status",
                copy: pending,
                polls: vec![reports(this, None, Some("v-copy"))],
                outcome: Outcome::Failed(
                    ErrorCode::CommitAmbiguous,
                    "without a recognized copy status",
                ),
                requests: 2,
            },
            PendingCopy {
                case: "the poll names this copy with a status the service does not document",
                copy: pending,
                polls: vec![reports(this, Some("unknown"), Some("v-copy"))],
                outcome: Outcome::Failed(
                    ErrorCode::CommitAmbiguous,
                    "without a recognized copy status",
                ),
                requests: 2,
            },
        ];
        // Each case waits at least one poll interval, so they run side by
        // side, each against its own server.
        futures::future::join_all(cases.into_iter().map(|pending_copy| async move {
            let PendingCopy {
                case,
                copy,
                polls,
                outcome,
                requests,
            } = pending_copy;
            let last_poll = *polls.last().expect("a case scripts a poll");
            let mut script = vec![Some(copy_properties_response(
                "202 Accepted",
                "\"0xPENDING\"",
                copy,
            ))];
            script.extend(
                polls
                    .into_iter()
                    .map(|poll| Some(copy_properties_response("200 OK", "\"0xPOLLED\"", poll))),
            );
            let server = ScriptedHttpServer::spawn_sequence(script);
            let backend = build_backend_with_endpoint("acct", "bkt", server.endpoint());
            let copied = backend
                .copy(
                    target("acct", "bkt", "src.bin"),
                    target("acct", "bkt", "dst.bin"),
                    CopyOptions::default(),
                    None,
                )
                .await;
            match (outcome, copied) {
                (Outcome::Done(pin), Ok(step)) => {
                    let info = done(Ok(step));
                    assert_eq!(versioned(&info), pin, "{case}");
                    // The result is built from the poll that completed the copy.
                    assert_eq!(info.version.as_deref(), last_poll.version_id, "{case}");
                    assert_eq!(info.etag.as_deref(), Some("0xPOLLED"), "{case}");
                }
                (Outcome::Failed(code, text), Err(error)) => {
                    assert_copy_error(case, &error, code, text);
                }
                (outcome, copied) => panic!("{case}: expected {outcome:?}, got {copied:?}"),
            }
            assert_eq!(server.hits(), requests, "{case}");
        }))
        .await;
    }

    /// A `Copy Blob` answer that carries no status the service documents
    /// shows neither a completed copy nor a pending one. No result is built
    /// from it, although it names a copy id, a version and an etag, and no
    /// poll is sent, although the one scripted here reports a completed copy.
    #[tokio::test]
    async fn copy_blob_answer_without_a_recognized_status_returns_no_result() {
        for copy_status in [None, Some(""), Some("unknown")] {
            let case = format!("Copy Blob answers with copy status {copy_status:?}");
            let server = ScriptedHttpServer::spawn_sequence(vec![
                Some(copy_properties_response(
                    "202 Accepted",
                    "\"0xPENDING\"",
                    reports(Some(COPY_ID), copy_status, Some("v-copy")),
                )),
                Some(copy_properties_response(
                    "200 OK",
                    "\"0xPOLLED\"",
                    reports(Some(COPY_ID), Some("success"), Some("v-copy")),
                )),
            ]);
            let backend = build_backend_with_endpoint("acct", "bkt", server.endpoint());
            let error = backend
                .copy(
                    target("acct", "bkt", "src.bin"),
                    target("acct", "bkt", "dst.bin"),
                    CopyOptions::default(),
                    None,
                )
                .await
                .expect_err(&case);
            assert_copy_error(
                &case,
                &error,
                ErrorCode::CommitAmbiguous,
                "accepted the copy without a recognized copy status",
            );
            assert_eq!(server.hits(), 1, "{case}");
        }
    }
}

// === write_stream supports unknown-size uploads ===
//
// Historically Azure had no `write_stream` impl; the SPI default
// surfaced `Unsupported`. Combined with `write_redirect` refusing
// `size_hint.is_none()` (see "write_redirect size-hint requirement"
// above), unknown-size streaming uploads would fail entirely. The
// block-staging API is wired into `write_stream`: chunks are buffered
// into 4 MiB blocks, each `Put Block`'d in order, then a final
// `Put Block List` finalizes the blob.

#[tokio::test]
async fn write_stream_succeeds_with_unknown_size() {
    use ovstorage_plugin::BodyStream;
    let (endpoint, capture, _) = spawn_capture_server();
    let backend = build_backend_with_endpoint("acct", "bkt", &endpoint);
    let chunks: Vec<ovstorage_plugin::Result<Vec<u8>>> =
        vec![Ok(b"hello ".to_vec()), Ok(b"world".to_vec())];
    let body = BodyStream::from_iter(chunks.into_iter());
    backend
        .write_stream(
            target("acct", "bkt", "stream.bin"),
            body,
            WriteOptions {
                size_hint: None,
                ..Default::default()
            },
            None,
        )
        .await
        .expect("unknown-size streaming write should succeed via block staging");

    let requests = capture.snapshot();
    // Expect at least one PutBlock (the trailing short block) and one
    // PutBlockList commit. The PutBlock carries `comp=block&blockid=`
    // and the commit carries `comp=blocklist`.
    let put_block = requests.iter().find(|r| {
        r.raw.starts_with("PUT ")
            && r.raw.lines().next().unwrap_or("").contains("comp=block")
            && r.raw.lines().next().unwrap_or("").contains("blockid=")
    });
    assert!(
        put_block.is_some(),
        "expected at least one Put Block request; saw:\n{}",
        requests
            .iter()
            .map(|r| r.raw.lines().next().unwrap_or("").to_string())
            .collect::<Vec<_>>()
            .join("\n"),
    );
    let put_block_list = requests.iter().find(|r| {
        r.raw.starts_with("PUT ")
            && r.raw
                .lines()
                .next()
                .unwrap_or("")
                .contains("comp=blocklist")
    });
    assert!(
        put_block_list.is_some(),
        "expected a Put Block List commit; saw:\n{}",
        requests
            .iter()
            .map(|r| r.raw.lines().next().unwrap_or("").to_string())
            .collect::<Vec<_>>()
            .join("\n"),
    );
}

/// `size_hint` is advisory. A stream whose hint claims it fits one
/// `Put Blob` but whose body runs past the single-put threshold must not be
/// drained whole into memory: once the inline buffer would pass the
/// threshold, the write carries on through block staging with every byte.
/// A brokered write can carry any hint, `Some(0)` included, so this is the
/// bound on what the plugin buffers from such a stream.
#[tokio::test]
async fn write_stream_with_understated_size_hint_stages_blocks() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ovstorage_plugin::BodyStream;

    const CHUNK: usize = 1024 * 1024;
    const CHUNKS: usize = 12;
    let (endpoint, capture, _) = spawn_capture_server();
    let backend = build_backend_with_endpoint("acct", "bkt", &endpoint);
    let pulled = Arc::new(AtomicUsize::new(0));
    let counted = pulled.clone();
    let body = BodyStream::from_iter((0..CHUNKS).map(move |chunk| {
        counted.fetch_add(1, Ordering::SeqCst);
        Ok(vec![chunk as u8; CHUNK])
    }));
    backend
        .write_stream(
            target("acct", "bkt", "understated.bin"),
            body,
            WriteOptions {
                size_hint: Some(0),
                ..Default::default()
            },
            None,
        )
        .await
        .expect("an understated hint still writes the body through block staging");
    assert_eq!(pulled.load(Ordering::SeqCst), CHUNKS);

    let requests = capture.snapshot();
    let lines: Vec<String> = requests
        .iter()
        .map(|r| r.request_line().to_string())
        .collect();
    assert!(
        !lines.iter().any(|line| line.starts_with("PUT ")
            && !line.contains("comp=block")
            && !line.contains("comp=blocklist")),
        "a body past the single-put threshold must not go out as one Put Blob:\n{}",
        lines.join("\n"),
    );
    let blocks: Vec<&support::CapturedRequest> = requests
        .iter()
        .filter(|r| r.query_param("comp").as_deref() == Some("block"))
        .collect();
    assert_eq!(
        blocks.len(),
        CHUNKS * CHUNK / (4 * 1024 * 1024),
        "every byte must be staged in 4 MiB blocks:\n{}",
        lines.join("\n"),
    );
    for block in &blocks {
        assert_eq!(
            block.header_value("content-length").as_deref(),
            Some("4194304"),
            "{}",
            block.request_line()
        );
    }
    assert!(
        lines.iter().any(|line| line.contains("comp=blocklist")),
        "the staged blocks must be committed:\n{}",
        lines.join("\n"),
    );
}

/// Upload-specific block IDs keep interleaved writes from mixing payloads.
/// Azure discards uncommitted blocks omitted by a successful `Put Block List`,
/// so writer A's commit removes writer B's staged prefix. B's `<Latest>` list
/// must fail with missing blocks and leave A's committed payload intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interleaved_write_streams_to_same_blob_do_not_mix_blocks() {
    use std::collections::{HashMap, HashSet};
    use std::sync::{Arc, Mutex};

    use ovstorage_plugin::BodyStream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    #[derive(Default)]
    struct BlockBlobState {
        uncommitted: HashMap<(String, String), Vec<u8>>,
        committed: HashMap<(String, String), Vec<u8>>,
        staged_ids: Vec<String>,
        commits: Vec<(Vec<String>, Vec<u8>)>,
        rejected_commits: Vec<Vec<String>>,
        single_puts: usize,
    }

    fn parse_latest_block_ids(xml: &str) -> Vec<String> {
        let mut ids = Vec::new();
        let mut rest = xml;
        while let Some(start) = rest.find("<Latest>") {
            let after_start = &rest[start + "<Latest>".len()..];
            let end = after_start
                .find("</Latest>")
                .expect("well-formed <Latest> element");
            ids.push(after_start[..end].to_string());
            rest = &after_start[end + "</Latest>".len()..];
        }
        ids
    }

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind mock azure block server");
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let state = Arc::new(Mutex::new(BlockBlobState::default()));
    let block_notify = Arc::new(Notify::new());

    let server_state = state.clone();
    let server_notify = block_notify.clone();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let state = server_state.clone();
            let notify = server_notify.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut scratch = [0u8; 8192];
                let header_end = loop {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let Ok(n) = stream.read(&mut scratch).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&scratch[..n]);
                };
                let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                let mut lines = head.lines();
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let _method = parts.next().unwrap_or("");
                let target_uri = parts.next().unwrap_or("");
                let content_length: usize = lines
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        if name.eq_ignore_ascii_case("content-length") {
                            value.trim().parse().ok()
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                let mut body = raw[header_end..].to_vec();
                if body.len() < content_length {
                    let remaining = content_length - body.len();
                    let start = body.len();
                    body.resize(start + remaining, 0);
                    if stream.read_exact(&mut body[start..]).await.is_err() {
                        return;
                    }
                } else {
                    body.truncate(content_length);
                }

                let (path, query) = target_uri
                    .split_once('?')
                    .map_or((target_uri, ""), |(p, q)| (p, q));
                let params: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
                    .into_owned()
                    .collect();

                let accepted = match params.get("comp").map(String::as_str) {
                    Some("block") => {
                        let id = params
                            .get("blockid")
                            .expect("Put Block must carry blockid")
                            .clone();
                        {
                            let mut guard = state.lock().expect("state lock");
                            guard
                                .uncommitted
                                .insert((path.to_string(), id.clone()), body);
                            guard.staged_ids.push(id);
                        }
                        notify.notify_waiters();
                        true
                    }
                    Some("blocklist") => {
                        let xml = std::str::from_utf8(&body).expect("UTF-8 blocklist XML");
                        let ids = parse_latest_block_ids(xml);
                        let mut guard = state.lock().expect("state lock");
                        // Resolve every <Latest> before mutating the blob: a missing block fails atomically.
                        let blocks: Option<Vec<_>> = ids
                            .iter()
                            .map(|id| {
                                let key = (path.to_string(), id.clone());
                                guard
                                    .uncommitted
                                    .get(&key)
                                    .or_else(|| guard.committed.get(&key))
                                    .map(|block| (key, block.clone()))
                            })
                            .collect();
                        if let Some(blocks) = blocks {
                            let assembled = blocks
                                .iter()
                                .flat_map(|(_, block)| block.iter().copied())
                                .collect();
                            guard.committed.retain(|(blob, _), _| blob != path);
                            guard.committed.extend(blocks);
                            // A successful commit discards all remaining uncommitted blocks for this blob.
                            guard.uncommitted.retain(|(blob, _), _| blob != path);
                            guard.commits.push((ids, assembled));
                            true
                        } else {
                            guard.rejected_commits.push(ids);
                            false
                        }
                    }
                    _ => {
                        state.lock().expect("state lock").single_puts += 1;
                        true
                    }
                };

                let (status, headers) = if accepted {
                    (
                        "201 Created",
                        "ETag: \"staged-etag\"\r\nLast-Modified: Wed, 01 Jan 2026 00:00:00 GMT\r\n",
                    )
                } else {
                    ("400 Bad Request", "x-ms-error-code: InvalidBlockList\r\n")
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\n\
                     {headers}\
                     x-ms-request-id: {AZURE_REQUEST_ID}\r\n\
                     Connection: close\r\n\
                     Content-Length: 0\r\n\r\n"
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.flush().await;
            });
        }
    });

    async fn wait_for_blocks(
        state: &Arc<Mutex<BlockBlobState>>,
        notify: &Arc<Notify>,
        expected: usize,
    ) {
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                let notified = notify.notified();
                if state.lock().expect("state lock").staged_ids.len() >= expected {
                    return;
                }
                notified.await;
            }
        })
        .await
        .expect("timed out waiting for staged blocks");
    }

    const CHUNK: usize = 1024 * 1024;
    const CHUNKS: usize = 12;
    const TOTAL: usize = CHUNK * CHUNKS;
    let backend = Arc::new(build_backend_with_endpoint("acct", "bkt", &endpoint));

    let (tx_a, rx_a) = std::sync::mpsc::channel::<ovstorage_plugin::Result<Vec<u8>>>();
    let (tx_b, rx_b) = std::sync::mpsc::channel::<ovstorage_plugin::Result<Vec<u8>>>();

    let backend_a = backend.clone();
    let write_a = tokio::spawn(async move {
        backend_a
            .write_stream(
                target("acct", "bkt", "shared.bin"),
                BodyStream::from_iter(rx_a.into_iter()),
                WriteOptions {
                    size_hint: Some(0),
                    ..Default::default()
                },
                None,
            )
            .await
    });

    // Writer A stages block 0 (0xAA) and then pauses before block 1.
    for _ in 0..5 {
        tx_a.send(Ok(vec![0xAA; CHUNK])).unwrap();
    }
    wait_for_blocks(&state, &block_notify, 1).await;

    // Writer B starts against the exact same blob and stages blocks 0 and 1
    // (0xBB) while Writer A's block 0 is still uncommitted.
    let backend_b = backend.clone();
    let write_b = tokio::spawn(async move {
        backend_b
            .write_stream(
                target("acct", "bkt", "shared.bin"),
                BodyStream::from_iter(rx_b.into_iter()),
                WriteOptions {
                    size_hint: Some(0),
                    ..Default::default()
                },
                None,
            )
            .await
    });
    for _ in 0..9 {
        tx_b.send(Ok(vec![0xBB; CHUNK])).unwrap();
    }
    wait_for_blocks(&state, &block_notify, 3).await;

    // Writer A finishes blocks 1 and 2 and commits while Writer B's blocks are
    // still uncommitted.
    for _ in 5..CHUNKS {
        tx_a.send(Ok(vec![0xAA; CHUNK])).unwrap();
    }
    drop(tx_a);
    tokio::time::timeout(Duration::from_secs(15), write_a)
        .await
        .expect("writer A finishes")
        .unwrap()
        .expect("writer A succeeds");

    let winning_blocks = {
        let guard = state.lock().expect("state lock");
        assert_eq!(guard.commits.len(), 1);
        let (ids, bytes) = &guard.commits[0];
        assert_eq!(ids.len(), 3);
        assert_eq!(bytes.len(), TOTAL);
        assert!(
            bytes.iter().all(|&b| b == 0xAA),
            "writer A's committed blob must contain only 0xAA bytes"
        );
        assert!(
            guard.uncommitted.is_empty(),
            "A's commit must discard B's uncommitted prefix"
        );
        guard.committed.clone()
    };

    // Writer B stages block 2, but its commit must fail because A's commit discarded blocks 0 and 1.
    for _ in 9..CHUNKS {
        tx_b.send(Ok(vec![0xBB; CHUNK])).unwrap();
    }
    drop(tx_b);
    let error = tokio::time::timeout(Duration::from_secs(15), write_b)
        .await
        .expect("writer B finishes")
        .unwrap()
        .expect_err("writer B must fail with missing staged blocks");
    assert_eq!(error.code(), ErrorCode::InvalidArgument);
    assert!(
        error
            .message()
            .contains("write_stream put_block_list returned HTTP 400")
    );
    assert!(error.message().contains("code=InvalidBlockList"));

    server.abort();

    let guard = state.lock().expect("state lock");
    assert_eq!(
        guard.single_puts, 0,
        "neither write may use single Put Blob"
    );
    assert_eq!(guard.staged_ids.len(), 6, "3 blocks per 12 MiB upload");
    for id in &guard.staged_ids {
        assert_eq!(id.len(), 24, "block id {id} must keep fixed 24-char width");
    }
    assert_eq!(guard.commits.len(), 1, "only writer A may commit");
    assert_eq!(
        guard.rejected_commits.len(),
        1,
        "writer B's commit must fail"
    );

    let (ids_a, _) = &guard.commits[0];
    let ids_b = &guard.rejected_commits[0];
    assert_eq!(ids_b.len(), 3);
    let distinct: HashSet<&String> = ids_a.iter().chain(ids_b.iter()).collect();
    assert_eq!(
        distinct.len(),
        6,
        "interleaved uploads must not share any staged block id"
    );
    assert!(
        guard.committed == winning_blocks,
        "writer B's failed commit must leave A's committed blocks and bytes intact"
    );
}

// === Non-HNS rename carries source if_match through delete ===
//
// Azure non-HNS rename is copy-then-delete. If the delete went out
// unconditionally, a concurrent source mutation between the
// successful conditional-copy and the delete would let the delete
// proceed, breaking the caller's source `if_match` precondition. The
// same `if_match` is passed to the delete so both wire calls carry
// the conditional.

#[tokio::test]
async fn rename_carries_source_precondition_through_delete() {
    let (endpoint, capture, _) = spawn_capture_server();
    // Non-HNS by default (no hierarchical_namespace flag set).
    let backend = build_backend_with_endpoint("acct", "bkt", &endpoint);

    let _ = backend
        .rename(
            target("acct", "bkt", "src.txt"),
            target("acct", "bkt", "dst.txt"),
            RenameOptions {
                if_source: Some("abc123".into()),
                ..Default::default()
            },
            None,
        )
        .await;

    let requests = capture.snapshot();
    // Copy is a PUT with x-ms-source-if-match (source-side
    // conditional) — pinned by `copy_emits_source_if_match`. Delete is
    // a DELETE with `If-Match` on the destination's request, which on
    // a non-HNS rename targets the source blob.
    let put = requests
        .iter()
        .find(|r| r.raw.starts_with("PUT "))
        .expect("expected a Copy Blob PUT");
    assert!(
        put.has_header("x-ms-source-if-match"),
        "copy must emit source-side x-ms-source-if-match; raw:\n{}",
        put.raw,
    );

    let delete = requests
        .iter()
        .find(|r| r.raw.starts_with("DELETE "))
        .expect("expected a DELETE for the source after copy");
    assert!(
        delete.has_header("if-match"),
        "delete must carry If-Match so a concurrent source mutation cannot bypass the caller's precondition; raw:\n{}",
        delete.raw,
    );
    let value = delete
        .header_value("if-match")
        .expect("If-Match header should be readable");
    // The SPI documents `if_match` as the raw ETag value the backend
    // handed back; the Azure plugin routes every conditional header
    // through `quote_etag` before sending so Azure receives the
    // RFC 7232 entity-tag shape. Pin the on-wire value so a future
    // refactor that drops quoting (or double-quotes a pre-quoted
    // input) shows up here.
    assert_eq!(
        value, "\"abc123\"",
        "delete's If-Match must carry the caller's ETag in RFC 7232 entity-tag shape",
    );
}

// === Non-HNS rename onto its own address is refused ===
//
// Copy-then-delete with one blob at both ends copies the blob onto itself and
// then deletes the only copy. The refusal must come before either request, so
// the capture server sees nothing, with or without a source precondition.

#[tokio::test]
async fn flat_namespace_self_rename_is_refused_before_any_request() {
    for if_source in [None, Some("abc123".to_string())] {
        let (endpoint, capture, _) = spawn_capture_server();
        let backend = build_backend_with_endpoint("acct", "bkt", &endpoint);

        let err = backend
            .rename(
                target("acct", "bkt", "dir/a.txt"),
                target("acct", "bkt", "dir/a.txt"),
                RenameOptions {
                    if_source: if_source.clone(),
                    ..Default::default()
                },
                None,
            )
            .await
            .expect_err("a self-rename must not report success");
        assert_eq!(
            err.code(),
            ErrorCode::InvalidArgument,
            "if_source={if_source:?}: got {err:?}",
        );

        let requests = capture.snapshot();
        assert!(
            requests.is_empty(),
            "if_source={if_source:?}: no copy or delete may reach the wire; saw:\n{}",
            requests
                .iter()
                .map(|r| r.raw.lines().next().unwrap_or("").to_string())
                .collect::<Vec<_>>()
                .join("\n"),
        );
    }
}

// === Item 3 regression: every If-Match send-site uses entity-tag quoting ===
//
// Azure rejects unquoted `If-Match`/`If-None-Match` values; the SPI
// documents `if_match` as the raw ETag value the backend handed back,
// so the plugin must add the RFC 7232 entity-tag quotes at every
// send-site. The fix routes through `quote_etag` inside
// `AzureClient::send`, so every `AzureRequest.if_match` populator —
// `write`, `write_stream`, `delete`, `rename`'s second leg, etc. —
// inherits the correct shape.

#[tokio::test]
async fn write_quotes_if_match_on_destination_precondition() {
    use ovstorage_plugin::IfDestExists;

    let (endpoint, capture, _) = spawn_capture_server();
    let backend = build_backend_with_endpoint("acct", "bkt", &endpoint);

    let _ = backend
        .write(
            target("acct", "bkt", "x.txt"),
            b"hello".to_vec(),
            WriteOptions {
                if_dest: IfDestExists::MatchEtag("plain-etag".into()),
                ..Default::default()
            },
            None,
        )
        .await;

    let requests = capture.snapshot();
    let put = requests
        .iter()
        .find(|r| r.raw.starts_with("PUT "))
        .expect("expected a Put Blob PUT");
    let value = put
        .header_value("if-match")
        .expect("write with MatchEtag must emit If-Match");
    assert_eq!(
        value, "\"plain-etag\"",
        "If-Match must round-trip a raw etag through quote_etag into RFC 7232 entity-tag shape",
    );
}

#[tokio::test]
async fn write_does_not_double_quote_already_quoted_if_match() {
    // Azure's `Get Blob Properties` returns quoted ETags; `parse_object_info`
    // strips quotes inbound (`strip_quotes`). A future caller that re-passes
    // the raw header value (still quoted) must not be double-quoted.
    use ovstorage_plugin::IfDestExists;

    let (endpoint, capture, _) = spawn_capture_server();
    let backend = build_backend_with_endpoint("acct", "bkt", &endpoint);

    let _ = backend
        .write(
            target("acct", "bkt", "x.txt"),
            b"hello".to_vec(),
            WriteOptions {
                if_dest: IfDestExists::MatchEtag("\"already-quoted\"".into()),
                ..Default::default()
            },
            None,
        )
        .await;

    let requests = capture.snapshot();
    let put = requests
        .iter()
        .find(|r| r.raw.starts_with("PUT "))
        .expect("expected a Put Blob PUT");
    let value = put
        .header_value("if-match")
        .expect("write must emit If-Match");
    assert_eq!(
        value, "\"already-quoted\"",
        "quote_etag must be a no-op on a pre-quoted value",
    );
}

// === Endpoint-override helper for capture-server-backed tests ===
//
// The Azure plugin normally builds URLs as
// `https://{account}.blob.{endpoint_suffix}/...` from the config. The
// `__test_only_with_endpoint_override` hook replaces that base with
// e.g. `http://127.0.0.1:NNNN` so requests route at a capture-style
// fake server over plain HTTP. The Shared-Key signing layer doesn't
// depend on the host, only on the account / container / path, so the
// signature still encodes correctly even though the wire socket lives
// on loopback.
