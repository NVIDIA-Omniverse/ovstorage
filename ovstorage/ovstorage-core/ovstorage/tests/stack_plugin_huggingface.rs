// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! End-to-end proof of the ABI-v2 **huggingface cdylib** through a native
//! Stack.
//!
//! Loads the staged `libovstorage_plugin_huggingface` via `load_layer_plugin`
//! (exercising its `ovstorage_layer_plugin!` manifest, thunks, and loader),
//! opens a `backend_kind = "huggingface"` connection through the Stack, and
//! drives the real data path against ONE local mock hub: token verify
//! (whoami), stat (paths-info), a non-LFS direct read, an LFS read whose
//! resolve 302 the plugin follows in-process to a separate CDN listener, and
//! teardown — and, under an `alias` root, the accepted-URL-spellings
//! contract the plugin stamps: a pasted Hub URL resolves through a derived
//! hidden rule and stops routing when the connection is removed. The same
//! mock hub serves a Storage Bucket, so a `repo_type = "bucket"` connection
//! proves the flat, unversioned surface across the C ABI: list-only
//! capabilities, Xet-hash identity, inferred directories, and the resolve
//! 302 followed in-process. On the tokened repository connection a `write`
//! becomes one `preupload` plus one NDJSON commit and reads back at the
//! commit it made; the same bytes written as a stream that ends within the
//! plugin's read-ahead send the same `preupload` and commit, and a stream
//! that outruns it is uploaded through hf-xet to the mock Xet store and
//! committed as one `lfsFile` line named by the SHA-256 of its bytes, with
//! no Git LFS batch. Under a `copy_rename_fallback` wrapper a `copy` of a
//! regular repository file, which the plugin declines with `Unsupported`
//! after two reads, is emulated by the wrapper as a read and a streamed
//! write on `write_stream`, while a `rename` whose commit the Hub refuses
//! returns that refusal and is not emulated. On a tokened bucket connection a `write` fetches a write
//! token, uploads through hf-xet to a mock Xet store the token names, posts
//! one `addFile` batch line, and reads back; a `write` whose body is a
//! stream lands the same way, pulled chunk by chunk across the C ABI, under
//! the hash a bytes write of the same content gets; the plugin's events
//! still reach the host's log pipeline afterwards, and hf-xet stages under a
//! directory the plugin owns and removes with the connection. A watch on a
//! tokened bucket root delivers a change the Hub's events stream reports,
//! ends when its token is cancelled, and the plugin then closes the stream.
//! Gated on
//! `OVSTORAGE_HUGGINGFACE_PLUGIN_SO_OVERRIDE` (hard error under
//! `OVSTORAGE_REQUIRE_TEST_PLUGINS`, else skip — matching
//! `mixed_layer_stack.rs`).

use std::collections::HashMap;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once, mpsc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::StreamExt as _;
use sha2::Digest as _;

use ovstorage::ext::LayerExt as _;
use ovstorage::{
    ACCEPTED_URL_SPELLINGS_METADATA_KEY, ALIAS_DERIVED_FROM_METADATA_KEY, AddressVisibility, Body,
    BodyStream, CancellationToken, Capabilities, ChangeEvent, ChangeKind, ConfigValue,
    ConnectionAuthState, ConnectionKey, ConnectionRequest, CopyOptions, CopyRequest, ErrorCode,
    EtagStrength, Extensions, LayerConnectionRequest, ListOptions, ListVersionsOptions,
    ListVersionsRequest, ObjectKind, ReadOptions, RenameOptions, RenameRequest, Request,
    SecretBundle, SecretBytes, SecretValue, Stack, StatOptions, Url, VersionListOrder,
    WatchDirectoryOptions, WatchDirectoryRequest, WriteOptions, WriteRequest, WriteStep,
};
use ovstorage_test_log::{CapturedEvent, ProcessLogs};

mod support;

const LFS_BODY: &[u8] = b"hello-v2-huggingface-lfs";
const PLAIN_BODY: &[u8] = b"hello-v2-huggingface";
const LFS_SHA256: &str = "b43f4c2ea569da1d66ca74e26ca8ea4430dfc29195e97144b2d0b4f3f6cafa1c";
/// The one file the mock Storage Bucket holds, at the bucket root so the
/// one-level listing shows it beside the collapsed `papers` prefix.
const BUCKET_FILE: &str = "report.txt";
const BUCKET_BODY: &[u8] = b"hello-v2-huggingface-bucket";
/// Sixty-four hex digits on purpose: the shape of a SHA-256, so the
/// assertions prove the bucket path publishes the Xet hash as an etag and
/// never decodes it into a checksum the way the repository LFS path does.
const BUCKET_XET_HASH: &str = "9c1f0e2d3b4a5968778695a4b3c2d1e0f1e2d3c4b5a69788796a5b4c3d2e1f00";
const BUCKET_UPLOADED_AT: &str = "2026-08-04T15:58:19.312Z";
/// The file the write commits, under a directory the repository does not
/// have, so the commit itself is what brings the ancestor into being.
const WRITTEN_PATH: &str = "notes/hello.txt";
const WRITTEN_BODY: &[u8] = b"hello-v2-huggingface-write";
/// `WRITTEN_BODY` as standard base64: the spelling a `file` commit line
/// carries the content in, and (the body being shorter than the sample
/// window) the whole `sample` preupload sends.
const WRITTEN_BODY_BASE64: &str = "aGVsbG8tdjItaHVnZ2luZ2ZhY2Utd3JpdGU=";
/// The git blob id of `WRITTEN_BODY` (`git hash-object`): the `oid` the Hub
/// reports for the committed regular file and the plugin publishes as its
/// etag.
const WRITTEN_BLOB_OID: &str = "e725bab32d0aec68a712514838fce5cf6bd33b10";
/// Forty hex digits: the commit the mock Hub answers a commit POST with.
const COMMIT_OID: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
/// Forty hex digits: the commit the mock Hub answers as the head of `main`,
/// which a copy and a rename read before they judge their two paths.
const HEAD_SHA: &str = "9f3b1c2d4e5f60718293a4b5c6d7e8f901234567";
/// `PLAIN_BODY` as standard base64: what the commit of an emulated copy of
/// `plain.txt` carries as its `file` line's content.
const PLAIN_BODY_BASE64: &str = "aGVsbG8tdjItaHVnZ2luZ2ZhY2U=";
/// The object the bucket write puts into the mock bucket, under a prefix
/// the bucket does not list, and its bytes: distinct from every other body
/// here, so the xorb hf-xet uploads is this write's.
const BUCKET_WRITTEN_PATH: &str = "uploads/fresh.bin";
const BUCKET_WRITTEN_BODY: &[u8] = b"hello-v2-huggingface-bucket-write";
/// The Xet identity the mock Hub's resolve names for the written path. The
/// mock cannot know the hash hf-xet computes, so the read-back pins the
/// bytes, and the write's own result pins the hash the batch posted.
const BUCKET_WRITTEN_XET_HASH: &str =
    "7a6b5c4d3e2f10018899aabbccddeeff00112233445566778899aabbccddeeff";
/// The object the streamed bucket write puts into the mock bucket, and the
/// chunks its body arrives in: bytes no other body here holds, so the xorb
/// hf-xet uploads for them is that write's.
const BUCKET_STREAMED_PATH: &str = "uploads/streamed.bin";
const BUCKET_STREAMED_CHUNKS: [&[u8]; 3] = [
    b"hello-v2-huggingface-bucket-stream:",
    b" the second chunk of three,",
    b" and the last one",
];
/// Where the same bytes are written once more in one piece, to compare the
/// hashes.
const BUCKET_STREAMED_COPY_PATH: &str = "uploads/streamed-in-one-piece.bin";
/// The CAS token the mock Hub's write token hands out, and so the bearer
/// every CAS request must carry.
const CAS_TOKEN: &str = "cas-synthetic-token";
/// The repository path a stream past the plugin's read-ahead is written to,
/// which the mock Hub's `preupload` classes `lfs`.
const REPO_STREAMED_PATH: &str = "weights/streamed.bin";
/// The chunks of that stream and their size: sixteen mebibytes in all, six
/// more than the read-ahead.
const REPO_STREAMED_CHUNKS: usize = 16;
const REPO_STREAMED_CHUNK: usize = 1024 * 1024;

/// One bucket file entry, spelled the way both paths-info and a tree page
/// answer it.
fn bucket_file_entry_json() -> String {
    format!(
        "{{\"type\": \"file\", \"path\": \"{BUCKET_FILE}\", \"size\": {}, \
         \"xetHash\": \"{BUCKET_XET_HASH}\", \"mtime\": \"2026-08-04T15:55:32.978Z\", \
         \"mtimeNanos\": 0, \"uploadedAt\": \"{BUCKET_UPLOADED_AT}\", \
         \"contentType\": \"text/plain\"}}",
        BUCKET_BODY.len()
    )
}

/// The written file as paths-info answers it at the commit that added it: a
/// regular blob, so `oid` is the git blob id and there is no `lfs` block.
fn written_entry_json() -> String {
    format!(
        "{{\"type\": \"file\", \"oid\": \"{WRITTEN_BLOB_OID}\", \"size\": {}, \
         \"path\": \"{WRITTEN_PATH}\"}}",
        WRITTEN_BODY.len()
    )
}

/// The date the mock Hub reports for the commit a write lands as, and the
/// same instant as seconds since the epoch.
const COMMIT_DATE: &str = "2026-11-13T00:30:32.000Z";
const COMMIT_DATE_UNIX_SECS: u64 = 1_794_529_832;

/// The written file as paths-info answers `expand: true` at the commit that
/// added it: the same entry plus that commit as its `lastCommit`.
fn written_entry_with_commit_facts_json() -> String {
    format!(
        "{{\"type\": \"file\", \"oid\": \"{WRITTEN_BLOB_OID}\", \"size\": {}, \
         \"path\": \"{WRITTEN_PATH}\", \"lastCommit\": {{\"id\": \"{COMMIT_OID}\", \
         \"title\": \"Upload {WRITTEN_PATH} with ovstorage\", \"date\": \"{COMMIT_DATE}\"}}}}",
        WRITTEN_BODY.len()
    )
}

/// A recorded request as its header block and its body.
fn split_request(raw: &str) -> (&str, &str) {
    raw.split_once("\r\n\r\n").unwrap_or((raw, ""))
}

/// The read set a repository root advertises, as the plugin spells it for
/// any connection: listing, real directories and the version walk.
fn repository_read_capabilities() -> Capabilities {
    let mut caps = Capabilities::empty();
    caps.supports_list = true;
    caps.supports_recursive_list = true;
    caps.has_real_directories = true;
    caps.supports_version_listing = true;
    caps.version_list_order = Some(VersionListOrder::Newest);
    caps
}

/// The read set plus the eleven bits a Hub commit backs, which only a
/// tokened repository connection on a branch advertises: the six of a write
/// and a delete, the streamed write, the copy, the rename, and the rename's
/// mechanism and atomicity bits. The copy's server-side mechanism bit stays
/// false.
fn repository_write_capabilities() -> Capabilities {
    let mut caps = repository_read_capabilities();
    caps.supports_write = true;
    caps.supports_write_stream = true;
    caps.supports_delete = true;
    caps.writes_are_atomic = true;
    caps.supports_no_overwrite_write = true;
    caps.supports_if_match_write = true;
    caps.supports_if_match_delete = true;
    caps.supports_copy = true;
    caps.supports_rename = true;
    caps.supports_server_side_rename = true;
    caps.supports_atomic_rename = true;
    caps
}

/// The list set plus the seven bits a bucket batch backs, which only a
/// tokened bucket connection advertises: the write, the streamed write, the
/// delete, write atomicity, the copy, its server-side mechanism and the
/// rename. No precondition bit joins them, and the rename's mechanism and
/// atomicity bits stay false. A tokened bucket connection also advertises
/// the watch set: `supports_watch_directory`, the created, modified and
/// deleted kinds, and a lag of thirty seconds.
fn bucket_write_capabilities() -> Capabilities {
    let mut caps = Capabilities::empty();
    caps.supports_list = true;
    caps.supports_recursive_list = true;
    caps.supports_write = true;
    caps.supports_write_stream = true;
    caps.supports_delete = true;
    caps.writes_are_atomic = true;
    caps.supports_copy = true;
    caps.supports_server_side_copy = true;
    caps.supports_rename = true;
    caps.supports_watch_directory = true;
    caps.watch_directory_kinds = ovstorage::ChangeKindSet {
        created: true,
        modified: true,
        deleted: true,
        metadata_changed: false,
    };
    caps.watch_directory_max_lag = Some(Duration::from_secs(30));
    caps
}

/// Read one HTTP request (headers + any Content-Length body) off `stream`.
fn read_request(stream: &mut TcpStream) -> Option<String> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 16384];
    let mut header_end = None;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(len) => {
                raw.extend_from_slice(&buf[..len]);
                if header_end.is_none() {
                    header_end = raw
                        .windows(4)
                        .position(|window| window == b"\r\n\r\n")
                        .map(|pos| pos + 4);
                }
                if let Some(end) = header_end {
                    let headers = String::from_utf8_lossy(&raw[..end]).to_lowercase();
                    let content_length = headers
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .and_then(|value| value.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if raw.len() >= end + content_length {
                        break;
                    }
                }
            }
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
            Err(_) => return None,
        }
    }
    (!raw.is_empty()).then(|| String::from_utf8_lossy(&raw).to_string())
}

fn bytes_response(body: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 200 OK\r\nConnection: close\r\nETag: \"hf-etag\"\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

/// A mock of the Xet store (CAS) a bucket write uploads to through hf-xet,
/// on its own origin: the dedup probe and the xorb grant answer `404`, the
/// direct xorb upload and the shard registration answer `200`, telemetry
/// is accepted so it would be captured rather than retried. Every body is
/// read in full before the answer, since hf-xet reads an early answer on
/// an unfinished upload as a connection error. Records every request's
/// head verbatim, so a test can check which bearer each one carried.
///
/// The plugin builds a connection's Xet session on its first upload, and
/// the event that says so names a staging directory and nothing of the
/// connection. Only a Hub that names a store mints the write token an
/// upload starts from, and [`spawn_mock_hub_with_cas`] takes the store as
/// a [`MockCas`], which only this function makes. So the store is where
/// the tests that can build a session take turns: the returned [`MockCas`]
/// holds [`XET_SESSION_TURN`] until it drops, and a "Xet session built"
/// event emitted while a test holds it comes from that test's connection.
async fn spawn_mock_cas() -> MockCas {
    let turn = XET_SESSION_TURN.lock().await;
    let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral cas");
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let cas_requests = requests.clone();
    std::thread::Builder::new()
        .name("ovs-test-mock-cas".into())
        .spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let Some(raw) = read_request(&mut stream) else {
                    continue;
                };
                let request_line = raw.lines().next().unwrap_or_default().to_string();
                cas_requests
                    .lock()
                    .expect("requests poisoned")
                    .push(split_request(&raw).0.to_string());
                let answer = |status: &str, content_type: &str, body: &str| -> Vec<u8> {
                    format!(
                        "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .into_bytes()
                };
                let response: Vec<u8> = if request_line.starts_with("GET /v1/chunks/") {
                    answer("404 Not Found", "application/json", r#"{"error":"no global dedup"}"#)
                } else if request_line.starts_with("POST /v1/xorb-grants/") {
                    answer("404 Not Found", "application/json", r#"{"error":"grants unavailable"}"#)
                } else if request_line.starts_with("POST /v1/xorbs/") {
                    answer("200 OK", "application/json", r#"{"was_inserted":true}"#)
                } else if request_line.starts_with("POST /v2/shards ") {
                    answer(
                        "200 OK",
                        "application/x-ndjson",
                        concat!(
                            "{\"type\":\"validating\",\"verified\":1,\"total\":1}\n",
                            "{\"type\":\"committing\",\"stage\":\"syncing\"}\n",
                            "{\"type\":\"result\"}\n"
                        ),
                    )
                } else if request_line.starts_with("POST /v1/shards ") {
                    answer("200 OK", "application/json", r#"{"result":1}"#)
                } else if request_line.starts_with("POST /v1/telemetry ") {
                    answer("200 OK", "application/json", "{}")
                } else if let Some(rest) = request_line.strip_prefix("GET /v1/reconstructions/") {
                    // The store holds every well-formed hash it is asked for
                    // and refuses a segment that is no hash, as the live
                    // store does.
                    let segment = rest.split(' ').next().unwrap_or_default();
                    if segment.len() == 64 && segment.bytes().all(|b| b.is_ascii_hexdigit()) {
                        answer("200 OK", "application/json", "{}")
                    } else {
                        answer("400 Bad Request", "application/json", r#"{"error":"bad hash"}"#)
                    }
                } else {
                    answer("404 Not Found", "application/json", r#"{"error":"unknown route"}"#)
                };
                let _ = stream.write_all(&response);
                let _ = stream.flush();
            }
        })
        .expect("spawn mock cas");
    MockCas {
        endpoint,
        requests,
        _turn: turn,
    }
}

/// Held by the one test of this binary whose connection may build a Xet
/// session, from [`spawn_mock_cas`] until its [`MockCas`] drops.
static XET_SESSION_TURN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The mock Xet store of [`spawn_mock_cas`]. Keep it bound for the whole
/// test: dropping it lets the next test build a Xet session.
struct MockCas {
    endpoint: String,
    /// Every request head, verbatim.
    requests: Arc<Mutex<Vec<String>>>,
    _turn: tokio::sync::MutexGuard<'static, ()>,
}

/// One mock hub serving whoami (verify), paths-info (stat), and resolve (a
/// plain file answering 200 and an LFS file answering 302 onto a SEPARATE
/// mock CDN listener — a distinct origin, which the plugin follows itself
/// without the bearer), the write side of the repository (the head of
/// `main`, `preupload` classifying the written path as a regular file,
/// `commit` answering a fixed commit id, paths-info at that commit and
/// resolve for the written path), plus the Storage Bucket `acme/demo`: bucket info,
/// bucket paths-info, the one-level tree page, and a resolve 302 onto the
/// same CDN listener with the Xet identity in its linked headers. Records
/// every request from both listeners verbatim — request line first, then
/// the headers — so a test can match on the line and inspect the headers.
fn spawn_mock_hub() -> (String, Arc<Mutex<Vec<String>>>) {
    spawn_mock_hub_with_cas(None)
}

/// [`spawn_mock_hub`] whose bucket also takes writes when `cas` is a
/// store: the Hub mints a write token for it, accepts one batch
/// operation, and resolves the written path onto the CDN listener. The
/// store is borrowed as a [`MockCas`] and not named by its endpoint, so a
/// Hub that lets a connection build a Xet session exists only while its
/// test holds the Xet turn.
fn spawn_mock_hub_with_cas(cas: Option<&MockCas>) -> (String, Arc<Mutex<Vec<String>>>) {
    spawn_mock_hub_answering(cas.map(|cas| cas.endpoint.clone()), None)
}

/// [`spawn_mock_hub`] whose repository answers every commit POST with
/// `refusal`, a complete HTTP response, in place of a landed commit.
fn spawn_mock_hub_refusing_commits(refusal: String) -> (String, Arc<Mutex<Vec<String>>>) {
    spawn_mock_hub_answering(None, Some(refusal.into_bytes()))
}

/// The mock Hub behind [`spawn_mock_hub`] and its variants: `cas_endpoint`
/// is the endpoint of the store [`spawn_mock_hub_with_cas`] is given, and
/// `commit_refusal` the answer to every repository commit POST when one
/// is given.
fn spawn_mock_hub_answering(
    cas_endpoint: Option<String>,
    commit_refusal: Option<Vec<u8>>,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let requests = Arc::new(Mutex::new(Vec::new()));

    // The CDN half: a foreign origin serving the LFS blob and the Xet object.
    let cdn_listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral cdn");
    let cdn_endpoint = format!("http://{}", cdn_listener.local_addr().unwrap());
    let cdn_requests = requests.clone();
    std::thread::Builder::new()
        .name("ovs-test-mock-cdn".into())
        .spawn(move || {
            for stream in cdn_listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let Some(raw) = read_request(&mut stream) else {
                    continue;
                };
                let request_line = raw.lines().next().unwrap_or_default().to_string();
                cdn_requests
                    .lock()
                    .expect("requests poisoned")
                    .push(raw.clone());
                let response: Vec<u8> = if request_line.starts_with("GET /cdn/blob") {
                    bytes_response(LFS_BODY)
                } else if request_line.starts_with("GET /cdn/xet-written") {
                    bytes_response(BUCKET_WRITTEN_BODY)
                } else if request_line.starts_with("GET /cdn/xet") {
                    bytes_response(BUCKET_BODY)
                } else {
                    b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                        .to_vec()
                };
                let _ = stream.write_all(&response);
                let _ = stream.flush();
            }
        })
        .expect("spawn mock cdn");

    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral");
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let requests_for_thread = requests.clone();
    std::thread::Builder::new()
        .name("ovs-test-mock-hub".into())
        .spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let Some(raw) = read_request(&mut stream) else {
                    continue;
                };
                let request_line = raw.lines().next().unwrap_or_default().to_string();
                requests_for_thread
                    .lock()
                    .expect("requests poisoned")
                    .push(raw.clone());
                let json = |body: &str| -> Vec<u8> {
                    format!(
                        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .into_bytes()
                };
                let response: Vec<u8> = if request_line.starts_with("GET /api/whoami-v2") {
                    json("{\"name\": \"tester\"}")
                } else if request_line.starts_with("POST /api/models/acme/demo/preupload/main ")
                    && raw.contains(REPO_STREAMED_PATH)
                {
                    // The classification a file longer than ten mebibytes
                    // gets: an LFS object the ignore rules do not exclude.
                    json(&format!(
                        "{{\"files\": [{{\"path\": \"{REPO_STREAMED_PATH}\", \
                         \"uploadMode\": \"lfs\", \"shouldIgnore\": false}}], \
                         \"commitOid\": \"{HEAD_SHA}\"}}"
                    ))
                } else if request_line.starts_with("POST /api/models/acme/demo/preupload/main ") {
                    // The classification a small text file gets: a regular
                    // blob the ignore rules do not exclude. No `oid`, so the
                    // path reads as new and the commit is sent.
                    json(&format!(
                        "{{\"files\": [{{\"path\": \"{WRITTEN_PATH}\", \
                         \"uploadMode\": \"regular\", \"shouldIgnore\": false}}]}}"
                    ))
                } else if request_line
                    .starts_with("GET /api/models/acme/demo/xet-write-token/main ")
                {
                    // The repository's write token, far from expiry, naming
                    // the mock CAS; without one a stream past the read-ahead
                    // has no store to upload to.
                    match &cas_endpoint {
                        Some(cas) => json(&format!(
                            "{{\"casUrl\": \"{cas}\", \"exp\": {}, \"accessToken\": \"{CAS_TOKEN}\"}}",
                            far_future_exp()
                        )),
                        None => {
                            b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                                .to_vec()
                        }
                    }
                } else if request_line.starts_with("GET /api/models/acme/demo/revision/main ") {
                    // The branch head a copy and a rename judge their paths
                    // at and name as `parentCommit`.
                    json(&format!("{{\"sha\": \"{HEAD_SHA}\"}}"))
                } else if request_line.starts_with("POST /api/models/acme/demo/commit/main ") {
                    match &commit_refusal {
                        Some(refusal) => refusal.clone(),
                        None => json(&format!(
                            "{{\"commitOid\": \"{COMMIT_OID}\", \
                             \"commitUrl\": \"https://hub.invalid/acme/demo/commit/{COMMIT_OID}\"}}"
                        )),
                    }
                } else if request_line
                    .starts_with(&format!("POST /api/models/acme/demo/paths-info/{COMMIT_OID} "))
                {
                    // The tree at the new commit holds the written file,
                    // and an expanded lookup names that commit as its last.
                    if !raw.contains(WRITTEN_PATH) {
                        json("[]")
                    } else if raw.contains("\"expand\":true") {
                        json(&format!("[{}]", written_entry_with_commit_facts_json()))
                    } else {
                        json(&format!("[{}]", written_entry_json()))
                    }
                } else if request_line.starts_with("POST /api/models/acme/demo/paths-info/") {
                    // Path-aware like the Hub: an entry for a path the repo
                    // has, an empty array (the plugin's `NotFound`) otherwise.
                    if raw.contains("weights/model.bin") {
                        json(&format!(
                            "[{{\"type\": \"file\", \"oid\": \"blob1\", \"size\": {}, \
                             \"path\": \"weights/model.bin\"}}]",
                            LFS_BODY.len()
                        ))
                    } else if raw.contains("plain.txt") {
                        json(&format!(
                            "[{{\"type\": \"file\", \"oid\": \"blob2\", \"size\": {}, \
                             \"path\": \"plain.txt\"}}]",
                            PLAIN_BODY.len()
                        ))
                    } else if raw.contains(WRITTEN_PATH) {
                        json(&format!("[{}]", written_entry_json()))
                    } else {
                        json("[]")
                    }
                } else if request_line.starts_with("GET /acme/demo/resolve/main/weights/model.bin")
                {
                    format!(
                        "HTTP/1.1 302 Found\r\nConnection: close\r\nLocation: {cdn_endpoint}/cdn/blob\r\nx-linked-etag: \"{LFS_SHA256}\"\r\nx-linked-size: {}\r\nContent-Length: 0\r\n\r\n",
                        LFS_BODY.len()
                    )
                    .into_bytes()
                } else if request_line.starts_with("GET /acme/demo/resolve/main/plain.txt") {
                    bytes_response(PLAIN_BODY)
                } else if request_line
                    .starts_with(&format!("GET /acme/demo/resolve/main/{WRITTEN_PATH} "))
                {
                    bytes_response(WRITTEN_BODY)
                } else if request_line.starts_with("GET /api/buckets/acme/demo HTTP/") {
                    json(&format!(
                        "{{\"id\": \"acme/demo\", \"private\": false, \
                         \"createdAt\": \"2026-08-04T15:55:32.978Z\", \
                         \"updatedAt\": \"{BUCKET_UPLOADED_AT}\", \"size\": {}, \
                         \"totalFiles\": 1, \"repoType\": \"bucket\"}}",
                        BUCKET_BODY.len()
                    ))
                } else if request_line.starts_with("POST /api/buckets/acme/demo/paths-info ") {
                    // Files only, like the Hub: a directory prefix and a
                    // missing path are both simply absent from the answer.
                    if raw.contains(BUCKET_FILE) {
                        json(&format!("[{}]", bucket_file_entry_json()))
                    } else {
                        json("[]")
                    }
                } else if request_line
                    .starts_with("GET /api/buckets/acme/demo/tree?recursive=false&sort=path ")
                {
                    // The one-level page: a collapsed key prefix (no size, no
                    // hash, dated by its latest upload) beside the file.
                    json(&format!(
                        "[{{\"type\": \"directory\", \"path\": \"papers\", \
                         \"uploadedAt\": \"{BUCKET_UPLOADED_AT}\"}}, {}]",
                        bucket_file_entry_json()
                    ))
                } else if request_line.starts_with("GET /api/buckets/acme/demo/tree") {
                    // Any other walk (the recursive one-entry prefix probe)
                    // finds nothing: the mock holds no nested object.
                    json("[]")
                } else if request_line
                    .starts_with(&format!("GET /buckets/acme/demo/resolve/{BUCKET_FILE} "))
                {
                    format!(
                        "HTTP/1.1 302 Found\r\nConnection: close\r\nLocation: {cdn_endpoint}/cdn/xet\r\nx-linked-etag: \"{BUCKET_XET_HASH}\"\r\nx-linked-size: {}\r\nx-xet-hash: {BUCKET_XET_HASH}\r\nContent-Length: 0\r\n\r\n",
                        BUCKET_BODY.len()
                    )
                    .into_bytes()
                } else if request_line.starts_with("GET /api/buckets/acme/demo/xet-write-token ") {
                    // A write token far from expiry, naming the mock CAS;
                    // without one the bucket takes no writes.
                    match &cas_endpoint {
                        Some(cas) => json(&format!(
                            "{{\"casUrl\": \"{cas}\", \"exp\": {}, \"accessToken\": \"{CAS_TOKEN}\"}}",
                            far_future_exp()
                        )),
                        None => {
                            b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                                .to_vec()
                        }
                    }
                } else if request_line.starts_with("POST /api/buckets/acme/demo/batch ") {
                    json("{\"success\": true, \"processed\": 1, \"succeeded\": 1, \"failed\": []}")
                } else if request_line.starts_with(&format!(
                    "GET /buckets/acme/demo/resolve/{BUCKET_WRITTEN_PATH} "
                )) {
                    format!(
                        "HTTP/1.1 302 Found\r\nConnection: close\r\nLocation: {cdn_endpoint}/cdn/xet-written\r\nx-linked-etag: \"{BUCKET_WRITTEN_XET_HASH}\"\r\nx-linked-size: {}\r\nx-xet-hash: {BUCKET_WRITTEN_XET_HASH}\r\nContent-Length: 0\r\n\r\n",
                        BUCKET_WRITTEN_BODY.len()
                    )
                    .into_bytes()
                } else {
                    b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                        .to_vec()
                };
                let _ = stream.write_all(&response);
                let _ = stream.flush();
            }
        })
        .expect("spawn mock hub");
    std::thread::sleep(Duration::from_millis(50));
    (endpoint, requests)
}

fn token_bundle() -> SecretBundle {
    let mut bundle = SecretBundle::default();
    bundle.fields.insert(
        "token".into(),
        SecretValue::Bytes(SecretBytes(b"hf_synthetic".to_vec())),
    );
    bundle
}

fn hf_connection_request(endpoint: &str, credentials: SecretBundle) -> ConnectionRequest {
    hf_connection_request_for("acme/demo", endpoint, credentials)
}

fn hf_connection_request_for(
    repo_id: &str,
    endpoint: &str,
    credentials: SecretBundle,
) -> ConnectionRequest {
    ConnectionRequest {
        backend_kind: "huggingface".into(),
        config: HashMap::from([
            ("repo_id".into(), ConfigValue::String(repo_id.into())),
            ("endpoint".into(), ConfigValue::String(endpoint.into())),
        ]),
        credentials,
        persist: false,
        display_name: Some("mock-hub".into()),
    }
}

/// An anonymous connection to the Storage Bucket `acme/demo` on `endpoint`.
fn hf_bucket_connection_request(endpoint: &str) -> ConnectionRequest {
    let mut request = hf_connection_request(endpoint, SecretBundle::default());
    request
        .config
        .insert("repo_type".into(), ConfigValue::String("bucket".into()));
    request
}

/// A tokened connection to the Storage Bucket `acme/demo` on `endpoint`.
fn hf_tokened_bucket_connection_request(endpoint: &str) -> ConnectionRequest {
    let mut request = hf_bucket_connection_request(endpoint);
    request.credentials = token_bundle();
    request
}

/// An `exp` ten years out, so neither the plugin's token cache nor hf-xet's
/// own refresher renews the write token within a test.
fn far_future_exp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is past the epoch")
        .as_secs()
        + 10 * 365 * 24 * 3600
}

// === Host tracing and the plugin's disk footprint ===

static HOST_LOG_BRIDGE: Once = Once::new();

/// Install the `log` bridge the host log callback feeds, once for this
/// binary, the way `init_tracing` does: a plugin's events then arrive as
/// tracing events carrying the plugin's own target in `log.target`, and
/// `ovstorage-test-log`'s process-wide subscriber, published before `main`,
/// records them for a [`ProcessLogs`] capture.
fn install_host_log_bridge() {
    HOST_LOG_BRIDGE.call_once(|| {
        tracing_log::LogTracer::init().expect("no other logger in this test binary");
        log::set_max_level(log::LevelFilter::Trace);
    });
}

/// The first of `events` whose message contains `fragment`.
fn host_event_with<'a>(events: &'a [CapturedEvent], fragment: &str) -> Option<&'a CapturedEvent> {
    events.iter().find(|event| {
        event
            .message()
            .is_some_and(|message| message.contains(fragment))
    })
}

/// Where hf-xet keeps its cache when nobody tells it otherwise, resolved as
/// it resolves it: `HF_XET_CACHE`, else `HF_HOME/xet`, else
/// `XDG_CACHE_HOME/huggingface/xet`, else `~/.cache/huggingface/xet`.
fn hf_xet_cache_root() -> PathBuf {
    if let Some(dir) = std::env::var_os("HF_XET_CACHE") {
        return PathBuf::from(dir);
    }
    if let Some(home) = std::env::var_os("HF_HOME") {
        return PathBuf::from(home).join("xet");
    }
    if let Some(cache) = std::env::var_os("XDG_CACHE_HOME") {
        return PathBuf::from(cache).join("huggingface").join("xet");
    }
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
        .join(".cache")
        .join("huggingface")
        .join("xet")
}

/// The sorted entry names of `dir`, or `None` when it does not exist.
fn directory_snapshot(dir: &Path) -> Option<Vec<String>> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut names: Vec<String> = entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort_unstable();
    Some(names)
}

fn staged_hf_cdylib() -> Option<std::path::PathBuf> {
    match std::env::var_os("OVSTORAGE_HUGGINGFACE_PLUGIN_SO_OVERRIDE") {
        Some(path) => Some(std::path::PathBuf::from(path)),
        None => {
            assert!(
                std::env::var("OVSTORAGE_REQUIRE_TEST_PLUGINS").as_deref() != Ok("1"),
                "OVSTORAGE_HUGGINGFACE_PLUGIN_SO_OVERRIDE unset but OVSTORAGE_REQUIRE_TEST_PLUGINS \
                 demands the staged huggingface cdylib"
            );
            eprintln!("skipping: OVSTORAGE_HUGGINGFACE_PLUGIN_SO_OVERRIDE unset");
            None
        }
    }
}

/// A linear Stack over the staged huggingface cdylib with `wrappers` above
/// it, every wrapper served by the staged core / http sibling cdylibs.
async fn hf_stack(so: &std::path::Path, wrappers: &[&str]) -> Arc<Stack> {
    let core = support::sibling_plugin(so, "ovstorage_plugin_core");
    let http = support::sibling_plugin(so, "ovstorage_plugin_http");
    let factories = support::load_plugins(&[so, &core, &http]);
    ovstorage::host::build_stack(
        &support::linear_stack_config("huggingface", wrappers),
        factories,
    )
    .await
    .expect("build huggingface Stack")
}

/// The full tokened round trip: load cdylib → bridge add_connection (whoami
/// verify observed on the wire) → paths-info stat → LFS read whose resolve
/// 302 the plugin follows to the CDN listener → teardown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stack_loads_real_huggingface_cdylib_and_round_trips() {
    let Some(so) = staged_hf_cdylib() else {
        return;
    };
    ovstorage::init_auth_substrate(None).expect("init auth substrate");
    let (endpoint, requests) = spawn_mock_hub();
    let object = Url::parse("hf://models/acme/demo/weights/model.bin").unwrap();

    let stack = hf_stack(&so, &["redirect_follower", "retry"]).await;

    let connection = ovstorage::Layer::add_connection(
        &*stack,
        Request::new(LayerConnectionRequest {
            target: "huggingface".into(),
            connection: hf_connection_request(&endpoint, token_bundle()),
        }),
        None,
    )
    .await
    .expect("open a huggingface connection to the loaded v2 cdylib through the Stack");
    assert_eq!(connection.backend_kind, "huggingface");
    assert!(
        matches!(
            connection.auth_state,
            ConnectionAuthState::Authenticated { .. }
        ),
        "the token verifies against the mock whoami, got {:?}",
        connection.auth_state
    );
    assert!(
        connection
            .current_addresses
            .iter()
            .any(|a| a.as_str() == "hf://models/acme/demo/"),
        "connection contributes the config-derived root"
    );
    assert!(
        requests
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.starts_with("GET /api/whoami-v2")),
        "the verify drove a whoami check against the mock hub"
    );

    // stat = paths-info POST through the composed Stack.
    let stat = stack
        .stat(object.clone(), StatOptions::default(), None)
        .await
        .expect("stat through the loaded huggingface cdylib");
    assert_eq!(stat.size, Some(LFS_BODY.len() as u64));

    // read = the plugin follows the resolve 302 to the off-origin CDN itself
    // and streams the bytes, reporting the canonical linked LFS identity.
    let (bytes, info) = stack
        .read_bytes(object.clone(), ReadOptions::default(), None)
        .await
        .expect("redirect-followed read through the loaded huggingface cdylib");
    assert_eq!(bytes, LFS_BODY);
    assert_eq!(
        info.etag.as_deref(),
        Some(LFS_SHA256),
        "the followed LFS read reports the canonical sha256, not the CDN tag"
    );
    {
        let seen = requests.lock().unwrap();
        let resolve = seen
            .iter()
            .find(|request| request.starts_with("GET /acme/demo/resolve/main/weights/model.bin"))
            .unwrap_or_else(|| panic!("the read must resolve on the Hub: {seen:?}"));
        assert!(
            resolve
                .to_ascii_lowercase()
                .contains("\nauthorization: bearer hf_synthetic"),
            "the Hub resolve hop carries the connection's bearer: {resolve}"
        );
        let cdn = seen
            .iter()
            .find(|request| request.starts_with("GET /cdn/blob"))
            .unwrap_or_else(|| panic!("the followed read must reach the CDN path: {seen:?}"));
        assert!(
            !cdn.to_ascii_lowercase().contains("\nauthorization:"),
            "the off-origin CDN hop carries no Authorization: {cdn}"
        );
    }

    // Teardown: the root stops routing.
    ovstorage::Layer::remove_connection(
        &*stack,
        Request::new(ConnectionKey {
            target: "huggingface".into(),
            id: connection.id,
        }),
        None,
    )
    .await
    .expect("remove huggingface connection");
    let err = stack
        .read_bytes(object, ReadOptions::default(), None)
        .await
        .expect_err("root not routable after removal");
    assert!(
        matches!(err.code(), ErrorCode::NoRoute | ErrorCode::NotConfigured),
        "expected NoRoute/NotConfigured, got {:?}",
        err.code()
    );
}

/// Anonymous connection through the Stack: a non-LFS file resolves 200 and
/// streams directly — no redirect, no credential anywhere on the wire.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stack_anonymous_huggingface_connection_reads_direct() {
    let Some(so) = staged_hf_cdylib() else {
        return;
    };
    ovstorage::init_auth_substrate(None).expect("init auth substrate");
    let (endpoint, requests) = spawn_mock_hub();
    let object = Url::parse("hf://models/acme/demo/plain.txt").unwrap();

    let stack = hf_stack(&so, &["redirect_follower", "retry"]).await;

    let connection = ovstorage::Layer::add_connection(
        &*stack,
        Request::new(LayerConnectionRequest {
            target: "huggingface".into(),
            connection: hf_connection_request(&endpoint, SecretBundle::default()),
        }),
        None,
    )
    .await
    .expect("anonymous huggingface connection through the Stack");
    assert!(matches!(
        connection.auth_state,
        ConnectionAuthState::Anonymous
    ));

    // The anonymous root keeps the read set: without a token no write bit
    // crosses the ABI, branch or not.
    let root_info = ovstorage::Layer::root_info_for(
        &*stack,
        &Url::parse("hf://models/acme/demo/").unwrap(),
        &Extensions::new(),
        None,
    )
    .await
    .expect("root_info_for the anonymous repository root");
    assert_eq!(
        root_info.capabilities,
        repository_read_capabilities(),
        "an anonymous repository root advertises exactly the read set"
    );
    assert!(!root_info.capabilities.supports_write);
    assert!(!root_info.capabilities.supports_delete);

    let (bytes, _) = stack
        .read_bytes(object, ReadOptions::default(), None)
        .await
        .expect("anonymous direct read");
    assert_eq!(bytes, PLAIN_BODY);
    let seen = requests.lock().unwrap();
    assert!(
        seen.iter()
            .any(|line| line.starts_with("GET /acme/demo/resolve/main/plain.txt")),
        "the anonymous read reached the resolve endpoint: {seen:?}"
    );
    assert!(
        !seen
            .iter()
            .any(|line| line.starts_with("GET /api/whoami-v2")),
        "an anonymous add spends no verify"
    );
}

/// The tokened write path through the real host: `Layer::write` with
/// `Body::Bytes` crosses the C ABI into the loaded cdylib, which asks
/// `preupload` to classify the file, publishes one NDJSON commit carrying the
/// bytes as base64, and reads the committed entry back at the commit it made.
/// The `WriteResult` names that commit as its version, the root the write
/// went through advertises the write bits, and a read of the path then
/// streams the bytes back. The same bytes written as a `Body::Stream` of
/// two chunks are read ahead by the plugin on its own runtime, across the C
/// ABI, and end within the read-ahead: they send one more `preupload` and
/// one more commit, each as the bytes write spelled it, and ask for no Xet
/// write token.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stack_writes_then_reads_a_repository_file_through_the_loaded_cdylib() {
    let Some(so) = staged_hf_cdylib() else {
        return;
    };
    ovstorage::init_auth_substrate(None).expect("init auth substrate");
    let (endpoint, requests) = spawn_mock_hub();
    let root = Url::parse("hf://models/acme/demo/").unwrap();
    let object = Url::parse(&format!("hf://models/acme/demo/{WRITTEN_PATH}")).unwrap();

    let stack = hf_stack(&so, &["redirect_follower", "retry"]).await;

    let connection = ovstorage::Layer::add_connection(
        &*stack,
        Request::new(LayerConnectionRequest {
            target: "huggingface".into(),
            connection: hf_connection_request(&endpoint, token_bundle()),
        }),
        None,
    )
    .await
    .expect("tokened huggingface connection through the Stack");
    assert!(matches!(
        connection.auth_state,
        ConnectionAuthState::Authenticated { .. }
    ));

    // The root's bits cross the ABI as the plugin set them: a tokened
    // repository on a branch advertises the read set plus the commit-backed
    // write bits.
    let root_info = ovstorage::Layer::root_info_for(&*stack, &root, &Extensions::new(), None)
        .await
        .expect("root_info_for the tokened repository root");
    assert_eq!(
        root_info.capabilities,
        repository_write_capabilities(),
        "a tokened repository root advertises the read set plus the commit-backed write bits"
    );

    // write = preupload, then one NDJSON commit, then paths-info at the new
    // commit; the result is the entry as that commit left it.
    let written = ovstorage::Layer::write(
        &*stack,
        Request::new(WriteRequest {
            address: object.clone(),
            body: Body::Bytes(WRITTEN_BODY.to_vec()),
            options: WriteOptions::default(),
        }),
        None,
    )
    .await
    .expect("write through the loaded huggingface cdylib");
    assert_eq!(written.info.address, object);
    assert_eq!(written.info.kind, ObjectKind::File);
    assert_eq!(
        written.info.version.as_deref(),
        Some(COMMIT_OID),
        "the write's version is the commit the Hub answered with"
    );
    assert_eq!(written.info.versioned_address, None);
    assert_eq!(written.info.etag.as_deref(), Some(WRITTEN_BLOB_OID));
    assert_eq!(written.info.etag_strength, EtagStrength::Strong);
    assert_eq!(written.info.size, Some(WRITTEN_BODY.len() as u64));
    assert_eq!(
        written.info.mtime,
        Some(UNIX_EPOCH + Duration::from_secs(COMMIT_DATE_UNIX_SECS)),
        "the write's mtime is the date of the commit it made"
    );
    {
        let seen = requests.lock().unwrap();
        let position = |prefix: &str| {
            seen.iter()
                .position(|request| request.starts_with(prefix))
                .unwrap_or_else(|| panic!("no request starts with {prefix}: {seen:?}"))
        };
        let preupload_at = position("POST /api/models/acme/demo/preupload/main ");
        let commit_at = position("POST /api/models/acme/demo/commit/main ");
        let paths_info_at = position(&format!(
            "POST /api/models/acme/demo/paths-info/{COMMIT_OID} "
        ));
        assert!(
            preupload_at < commit_at && commit_at < paths_info_at,
            "preupload classifies, the commit publishes, paths-info reads the result: {seen:?}"
        );
        assert!(
            !seen
                .iter()
                .any(|request| request.starts_with("GET /api/models/acme/demo/revision/")),
            "an overwrite names no parentCommit, so it reads no branch head: {seen:?}"
        );

        let (headers, body) = split_request(&seen[preupload_at]);
        let headers = headers.to_ascii_lowercase();
        assert!(
            headers.contains("\nauthorization: bearer hf_synthetic"),
            "the preupload carries the connection's bearer: {headers}"
        );
        assert!(
            headers.contains("\ncontent-type: application/json"),
            "the preupload body is JSON: {headers}"
        );
        let preupload: serde_json::Value =
            serde_json::from_str(body).expect("the preupload body parses as JSON");
        assert_eq!(
            preupload,
            serde_json::json!({ "files": [{
                "path": WRITTEN_PATH,
                "size": WRITTEN_BODY.len(),
                "sample": WRITTEN_BODY_BASE64,
            }] }),
            "preupload names the path, the full size and the leading bytes"
        );

        let (headers, body) = split_request(&seen[commit_at]);
        let headers = headers.to_ascii_lowercase();
        assert!(
            headers.contains("\nauthorization: bearer hf_synthetic"),
            "the commit carries the connection's bearer: {headers}"
        );
        assert!(
            headers.contains("\ncontent-type: application/x-ndjson"),
            "the commit body is NDJSON: {headers}"
        );
        assert!(
            body.ends_with('\n'),
            "every NDJSON line is newline-terminated: {body:?}"
        );
        let lines: Vec<serde_json::Value> = body
            .lines()
            .map(|line| serde_json::from_str(line).expect("each commit line is one JSON document"))
            .collect();
        assert_eq!(
            lines,
            vec![
                serde_json::json!({ "key": "header", "value": {
                    "summary": format!("Upload {WRITTEN_PATH} with ovstorage"),
                } }),
                serde_json::json!({ "key": "file", "value": {
                    "path": WRITTEN_PATH,
                    "content": WRITTEN_BODY_BASE64,
                    "encoding": "base64",
                } }),
            ],
            "the commit crossed the ABI as a header line and one base64 file line"
        );

        let (_, body) = split_request(&seen[paths_info_at]);
        let paths_info: serde_json::Value =
            serde_json::from_str(body).expect("the paths-info body parses as JSON");
        assert_eq!(
            paths_info["paths"],
            serde_json::json!([WRITTEN_PATH]),
            "the result is read back at the commit for the written path alone"
        );
        assert_eq!(
            paths_info["expand"],
            serde_json::json!(true),
            "the read-back asks for the entry's commit facts"
        );
    }

    // write with a streamed body that ends within the read-ahead = the
    // same wire: the plugin pulls the two chunks across the ABI, holds the
    // bytes, and writes them as it wrote the buffer above.
    let (first, second) = WRITTEN_BODY.split_at(7);
    let streamed = ovstorage::Layer::write(
        &*stack,
        Request::new(WriteRequest {
            address: object.clone(),
            body: Body::Stream(BodyStream::from_iter(
                [first.to_vec(), second.to_vec()].into_iter().map(Ok),
            )),
            options: WriteOptions::default(),
        }),
        None,
    )
    .await
    .expect("streamed write through the loaded huggingface cdylib");
    assert_eq!(
        streamed.info, written.info,
        "a stream that ends within the read-ahead reports what the bytes write reported"
    );
    {
        let seen = requests.lock().unwrap();
        let bodies_of = |prefix: &str| -> Vec<String> {
            seen.iter()
                .filter(|request| request.starts_with(prefix))
                .map(|request| split_request(request).1.to_string())
                .collect()
        };
        let preuploads = bodies_of("POST /api/models/acme/demo/preupload/main ");
        assert_eq!(preuploads.len(), 2, "one more preupload: {seen:?}");
        assert_eq!(
            preuploads[1], preuploads[0],
            "the stream is classified by its real size and leading bytes"
        );
        let commits = bodies_of("POST /api/models/acme/demo/commit/main ");
        assert_eq!(commits.len(), 2, "one more commit: {seen:?}");
        assert_eq!(
            commits[1], commits[0],
            "the stream's commit carries the same base64 file line"
        );
        assert!(
            commits[1].contains(WRITTEN_BODY_BASE64),
            "the stream's bytes travel inline: {}",
            commits[1]
        );
        assert!(
            !seen
                .iter()
                .any(|request| request.contains("xet-write-token")),
            "a stream that ends within the read-ahead asks for no write token: {seen:?}"
        );
    }

    // read = the committed path streams back from the branch.
    let (bytes, _) = stack
        .read_bytes(object, ReadOptions::default(), None)
        .await
        .expect("read the written file back through the loaded huggingface cdylib");
    assert_eq!(bytes, WRITTEN_BODY);
    assert!(
        requests
            .lock()
            .unwrap()
            .iter()
            .any(|request| request
                .starts_with(&format!("GET /acme/demo/resolve/main/{WRITTEN_PATH} "))),
        "the read resolved the written path on the branch"
    );
}

/// Chunk `index` of the stream [`REPO_STREAMED_PATH`] is written from:
/// bytes no other chunk repeats.
fn repo_streamed_chunk(index: usize) -> Vec<u8> {
    let mut state: u64 = (0x9E37_79B9_7F4A_7C15 ^ ((index as u64 + 1) << 32)) | 1;
    let mut chunk = Vec::with_capacity(REPO_STREAMED_CHUNK + 8);
    while chunk.len() < REPO_STREAMED_CHUNK {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        chunk.extend_from_slice(&state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
    }
    chunk.truncate(REPO_STREAMED_CHUNK);
    chunk
}

/// A stream past the plugin's read-ahead through the real host:
/// `Layer::write_stream` with sixteen one-mebibyte chunks crosses the C ABI
/// into the loaded cdylib, which reads eleven of them ahead, classifies the
/// path, reads its destination at the branch head, fetches the repository's
/// Xet write token with the Hub bearer, uploads the stream through hf-xet
/// to the mock Xet store the token names as it pulls the rest, and
/// publishes one commit of one `lfsFile` line. The line and the result name
/// the SHA-256 this test computes over the bytes it streamed, with the
/// size uploaded. No request reaches the Git LFS batch endpoint, the store
/// sees the CAS token and never the Hub bearer, and the root the write went
/// through advertises `supports_write_stream`.
///
/// The mock Xet store of this file answers `404` on the xorb grant route
/// and takes each xorb in one request: hf-xet's direct route. The route the
/// Hub's store was observed to serve, a grant and an upload to the URL it
/// names, is covered in the plugin's own tests.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stack_streams_a_large_repository_file_through_the_loaded_cdylib() {
    let Some(so) = staged_hf_cdylib() else {
        return;
    };
    ovstorage::init_auth_substrate(None).expect("init auth substrate");
    let cas = spawn_mock_cas().await;
    let cas_requests = cas.requests.clone();
    let (endpoint, requests) = spawn_mock_hub_with_cas(Some(&cas));
    let root = Url::parse("hf://models/acme/demo/").unwrap();
    let object = Url::parse(&format!("hf://models/acme/demo/{REPO_STREAMED_PATH}")).unwrap();

    let stack = hf_stack(&so, &["redirect_follower", "retry"]).await;
    let connection = ovstorage::Layer::add_connection(
        &*stack,
        Request::new(LayerConnectionRequest {
            target: "huggingface".into(),
            connection: hf_connection_request(&endpoint, token_bundle()),
        }),
        None,
    )
    .await
    .expect("tokened huggingface connection through the Stack");
    assert!(matches!(
        connection.auth_state,
        ConnectionAuthState::Authenticated { .. }
    ));
    let root_info = ovstorage::Layer::root_info_for(&*stack, &root, &Extensions::new(), None)
        .await
        .expect("root_info_for the tokened repository root");
    assert!(
        root_info.capabilities.supports_write_stream,
        "a tokened repository root on a branch advertises streamed writes"
    );

    let mut digest = sha2::Sha256::new();
    for index in 0..REPO_STREAMED_CHUNKS {
        digest.update(repo_streamed_chunk(index));
    }
    let sha256: String = digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let total = (REPO_STREAMED_CHUNKS * REPO_STREAMED_CHUNK) as u64;

    let written = ovstorage::Layer::write_stream(
        &*stack,
        Request::new(WriteRequest {
            address: object.clone(),
            body: Body::Stream(BodyStream::from_iter(
                (0..REPO_STREAMED_CHUNKS).map(|index| Ok(repo_streamed_chunk(index))),
            )),
            options: WriteOptions::default(),
        }),
        None,
    )
    .await
    .expect("streamed write past the read-ahead through the loaded huggingface cdylib");
    assert_eq!(written.info.address, object);
    assert_eq!(written.info.kind, ObjectKind::File);
    assert_eq!(written.info.size, Some(16_777_216));
    assert_eq!(total, 16_777_216);
    assert_eq!(
        written.info.etag.as_deref(),
        Some(sha256.as_str()),
        "the etag is the SHA-256 of the bytes the stream yielded"
    );
    assert_eq!(written.info.etag_strength, EtagStrength::Strong);
    assert_eq!(written.info.version.as_deref(), Some(COMMIT_OID));

    {
        let seen = requests.lock().unwrap();
        let preupload_at = request_position(&seen, "POST /api/models/acme/demo/preupload/main ");
        let head_at = request_position(&seen, "GET /api/models/acme/demo/revision/main ");
        let lookup_at = request_position(
            &seen,
            &format!("POST /api/models/acme/demo/paths-info/{HEAD_SHA} "),
        );
        let token_at = request_position(&seen, "GET /api/models/acme/demo/xet-write-token/main ");
        let commit_at = request_position(&seen, "POST /api/models/acme/demo/commit/main ");
        assert!(
            preupload_at < head_at
                && head_at < lookup_at
                && lookup_at < token_at
                && token_at < commit_at,
            "classification, the destination at the head, the token, then the commit: {seen:?}"
        );
        let (headers, _) = split_request(&seen[token_at]);
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("\nauthorization: bearer hf_synthetic"),
            "the token fetch carries the Hub bearer: {headers}"
        );
        let (_, body) = split_request(&seen[preupload_at]);
        let preupload: serde_json::Value =
            serde_json::from_str(body).expect("the preupload body parses as JSON");
        assert_eq!(preupload["files"][0]["path"], REPO_STREAMED_PATH);
        assert!(
            preupload["files"][0]["size"]
                .as_u64()
                .is_some_and(|size| size > 10 * 1024 * 1024),
            "a stream past the read-ahead announces a size the Hub classes as lfs: {preupload}"
        );

        let commits = commit_requests(&seen);
        assert_eq!(commits.len(), 1, "one commit for the stream: {seen:?}");
        let (_, body) = split_request(commits[0]);
        let lines: Vec<serde_json::Value> = body
            .lines()
            .map(|line| serde_json::from_str(line).expect("each commit line is one JSON document"))
            .collect();
        assert_eq!(
            lines,
            vec![
                serde_json::json!({ "key": "header", "value": {
                    "summary": format!("Upload {REPO_STREAMED_PATH} with ovstorage"),
                } }),
                serde_json::json!({ "key": "lfsFile", "value": {
                    "path": REPO_STREAMED_PATH,
                    "algo": "sha256",
                    "oid": sha256,
                    "size": total,
                } }),
            ],
            "one lfsFile line naming the uploaded object, and no bytes"
        );
        assert!(
            !seen
                .iter()
                .any(|request| request.contains("/acme/demo.git/info/lfs/objects/batch")),
            "a streamed write sends no Git LFS batch: {seen:?}"
        );
    }
    {
        let cas = cas_requests.lock().unwrap();
        assert!(
            cas.iter()
                .any(|request| request.starts_with("POST /v1/xorbs/default/")),
            "the stream is uploaded as a xorb on the direct route: {cas:?}"
        );
        assert!(
            cas.iter()
                .any(|request| request.starts_with("POST /v2/shards ")),
            "the Xet commit registers a shard: {cas:?}"
        );
        for request in cas.iter() {
            let lower = request.to_ascii_lowercase();
            assert!(
                lower.contains(&format!("\nauthorization: bearer {CAS_TOKEN}")),
                "a CAS request carries the CAS token: {request}"
            );
            assert!(
                !lower.contains("hf_synthetic"),
                "the Hub bearer never reaches the CAS: {request}"
            );
        }
    }
}

/// A tokened repository connection on `endpoint` through a Stack that
/// carries `copy_rename_fallback` above the loaded cdylib, the wrapper's
/// layer named `wrapper`. The wrapper's events carry that name, so a test
/// that passes a name no other test uses can tell its own events in the
/// process-wide capture.
async fn tokened_repository_under_the_fallback_wrapper(
    so: &std::path::Path,
    endpoint: &str,
    wrapper: &str,
) -> Arc<Stack> {
    let core = support::sibling_plugin(so, "ovstorage_plugin_core");
    let http = support::sibling_plugin(so, "ovstorage_plugin_http");
    let factories = support::load_plugins(&[so, &core, &http]);
    let mut config = support::linear_stack_config(
        "huggingface",
        &["copy_rename_fallback", "redirect_follower", "retry"],
    );
    let table = config
        .layers
        .remove("copy_rename_fallback")
        .expect("the linear config names each wrapper by its kind");
    config.layers.insert(wrapper.to_string(), table);
    config.root = Some(wrapper.to_string());
    let stack = ovstorage::host::build_stack(&config, factories)
        .await
        .expect("build huggingface Stack under the named fallback wrapper");
    let connection = ovstorage::Layer::add_connection(
        &*stack,
        Request::new(LayerConnectionRequest {
            target: "huggingface".into(),
            connection: hf_connection_request(endpoint, token_bundle()),
        }),
        None,
    )
    .await
    .expect("tokened huggingface connection through the Stack");
    assert!(matches!(
        connection.auth_state,
        ConnectionAuthState::Authenticated { .. }
    ));
    stack
}

/// The events in which the fallback wrapper layer named `wrapper` says it
/// emulated `op` through the host. The capture is the whole process's and
/// every test of this binary that runs beside the caller emits into it, so
/// the events are selected by the layer that emitted them. The wrapper
/// lives in a cdylib, so its event crosses the host log callback as one
/// line with the fields written after the message.
fn emulation_events<'a>(
    events: &'a [CapturedEvent],
    wrapper: &str,
    op: &str,
) -> Vec<&'a CapturedEvent> {
    let layer = format!(" layer={wrapper} ");
    let named = format!(" op=\"{op}\" ");
    events
        .iter()
        .filter(|event| {
            event.message().is_some_and(|message| {
                message.contains("copy_rename_fallback: emulating through the host")
                    && message.contains(&layer)
                    && message.contains(&named)
            })
        })
        .collect()
}

/// The index of the first recorded request that starts with `prefix`.
fn request_position(seen: &[String], prefix: &str) -> usize {
    seen.iter()
        .position(|request| request.starts_with(prefix))
        .unwrap_or_else(|| panic!("no request starts with {prefix}: {seen:?}"))
}

/// The recorded commit POSTs, in wire order.
fn commit_requests(seen: &[String]) -> Vec<&String> {
    seen.iter()
        .filter(|request| request.starts_with("POST /api/models/acme/demo/commit/main "))
        .collect()
}

/// A copy of a regular repository file composes through the fallback
/// wrapper on the plugin's `Unsupported`. The loaded cdylib reads the
/// branch head and looks the source up there, finds a regular file and
/// declines; the wrapper then reads the source and writes the destination.
/// The root advertises `supports_write_stream`, so the wrapper takes its
/// streaming branch and the source arrives on the plugin's `write_stream`
/// slot as a stream; it ends within the read-ahead, so the one commit
/// carries the bytes inline under the write's default summary, as a bytes
/// write does. The root keeps the copy and rename bits the plugin set, with
/// the copy not advertised as server-side, which is what this copy shows:
/// its bytes crossed the host. The wrapper's event says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stack_copies_a_regular_repository_file_by_emulation_under_the_fallback_wrapper() {
    let Some(so) = staged_hf_cdylib() else {
        return;
    };
    ovstorage::init_auth_substrate(None).expect("init auth substrate");
    install_host_log_bridge();
    let host_logs = ProcessLogs::start();
    let (endpoint, requests) = spawn_mock_hub();
    let root = Url::parse("hf://models/acme/demo/").unwrap();
    let source = Url::parse("hf://models/acme/demo/plain.txt").unwrap();
    let destination = Url::parse(&format!("hf://models/acme/demo/{WRITTEN_PATH}")).unwrap();
    let wrapper = "fallback_of_the_emulated_copy";
    let stack = tokened_repository_under_the_fallback_wrapper(&so, &endpoint, wrapper).await;

    let caps = ovstorage::Layer::root_info_for(&*stack, &root, &Extensions::new(), None)
        .await
        .expect("root_info_for the tokened repository root")
        .capabilities;
    assert!(caps.supports_copy && caps.supports_rename);
    assert!(caps.supports_server_side_rename && caps.supports_atomic_rename);
    assert!(
        !caps.supports_server_side_copy,
        "a repository copy is not advertised as server-side"
    );
    assert!(
        caps.supports_write_stream,
        "the destination root advertises streamed writes, so the wrapper streams the source \
         to write_stream"
    );

    let step = ovstorage::Layer::copy(
        &*stack,
        Request::new(CopyRequest {
            source,
            destination: destination.clone(),
            options: CopyOptions::default(),
        }),
        None,
    )
    .await
    .expect("the copy of a regular file is emulated through the wrapper");
    let WriteStep::Done(copied) = step else {
        panic!("an emulated copy completes in one step: {step:?}");
    };
    assert_eq!(copied.info.address, destination);
    assert_eq!(copied.info.version.as_deref(), Some(COMMIT_OID));

    {
        let seen = requests.lock().unwrap();
        let head_at = request_position(&seen, "GET /api/models/acme/demo/revision/main ");
        let lookup_at = request_position(
            &seen,
            &format!("POST /api/models/acme/demo/paths-info/{HEAD_SHA} "),
        );
        let resolve_at = request_position(&seen, "GET /acme/demo/resolve/main/plain.txt");
        let preupload_at = request_position(&seen, "POST /api/models/acme/demo/preupload/main ");
        let commit_at = request_position(&seen, "POST /api/models/acme/demo/commit/main ");
        assert!(
            head_at < lookup_at
                && lookup_at < resolve_at
                && resolve_at < preupload_at
                && preupload_at < commit_at,
            "the plugin judges and declines, then the wrapper reads and writes: {seen:?}"
        );
        let (_, body) = split_request(&seen[lookup_at]);
        let lookup: serde_json::Value =
            serde_json::from_str(body).expect("the paths-info body parses as JSON");
        assert_eq!(
            lookup,
            serde_json::json!({ "paths": ["plain.txt"], "expand": false }),
            "the plugin's judgement looks the source up at the head it read"
        );
        assert_eq!(
            seen.iter()
                .filter(|request| request.starts_with(&format!(
                    "POST /api/models/acme/demo/paths-info/{HEAD_SHA} "
                )))
                .count(),
            1,
            "the decline follows the source lookup; the destination is not judged: {seen:?}"
        );

        let commits = commit_requests(&seen);
        assert_eq!(commits.len(), 1, "one commit, the emulation's: {seen:?}");
        let (_, body) = split_request(commits[0]);
        let lines: Vec<serde_json::Value> = body
            .lines()
            .map(|line| serde_json::from_str(line).expect("each commit line is one JSON document"))
            .collect();
        assert_eq!(
            lines,
            vec![
                serde_json::json!({ "key": "header", "value": {
                    "summary": format!("Upload {WRITTEN_PATH} with ovstorage"),
                } }),
                serde_json::json!({ "key": "file", "value": {
                    "path": WRITTEN_PATH,
                    "content": PLAIN_BODY_BASE64,
                    "encoding": "base64",
                } }),
            ],
            "the emulated copy is a write: the source's bytes inline, and no oldPath"
        );
    }

    let host_events = host_logs.events();
    let emulated = emulation_events(&host_events, wrapper, "copy");
    assert!(
        emulated.iter().any(|event| event
            .rendered()
            .contains("reason=\"inner declined with Unsupported\"")),
        "the wrapper reports the emulated copy and why it emulated: {host_events:?}"
    );
}

/// A rename the Hub refuses is not emulated. With the commit answered by a
/// status the plugin does not expect for one, and with the Hub's refusal of
/// a commit on a tag-served connection, the rename returns that refusal
/// through the Stack, as `Internal` and as `InvalidArgument`: one commit
/// was sent, the wrapper neither read the source nor wrote the destination
/// nor deleted anything, and it reports no emulated rename. A refusal
/// answered as `Unsupported` would have become a copy and a delete. The
/// wrapper layer carries a name no other test of this binary uses, so an
/// emulated rename under that name in the process-wide capture is this
/// test's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stack_returns_a_refused_rename_commit_without_emulating_it() {
    let Some(so) = staged_hf_cdylib() else {
        return;
    };
    ovstorage::init_auth_substrate(None).expect("init auth substrate");
    install_host_log_bridge();
    let host_logs = ProcessLogs::start();
    let tag_refusal = "{\"error\":\"You cannot commit to this branch because a tag with the same \
                       name exists\"}";
    let legs = [
        (
            "HTTP 405",
            "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                .to_string(),
            ErrorCode::Internal,
        ),
        (
            "the tag refusal",
            format!(
                "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\
                 Content-Type: application/json; charset=utf-8\r\n\
                 x-error-message: You cannot commit to this branch because a tag with the same \
                 name exists\r\nContent-Length: {}\r\n\r\n{tag_refusal}",
                tag_refusal.len()
            ),
            ErrorCode::InvalidArgument,
        ),
    ];
    let wrapper = "fallback_of_the_refused_rename";
    for (what, refusal, code) in legs {
        let (endpoint, requests) = spawn_mock_hub_refusing_commits(refusal);
        let stack = tokened_repository_under_the_fallback_wrapper(&so, &endpoint, wrapper).await;

        let err = ovstorage::Layer::rename(
            &*stack,
            Request::new(RenameRequest {
                source: Url::parse("hf://models/acme/demo/plain.txt").unwrap(),
                destination: Url::parse(&format!("hf://models/acme/demo/{WRITTEN_PATH}")).unwrap(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .expect_err("a rename whose commit the Hub refuses fails");
        assert_eq!(err.code(), code, "{what}: {err}");
        assert!(
            !err.message().contains("tag with the same name"),
            "{what}: the refusal does not carry the Hub's text: {err}"
        );

        let seen = requests.lock().unwrap();
        let commits = commit_requests(&seen);
        assert_eq!(
            commits.len(),
            1,
            "{what}: one commit, the rename's: {seen:?}"
        );
        let (_, body) = split_request(commits[0]);
        let lines: Vec<serde_json::Value> = body
            .lines()
            .map(|line| serde_json::from_str(line).expect("each commit line is one JSON document"))
            .collect();
        assert_eq!(
            lines.last(),
            Some(&serde_json::json!({ "key": "file", "value": {
                "path": WRITTEN_PATH,
                "oldPath": "plain.txt",
            } })),
            "{what}: the one commit is the native rename"
        );
        assert_eq!(
            lines[0]["value"]["parentCommit"],
            serde_json::json!(HEAD_SHA),
            "{what}: the rename names the head it judged"
        );
        assert!(
            !seen
                .iter()
                .any(|request| request.starts_with("GET /acme/demo/resolve/")),
            "{what}: the wrapper did not read the source: {seen:?}"
        );
    }

    let host_events = host_logs.events();
    assert!(
        emulation_events(&host_events, wrapper, "rename").is_empty(),
        "a refused rename is not emulated: {host_events:?}"
    );
}

/// A Hub URL spelling through the real cdylib under an `alias` root: the
/// accepted-URL-spellings metadata the plugin stamps crosses the C ABI, the
/// alias wrapper derives one hidden rule from it, a pasted
/// `{endpoint}/acme/demo/…` address reaches paths-info and projects back in
/// the caller's spelling — `?revision=` pin included — and the rule is
/// withdrawn with the connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hub_url_spelling_resolves_through_the_alias_layer() {
    let Some(so) = staged_hf_cdylib() else {
        return;
    };
    ovstorage::init_auth_substrate(None).expect("init auth substrate");
    let (endpoint, requests) = spawn_mock_hub();
    let stack = hf_stack(&so, &["alias", "redirect_follower", "retry"]).await;

    let connection = ovstorage::Layer::add_connection(
        &*stack,
        Request::new(LayerConnectionRequest {
            target: "huggingface".into(),
            connection: hf_connection_request(&endpoint, SecretBundle::default()),
        }),
        None,
    )
    .await
    .expect("anonymous huggingface connection under the alias root");
    let spelling = format!("{endpoint}/acme/demo/");
    assert_eq!(
        connection
            .user_metadata
            .get(ACCEPTED_URL_SPELLINGS_METADATA_KEY)
            .map(String::as_str),
        Some(spelling.as_str()),
        "the row the cdylib returns carries the spellings contract across the ABI"
    );

    // The pasted spelling resolves through the derived rule to the plugin and
    // the result comes back in the caller's own spelling.
    let pasted = Url::parse(&format!("{endpoint}/acme/demo/weights/model.bin")).unwrap();
    let info = stack
        .stat(pasted.clone(), StatOptions::default(), None)
        .await
        .expect("stat through the generated alias");
    assert_eq!(info.size, Some(LFS_BODY.len() as u64));
    assert_eq!(
        info.address, pasted,
        "results project back to the caller's own spelling"
    );
    assert!(
        requests
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.starts_with("POST /api/models/acme/demo/paths-info/main")),
        "the aliased stat reached paths-info at the default revision"
    );

    // The `?revision=` pin is a carried selector: it rides through the
    // generated rule and comes back on the projected address.
    let pinned = Url::parse(&format!(
        "{endpoint}/acme/demo/weights/model.bin?revision=main"
    ))
    .unwrap();
    let info = stack
        .stat(pinned.clone(), StatOptions::default(), None)
        .await
        .expect("pinned stat through the generated alias");
    assert_eq!(info.address, pinned);

    // The canonical form is untouched by the generated rule.
    let canonical = Url::parse("hf://models/acme/demo/weights/model.bin").unwrap();
    let info = stack
        .stat(canonical.clone(), StatOptions::default(), None)
        .await
        .expect("canonical stat");
    assert_eq!(info.address, canonical);

    // One derived row per spelling, marked with its provenance and rewriting
    // onto the canonical root.
    let (connections, _) = ovstorage::Layer::list_connections(&*stack, &Extensions::new(), None)
        .await
        .unwrap();
    let derived: Vec<_> = connections
        .connections
        .iter()
        .filter(|row| {
            row.user_metadata
                .contains_key(ALIAS_DERIVED_FROM_METADATA_KEY)
        })
        .collect();
    assert_eq!(
        derived.len(),
        1,
        "one derived rule per spelling: {:?}",
        connections.connections
    );
    assert_eq!(derived[0].current_addresses[0].as_str(), spelling);

    // Derived aliases remain addressable with hidden presentation, so only the
    // canonical backend root is advertised.
    let (roots, _) = ovstorage::Layer::list_address_roots(&*stack, &Extensions::new(), None)
        .await
        .unwrap();
    let visible: Vec<&str> = roots
        .roots
        .iter()
        .filter(|root| root.visible)
        .map(|root| root.root.as_str())
        .collect();
    assert_eq!(
        visible,
        vec!["hf://models/acme/demo/"],
        "derived alias spellings are not advertised"
    );
    let derived_root = roots
        .roots
        .iter()
        .find(|root| root.root.as_str() == spelling)
        .expect("the generated spelling remains in the discovery snapshot");
    assert_eq!(derived_root.visibility, AddressVisibility::Hidden);
    assert!(!derived_root.visible);

    // A model configured in a reserved Hub namespace registers (the plugin
    // validates syntax, not existence) but derives no rule: the dataset URL
    // space under that prefix is captured by nothing and stays `NoRoute`.
    ovstorage::Layer::add_connection(
        &*stack,
        Request::new(LayerConnectionRequest {
            target: "huggingface".into(),
            connection: hf_connection_request_for(
                "datasets/acme",
                &endpoint,
                SecretBundle::default(),
            ),
        }),
        None,
    )
    .await
    .expect("a model in a reserved namespace still registers on its hf:// root");
    let (connections, _) = ovstorage::Layer::list_connections(&*stack, &Extensions::new(), None)
        .await
        .unwrap();
    assert_eq!(
        connections
            .connections
            .iter()
            .filter(|row| row
                .user_metadata
                .contains_key(ALIAS_DERIVED_FROM_METADATA_KEY))
            .count(),
        1,
        "the reserved-namespace model derives no rule: {:?}",
        connections.connections
    );
    let err = stack
        .stat(
            Url::parse(&format!("{endpoint}/datasets/acme/other/data.csv")).unwrap(),
            StatOptions::default(),
            None,
        )
        .await
        .expect_err("a dataset URL under the reserved prefix is captured by nothing");
    assert!(
        matches!(err.code(), ErrorCode::NoRoute | ErrorCode::NotConfigured),
        "expected NoRoute/NotConfigured, got {:?}",
        err.code()
    );

    // A Hub web-view URL is not unwrapped: `blob/main/config.json` is read
    // as an in-repository path, paths-info answers an empty array for it,
    // and the plugin reports `NotFound` rather than a different file.
    let err = stack
        .stat(
            Url::parse(&format!("{endpoint}/acme/demo/blob/main/config.json")).unwrap(),
            StatOptions::default(),
            None,
        )
        .await
        .expect_err("a web-view path is read as an in-repository path");
    assert_eq!(err.code(), ErrorCode::NotFound);

    // The repository id is matched as configured; only the host is
    // case-folded, so a case-mismatched paste selects no rule.
    let err = stack
        .stat(
            Url::parse(&format!("{endpoint}/Acme/Demo/weights/model.bin")).unwrap(),
            StatOptions::default(),
            None,
        )
        .await
        .expect_err("a case-mismatched repository id selects no rule");
    assert!(
        matches!(err.code(), ErrorCode::NoRoute | ErrorCode::NotConfigured),
        "expected NoRoute/NotConfigured, got {:?}",
        err.code()
    );

    // Withdrawn with the connection: the spelling stops routing.
    ovstorage::Layer::remove_connection(
        &*stack,
        Request::new(ConnectionKey {
            target: "huggingface".into(),
            id: connection.id,
        }),
        None,
    )
    .await
    .expect("remove huggingface connection");
    let err = stack
        .stat(pasted, StatOptions::default(), None)
        .await
        .expect_err("the spelling stops routing with its connection");
    assert!(
        matches!(err.code(), ErrorCode::NoRoute | ErrorCode::NotConfigured),
        "expected NoRoute/NotConfigured, got {:?}",
        err.code()
    );
    // ...because the RULE is gone, not merely the connection behind it: no
    // derived row remains and the spelling root left the snapshot.
    let (connections, _) = ovstorage::Layer::list_connections(&*stack, &Extensions::new(), None)
        .await
        .unwrap();
    assert!(
        connections.connections.iter().all(|row| !row
            .user_metadata
            .contains_key(ALIAS_DERIVED_FROM_METADATA_KEY)),
        "the derived rule is withdrawn with its connection: {:?}",
        connections.connections
    );
    let (roots, _) = ovstorage::Layer::list_address_roots(&*stack, &Extensions::new(), None)
        .await
        .unwrap();
    assert!(
        roots
            .roots
            .iter()
            .all(|root| root.root.as_str() != spelling),
        "the derived alias root is withdrawn from the snapshot: {:?}",
        roots
            .roots
            .iter()
            .map(|root| root.root.as_str())
            .collect::<Vec<_>>()
    );
}

/// An anonymous Storage Bucket connection through the Stack, every answer
/// crossing the C ABI of the loaded cdylib: the bucket root advertises only
/// the two list bits, `stat` reports the Xet hash as a strong etag with no
/// checksum, the root listing yields the collapsed prefix as an inferred
/// directory beside the file, `read` follows the resolve 302 to the CDN and
/// keeps the linked identity, and `list_versions` refuses without touching
/// the wire.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stack_reads_a_bucket_root_through_the_loaded_cdylib() {
    let Some(so) = staged_hf_cdylib() else {
        return;
    };
    ovstorage::init_auth_substrate(None).expect("init auth substrate");
    let (endpoint, requests) = spawn_mock_hub();
    let root = Url::parse("hf://buckets/acme/demo/").unwrap();
    let file = Url::parse(&format!("hf://buckets/acme/demo/{BUCKET_FILE}")).unwrap();

    let stack = hf_stack(&so, &["redirect_follower", "retry"]).await;

    let connection = ovstorage::Layer::add_connection(
        &*stack,
        Request::new(LayerConnectionRequest {
            target: "huggingface".into(),
            connection: hf_bucket_connection_request(&endpoint),
        }),
        None,
    )
    .await
    .expect("anonymous bucket connection through the Stack");
    assert!(matches!(
        connection.auth_state,
        ConnectionAuthState::Anonymous
    ));
    assert!(
        connection
            .current_addresses
            .iter()
            .any(|a| a.as_str() == "hf://buckets/acme/demo/"),
        "a bucket connection contributes the hf://buckets/ root"
    );

    // The root's capability bits cross the ABI as the plugin set them: a
    // bucket is flat (no real directories) and keeps no history (no version
    // listing), so listing is all it advertises.
    let root_info = ovstorage::Layer::root_info_for(&*stack, &root, &Extensions::new(), None)
        .await
        .expect("root_info_for the bucket root");
    let mut expected = Capabilities::empty();
    expected.supports_list = true;
    expected.supports_recursive_list = true;
    assert_eq!(
        root_info.capabilities, expected,
        "a bucket root advertises exactly supports_list + supports_recursive_list"
    );

    // stat root = bucket info: a real directory carrying the bucket facts.
    let info = stack
        .stat(root.clone(), StatOptions::default(), None)
        .await
        .expect("stat the bucket root through the loaded cdylib");
    assert_eq!(info.kind, ObjectKind::Directory);
    assert_eq!(
        info.system_metadata
            .as_ref()
            .and_then(|metadata| metadata.get("hf.bucket.total-files"))
            .map(String::as_str),
        Some("1")
    );

    // stat file = bucket paths-info POST: no revision segment, no `expand`,
    // and the Xet hash as the strong etag — never a checksum.
    let info = stack
        .stat(file.clone(), StatOptions::default(), None)
        .await
        .expect("stat the bucket file through the loaded cdylib");
    assert_eq!(info.kind, ObjectKind::File);
    assert_eq!(info.size, Some(BUCKET_BODY.len() as u64));
    assert_eq!(info.etag.as_deref(), Some(BUCKET_XET_HASH));
    assert_eq!(info.etag_strength, EtagStrength::Strong);
    assert!(
        info.checksums.is_empty(),
        "the Xet hash is not a SHA-256, so no checksum is published from it"
    );
    assert_eq!(info.version, None);
    assert_eq!(info.versioned_address, None);
    assert_eq!(
        info.system_metadata
            .as_ref()
            .and_then(|metadata| metadata.get("hf.xet-hash"))
            .map(String::as_str),
        Some(BUCKET_XET_HASH)
    );
    {
        let seen = requests.lock().unwrap();
        let paths_info = seen
            .iter()
            .find(|request| request.starts_with("POST /api/buckets/acme/demo/paths-info "))
            .unwrap_or_else(|| panic!("the stat reached bucket paths-info: {seen:?}"));
        assert!(
            !paths_info.contains("expand"),
            "a bucket paths-info body carries no `expand`: {paths_info}"
        );
    }

    // list root = ONE one-level tree page, `recursive=false` spelled out
    // because the Hub defaults a bucket tree to recursive.
    let listing = stack
        .list_collect(root.clone(), ListOptions::default(), 16, None)
        .await
        .expect("list the bucket root through the loaded cdylib");
    assert!(!listing.truncated);
    let mut addresses: Vec<&str> = listing
        .items
        .iter()
        .map(|item| item.address.as_str())
        .collect();
    addresses.sort_unstable();
    assert_eq!(
        addresses,
        vec![
            "hf://buckets/acme/demo/papers/",
            "hf://buckets/acme/demo/report.txt",
        ],
        "the collapsed prefix lists with a trailing slash beside the file"
    );
    let papers = listing
        .items
        .iter()
        .find(|item| item.address.as_str() == "hf://buckets/acme/demo/papers/")
        .unwrap();
    assert_eq!(papers.kind, ObjectKind::DirectoryInferred);
    assert_eq!(papers.size, None);
    assert_eq!(papers.etag, None);
    let listed_file = listing
        .items
        .iter()
        .find(|item| item.address == file)
        .unwrap();
    assert_eq!(listed_file.kind, ObjectKind::File);
    assert_eq!(listed_file.etag.as_deref(), Some(BUCKET_XET_HASH));
    assert_eq!(listed_file.etag_strength, EtagStrength::Strong);
    assert_eq!(listed_file.size, Some(BUCKET_BODY.len() as u64));
    assert!(listed_file.checksums.is_empty());
    {
        let seen = requests.lock().unwrap();
        assert!(
            seen.iter().any(|request| request
                .starts_with("GET /api/buckets/acme/demo/tree?recursive=false&sort=path ")),
            "the listing asked the bucket tree for one level, sorted by path: {seen:?}"
        );
    }

    // read = the plugin follows the resolve 302 to the off-origin CDN itself,
    // streams the bytes, and reports the linked Xet identity rather than the
    // CDN's own tag.
    let (bytes, info) = stack
        .read_bytes(file.clone(), ReadOptions::default(), None)
        .await
        .expect("redirect-followed bucket read through the loaded cdylib");
    assert_eq!(bytes, BUCKET_BODY);
    assert_eq!(info.etag.as_deref(), Some(BUCKET_XET_HASH));
    assert_eq!(info.etag_strength, EtagStrength::Strong);
    assert_eq!(info.size, Some(BUCKET_BODY.len() as u64));
    assert!(
        info.checksums.is_empty(),
        "the linked Xet hash is published as metadata, never as a checksum"
    );
    assert_eq!(
        info.system_metadata
            .as_ref()
            .and_then(|metadata| metadata.get("hf.xet-hash"))
            .map(String::as_str),
        Some(BUCKET_XET_HASH)
    );
    {
        let seen = requests.lock().unwrap();
        assert!(
            seen.iter().any(|request| request
                .starts_with(&format!("GET /buckets/acme/demo/resolve/{BUCKET_FILE} "))),
            "the read resolved under /buckets/ with no revision segment: {seen:?}"
        );
        assert!(
            seen.iter()
                .any(|request| request.starts_with("GET /cdn/xet ")),
            "the followed read must reach the CDN path: {seen:?}"
        );
    }

    // list_versions = Unsupported before any request: a bucket keeps no
    // history to walk.
    let before = requests.lock().unwrap().len();
    let err = match ovstorage::Layer::list_versions(
        &*stack,
        Request::new(ListVersionsRequest {
            address: file,
            options: ListVersionsOptions::default(),
        }),
        None,
    )
    .await
    {
        Err(err) => err,
        Ok(stream) => ovstorage::collect_complete_list_stream(stream, usize::MAX)
            .await
            .expect_err("a bucket keeps no version history"),
    };
    assert_eq!(err.code(), ErrorCode::Unsupported, "{err:?}");
    assert_eq!(
        requests.lock().unwrap().len(),
        before,
        "the version refusal spends no request"
    );
}

/// The tokened Storage Bucket write path through the real host:
/// `Layer::write` with `Body::Bytes` crosses the C ABI into the loaded
/// cdylib, which fetches a write token from the Hub, uploads and commits
/// the bytes through hf-xet to the CAS the token named, posts one `addFile`
/// batch line naming the committed hash, and reads the result back; a read
/// of the path then streams the bytes. A second `write` whose body is a
/// stream of three chunks lands the same way: the plugin pulls the host's
/// stream across the ABI, the result reports the size the upload counted,
/// one more `addFile` line names its hash, and that hash is the one a bytes
/// write of the concatenated chunks gets. The Hub sees the connection's
/// bearer, the CAS sees the CAS token and never the bearer. Loading hf-xet
/// into the cdylib installs no tracing subscriber of its own: the plugin's
/// events still reach the host's log pipeline after the write, and they
/// name the staging directory, which lives under the process temp directory
/// as `ovstorage-hf-xet-*`, never under the user's Hugging Face cache, and
/// goes with the connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stack_writes_then_reads_a_bucket_file_through_the_loaded_cdylib() {
    let Some(so) = staged_hf_cdylib() else {
        return;
    };
    install_host_log_bridge();
    ovstorage::init_auth_substrate(None).expect("init auth substrate");
    // The capture is the whole process's and starts once this test holds
    // the Xet turn, so every "Xet session built" event in it is about the
    // connection added below.
    let cas = spawn_mock_cas().await;
    let host_logs = ProcessLogs::start();
    let cas_requests = cas.requests.clone();
    let (endpoint, requests) = spawn_mock_hub_with_cas(Some(&cas));
    let root = Url::parse("hf://buckets/acme/demo/").unwrap();
    let object = Url::parse(&format!("hf://buckets/acme/demo/{BUCKET_WRITTEN_PATH}")).unwrap();
    let xet_cache = hf_xet_cache_root();
    let xet_cache_before = directory_snapshot(&xet_cache);

    let stack = hf_stack(&so, &["redirect_follower", "retry"]).await;

    let connection = ovstorage::Layer::add_connection(
        &*stack,
        Request::new(LayerConnectionRequest {
            target: "huggingface".into(),
            connection: hf_tokened_bucket_connection_request(&endpoint),
        }),
        None,
    )
    .await
    .expect("tokened bucket connection through the Stack");
    assert!(matches!(
        connection.auth_state,
        ConnectionAuthState::Authenticated { .. }
    ));

    // The root's bits cross the ABI as the plugin set them: a tokened bucket
    // advertises the list set plus the seven batch bits and no precondition.
    let root_info = ovstorage::Layer::root_info_for(&*stack, &root, &Extensions::new(), None)
        .await
        .expect("root_info_for the tokened bucket root");
    assert_eq!(
        root_info.capabilities,
        bucket_write_capabilities(),
        "a tokened bucket root advertises the list set plus the batch write, copy and rename bits"
    );

    // write = the token GET, the hf-xet upload and commit, one batch, then
    // paths-info; the result carries the committed facts.
    assert!(
        host_event_with(&host_logs.events(), "Xet session built").is_none(),
        "no Xet session is built before the first write"
    );
    let written = ovstorage::Layer::write(
        &*stack,
        Request::new(WriteRequest {
            address: object.clone(),
            body: Body::Bytes(BUCKET_WRITTEN_BODY.to_vec()),
            options: WriteOptions::default(),
        }),
        None,
    )
    .await
    .expect("bucket write through the loaded huggingface cdylib");
    assert_eq!(written.info.address, object);
    assert_eq!(written.info.kind, ObjectKind::File);
    assert_eq!(written.info.size, Some(BUCKET_WRITTEN_BODY.len() as u64));
    assert_eq!(written.info.etag_strength, EtagStrength::Strong);
    assert_eq!(written.info.version, None, "a bucket keeps no history");
    assert_eq!(written.info.versioned_address, None);
    let hash = written.info.etag.clone().expect("the xet hash is the etag");
    assert!(
        hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()),
        "a 64-hex xet hash: {hash}"
    );
    {
        let seen = requests.lock().unwrap();
        let position = |prefix: &str| {
            seen.iter()
                .position(|request| request.starts_with(prefix))
                .unwrap_or_else(|| panic!("no request starts with {prefix}: {seen:?}"))
        };
        let token_at = position("GET /api/buckets/acme/demo/xet-write-token ");
        let batch_at = position("POST /api/buckets/acme/demo/batch ");
        let read_back_at = seen
            .iter()
            .enumerate()
            .skip(batch_at)
            .find(|(_, request)| request.starts_with("POST /api/buckets/acme/demo/paths-info "))
            .map(|(index, _)| index)
            .unwrap_or_else(|| panic!("no paths-info after the batch: {seen:?}"));
        assert!(
            token_at < batch_at && batch_at < read_back_at,
            "the token is fetched, the batch posted, the result read back: {seen:?}"
        );
        let (headers, _) = split_request(&seen[token_at]);
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("\nauthorization: bearer hf_synthetic"),
            "the token GET carries the connection's bearer: {headers}"
        );
        let (headers, body) = split_request(&seen[batch_at]);
        let headers = headers.to_ascii_lowercase();
        assert!(
            headers.contains("\nauthorization: bearer hf_synthetic"),
            "the batch carries the connection's bearer: {headers}"
        );
        assert!(
            headers.contains("\ncontent-type: application/x-ndjson"),
            "the batch body is NDJSON: {headers}"
        );
        assert!(
            body.ends_with('\n'),
            "the line is newline-terminated: {body:?}"
        );
        let lines: Vec<serde_json::Value> = body
            .lines()
            .map(|line| serde_json::from_str(line).expect("each batch line is one JSON document"))
            .collect();
        assert_eq!(lines.len(), 1, "one operation per batch: {lines:?}");
        assert_eq!(lines[0]["type"], "addFile");
        assert_eq!(lines[0]["path"], BUCKET_WRITTEN_PATH);
        assert_eq!(
            lines[0]["xetHash"], hash,
            "the batch names the hash the result reports"
        );
        assert!(
            lines[0]["mtime"].is_u64(),
            "mtime is an integer of milliseconds: {}",
            lines[0]
        );
        let (_, body) = split_request(&seen[read_back_at]);
        let paths_info: serde_json::Value =
            serde_json::from_str(body).expect("the paths-info body parses as JSON");
        assert_eq!(
            paths_info,
            serde_json::json!({ "paths": [BUCKET_WRITTEN_PATH] })
        );
    }
    {
        let cas = cas_requests.lock().unwrap();
        assert!(!cas.is_empty(), "the bytes reached the CAS");
        for request in cas.iter() {
            let lower = request.to_ascii_lowercase();
            assert!(
                lower.contains(&format!("\nauthorization: bearer {CAS_TOKEN}")),
                "a CAS request carries the CAS token: {request}"
            );
            assert!(
                !lower.contains("hf_synthetic"),
                "the Hub bearer never reaches the CAS: {request}"
            );
            // The plugin's own ask whether the store holds the content it
            // bound is not a request of hf-xet and names no session.
            assert!(
                request.starts_with("GET /v1/reconstructions/")
                    || lower.contains("\nx-xet-session-id:"),
                "a request of hf-xet names its session: {request}"
            );
        }
        assert_eq!(
            cas.iter()
                .filter(|request| request.starts_with("GET /v1/reconstructions/"))
                .count(),
            1,
            "the write asks the store once whether it holds the content: {cas:?}"
        );
        assert!(
            cas.iter()
                .any(|request| request.starts_with("POST /v1/xorbs/default/")),
            "the bytes are uploaded as a xorb: {cas:?}"
        );
        assert!(
            cas.iter()
                .any(|request| request.starts_with("POST /v2/shards ")),
            "the commit registers a shard: {cas:?}"
        );
        assert!(
            !cas.iter()
                .any(|request| request.starts_with("POST /v1/telemetry")),
            "telemetry is disabled: {cas:?}"
        );
    }

    // write with a streamed body = the same path, fed chunk by chunk: the
    // plugin pulls the host's stream across the ABI, hf-xet uploads and
    // commits what it was fed, and one more batch names the hash. The mock
    // Hub shows nothing at the path, so the result carries the committed
    // facts, whose size is the one the upload counted.
    let count_of = |log: &Mutex<Vec<String>>, prefix: &str| {
        log.lock()
            .unwrap()
            .iter()
            .filter(|request| request.starts_with(prefix))
            .count()
    };
    let batch_lines_of = |index: usize| -> Vec<serde_json::Value> {
        let seen = requests.lock().unwrap();
        let batch = seen
            .iter()
            .filter(|request| request.starts_with("POST /api/buckets/acme/demo/batch "))
            .nth(index)
            .unwrap_or_else(|| panic!("no batch number {index}: {seen:?}"));
        let (_, body) = split_request(batch);
        assert!(
            body.ends_with('\n'),
            "the line is newline-terminated: {body:?}"
        );
        body.lines()
            .map(|line| serde_json::from_str(line).expect("each batch line is one JSON document"))
            .collect()
    };
    let streamed_object =
        Url::parse(&format!("hf://buckets/acme/demo/{BUCKET_STREAMED_PATH}")).unwrap();
    let streamed_bytes = BUCKET_STREAMED_CHUNKS.concat();
    let batches_before = count_of(&requests, "POST /api/buckets/acme/demo/batch ");
    let xorbs_before = count_of(&cas_requests, "POST /v1/xorbs/default/");
    let shards_before = count_of(&cas_requests, "POST /v2/shards ");
    assert_eq!(batches_before, 1, "the bytes write posted the one batch");
    let streamed = ovstorage::Layer::write(
        &*stack,
        Request::new(WriteRequest {
            address: streamed_object.clone(),
            body: Body::Stream(BodyStream::from_iter(
                BUCKET_STREAMED_CHUNKS
                    .into_iter()
                    .map(|chunk| Ok(chunk.to_vec())),
            )),
            options: WriteOptions::default(),
        }),
        None,
    )
    .await
    .expect("streamed bucket write through the loaded huggingface cdylib");
    assert_eq!(streamed.info.address, streamed_object);
    assert_eq!(streamed.info.kind, ObjectKind::File);
    assert_eq!(
        streamed.info.size,
        Some(streamed_bytes.len() as u64),
        "the size is the one the upload counted"
    );
    assert_eq!(streamed.info.etag_strength, EtagStrength::Strong);
    assert_eq!(streamed.info.version, None, "a bucket keeps no history");
    let streamed_hash = streamed
        .info
        .etag
        .clone()
        .expect("the xet hash is the etag");
    assert!(
        streamed_hash.len() == 64 && streamed_hash.chars().all(|c| c.is_ascii_hexdigit()),
        "a 64-hex xet hash: {streamed_hash}"
    );
    assert_ne!(streamed_hash, hash, "other bytes, another hash");
    assert_eq!(
        count_of(&requests, "POST /api/buckets/acme/demo/batch "),
        batches_before + 1,
        "the streamed write posts one more batch"
    );
    let lines = batch_lines_of(batches_before);
    assert_eq!(lines.len(), 1, "one operation per batch: {lines:?}");
    assert_eq!(lines[0]["type"], "addFile");
    assert_eq!(lines[0]["path"], BUCKET_STREAMED_PATH);
    assert_eq!(
        lines[0]["xetHash"], streamed_hash,
        "the batch names the hash the result reports"
    );
    assert!(
        lines[0]["mtime"].is_u64(),
        "mtime is an integer of milliseconds: {}",
        lines[0]
    );
    assert_eq!(
        count_of(&cas_requests, "POST /v1/xorbs/default/"),
        xorbs_before + 1,
        "the streamed bytes are uploaded as their own xorb"
    );
    assert_eq!(
        count_of(&cas_requests, "POST /v2/shards "),
        shards_before + 1,
        "the streamed commit registers its own shard"
    );

    // The same bytes in one piece get the same hash: the stream fed hf-xet
    // exactly those bytes, in order.
    let in_one_piece = ovstorage::Layer::write(
        &*stack,
        Request::new(WriteRequest {
            address: Url::parse(&format!(
                "hf://buckets/acme/demo/{BUCKET_STREAMED_COPY_PATH}"
            ))
            .unwrap(),
            body: Body::Bytes(streamed_bytes.clone()),
            options: WriteOptions::default(),
        }),
        None,
    )
    .await
    .expect("bytes write of the streamed content");
    assert_eq!(
        in_one_piece.info.etag.as_deref(),
        Some(streamed_hash.as_str()),
        "a stream and its bytes in one piece are the same content"
    );
    assert_eq!(in_one_piece.info.size, Some(streamed_bytes.len() as u64));
    assert!(
        cas_requests.lock().unwrap().iter().all(|request| request
            .to_ascii_lowercase()
            .contains(&format!("\nauthorization: bearer {CAS_TOKEN}"))),
        "every CAS request of the three writes carries the CAS token"
    );

    // The plugin's events still reach the host after hf-xet ran inside the
    // cdylib, under the plugin's own target, so no second global subscriber
    // claimed them.
    let host_events = host_logs.events();
    let built_at = host_events
        .iter()
        .position(|event| {
            event
                .message()
                .is_some_and(|message| message.contains("Xet session built"))
        })
        .expect("the session build reaches the host's tracing pipeline");
    assert_eq!(
        host_events
            .iter()
            .filter(|event| event
                .message()
                .is_some_and(|message| message.contains("Xet session built")))
            .count(),
        1,
        "the connection builds one Xet session for its three writes: {host_events:?}"
    );
    let accepted = host_event_with(
        &host_events[built_at..],
        "huggingface bucket batch accepted",
    )
    .expect("a batch acceptance reaches the host's tracing pipeline after hf-xet ran");
    assert!(
        accepted
            .field_text("log.target")
            .is_some_and(|target| target.starts_with("ovstorage_plugin_huggingface")),
        "the event keeps the plugin's target: {accepted:?}"
    );
    let staging = host_events[built_at]
        .message()
        .and_then(|message| message.split("staging=").nth(1))
        .map(|path| PathBuf::from(path.trim()))
        .expect("the session build names its staging directory");
    assert!(staging.is_dir(), "{}: staged on disk", staging.display());
    assert!(
        staging.starts_with(std::env::temp_dir()),
        "{}: under the process temp directory",
        staging.display()
    );
    assert!(
        staging
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("ovstorage-hf-xet-")),
        "{}: named for the plugin",
        staging.display()
    );
    assert_eq!(
        directory_snapshot(&xet_cache),
        xet_cache_before,
        "nothing lands under the user's Hugging Face xet cache at {}",
        xet_cache.display()
    );

    // read = the written path resolves on the Hub and streams from the CDN.
    let (bytes, _) = stack
        .read_bytes(object, ReadOptions::default(), None)
        .await
        .expect("read the written bucket file back through the loaded cdylib");
    assert_eq!(bytes, BUCKET_WRITTEN_BODY);
    assert!(
        requests
            .lock()
            .unwrap()
            .iter()
            .any(|request| request.starts_with(&format!(
                "GET /buckets/acme/demo/resolve/{BUCKET_WRITTEN_PATH} "
            ))),
        "the read resolved the written path under /buckets/"
    );

    // Teardown: the staging directory goes with the connection.
    ovstorage::Layer::remove_connection(
        &*stack,
        Request::new(ConnectionKey {
            target: "huggingface".into(),
            id: connection.id,
        }),
        None,
    )
    .await
    .expect("remove the bucket connection");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while staging.exists() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        !staging.exists(),
        "{}: removed with the connection",
        staging.display()
    );
    assert_eq!(directory_snapshot(&xet_cache), xet_cache_before);
}

/// The mock Hub of the bucket watch test: what it serves and what it saw.
struct MockEventsHub {
    endpoint: String,
    /// Every request head, verbatim.
    requests: Arc<Mutex<Vec<String>>>,
    /// Tells the listener to write the stream's one `changes` frame.
    send_change: mpsc::Sender<()>,
    /// Set when the client closed the events connection.
    peer_closed: Arc<AtomicBool>,
}

/// One HTTP chunk holding `payload`.
fn http_chunk(payload: &str) -> Vec<u8> {
    format!("{:x}\r\n{payload}\r\n", payload.len()).into_bytes()
}

/// A mock Hub that verifies the token and serves the bucket's change feed
/// the way the Hub does: a `text/event-stream` response it keeps open. It
/// writes `ready` behind the head, writes one `changes` frame naming
/// `changed_path` when the test asks for it, and then holds the connection
/// until the client closes it, which it records.
fn spawn_mock_events_hub(changed_path: &'static str) -> MockEventsHub {
    let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let peer_closed = Arc::new(AtomicBool::new(false));
    let (send_change, change_asked) = mpsc::channel::<()>();
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral events hub");
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let seen = requests.clone();
    let closed = peer_closed.clone();
    std::thread::Builder::new()
        .name("ovs-test-mock-events-hub".into())
        .spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let Some(raw) = read_request(&mut stream) else {
                    continue;
                };
                let request_line = raw.lines().next().unwrap_or_default().to_string();
                seen.lock().expect("requests poisoned").push(raw);
                if request_line.starts_with("GET /api/whoami-v2") {
                    let body = r#"{"name":"tester"}"#;
                    let _ = stream.write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: \
                             application/json\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    );
                    continue;
                }
                if !request_line.starts_with("GET /api/buckets/acme/demo/events ") {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
                    );
                    continue;
                }
                let mut opening = b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\
                    cache-control: no-cache\r\ntransfer-encoding: chunked\r\n\
                    connection: keep-alive\r\n\r\n"
                    .to_vec();
                opening.extend(http_chunk("event: ready\ndata: {\"cursor\":\"c0\"}\n\n"));
                if stream.write_all(&opening).is_err() {
                    continue;
                }
                // The frame is written once the test has its stream.
                if change_asked.recv().is_err() {
                    continue;
                }
                let frame = format!(
                    "event: changes\ndata: {{\"cursor\":\"c1\",\"changes\":[{{\"path\":\
                     \"{changed_path}\",\"op\":\"add\",\"size\":9,\"xetHash\":\
                     \"{BUCKET_XET_HASH}\",\"uploadedAt\":\"{BUCKET_UPLOADED_AT}\",\"mtime\":\
                     \"{BUCKET_UPLOADED_AT}\",\"mtimeNanos\":0}}]}}\n\n"
                );
                if stream.write_all(&http_chunk(&frame)).is_err() {
                    continue;
                }
                // The client sends nothing after its request, so a read that
                // returns is the client closing the connection.
                let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
                let mut buffer = [0u8; 64];
                match stream.read(&mut buffer) {
                    Err(err)
                        if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                    Ok(0) | Err(_) => closed.store(true, Ordering::Release),
                    Ok(_) => {}
                }
            }
        })
        .expect("spawn mock events hub");
    MockEventsHub {
        endpoint,
        requests,
        send_change,
        peer_closed,
    }
}

/// A bucket watch across the C ABI: the tokened bucket root watches, a
/// change the Hub's events stream reports arrives as an event, cancelling
/// the watch's token ends the stream, and the plugin then closes its
/// connection to the Hub while the host still holds its end of the stream:
/// the bridge drops the plugin's stream when its `next()` returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stack_bucket_watch_ends_on_cancel_and_closes_the_stream() {
    let Some(so) = staged_hf_cdylib() else {
        return;
    };
    const CHANGED_PATH: &str = "uploads/watched.bin";
    /// The bound of every wait this test makes.
    const WAIT: Duration = Duration::from_secs(30);
    ovstorage::init_auth_substrate(None).expect("init auth substrate");
    let hub = spawn_mock_events_hub(CHANGED_PATH);
    let root = Url::parse("hf://buckets/acme/demo/").unwrap();

    let stack = hf_stack(&so, &[]).await;
    let connection = ovstorage::Layer::add_connection(
        &*stack,
        Request::new(LayerConnectionRequest {
            target: "huggingface".into(),
            connection: hf_tokened_bucket_connection_request(&hub.endpoint),
        }),
        None,
    )
    .await
    .expect("tokened bucket connection through the Stack");
    assert!(matches!(
        connection.auth_state,
        ConnectionAuthState::Authenticated { .. }
    ));

    let cancel = CancellationToken::new();
    let mut stream = tokio::time::timeout(
        WAIT,
        ovstorage::Layer::watch_directory(
            &*stack,
            Request::new(WatchDirectoryRequest {
                prefix: root,
                options: WatchDirectoryOptions {
                    recursive: true,
                    ..WatchDirectoryOptions::default()
                },
            }),
            Some(cancel.clone()),
        ),
    )
    .await
    .expect("the watch opens within its bound")
    .expect("a tokened bucket root watches through the loaded cdylib")
    .into_stream();
    {
        let seen = hub.requests.lock().unwrap();
        let events: Vec<&String> = seen
            .iter()
            .filter(|request| request.starts_with("GET /api/buckets/acme/demo/events "))
            .collect();
        assert_eq!(events.len(), 1, "one events request: {seen:?}");
        assert!(
            events[0]
                .to_ascii_lowercase()
                .contains("authorization: bearer hf_synthetic"),
            "the events request carries the connection's bearer: {}",
            events[0]
        );
    }

    // One change the Hub reports is one event, after the establishment
    // marker the host puts first.
    hub.send_change.send(()).expect("the events hub is serving");
    let event = loop {
        let item = tokio::time::timeout(WAIT, stream.next())
            .await
            .expect("an event arrives within its bound")
            .expect("the watch is open")
            .expect("the watch reports no error");
        if item != ChangeEvent::Opened {
            break item;
        }
    };
    let ChangeEvent::Object {
        address,
        kind,
        etag,
        size,
        ..
    } = event
    else {
        panic!("expected the change the Hub reported, got {event:?}");
    };
    assert_eq!(
        address.as_str(),
        format!("hf://buckets/acme/demo/{CHANGED_PATH}")
    );
    assert_eq!(kind, ChangeKind::Created);
    assert_eq!(etag.as_deref(), Some(BUCKET_XET_HASH));
    assert_eq!(size, Some(9));
    assert!(
        !hub.peer_closed.load(Ordering::Acquire),
        "the stream is open while the watch is"
    );

    // Cancelling ends the watch.
    cancel.cancel();
    let end = tokio::time::timeout(WAIT, stream.next())
        .await
        .expect("a cancelled watch ends within its bound");
    assert!(end.is_none(), "a cancelled watch ends cleanly: {end:?}");

    // The plugin closes the events connection without the host dropping its
    // end: `stream` is still alive here.
    let deadline = std::time::Instant::now() + WAIT;
    while !hub.peer_closed.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        hub.peer_closed.load(Ordering::Acquire),
        "the plugin closes the events stream once the cancelled watch has ended"
    );
    drop(stream);
    assert_eq!(
        hub.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.starts_with("GET /api/buckets/acme/demo/events "))
            .count(),
        1,
        "the stream was not reopened"
    );
}
