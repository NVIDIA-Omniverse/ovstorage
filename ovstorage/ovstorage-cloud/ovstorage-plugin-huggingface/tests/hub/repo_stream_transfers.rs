// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Emulated copies and renames into a Hugging Face repository, through the
//! host's `copy_rename_fallback` wrapper over the layer, in process.
//!
//! A tokened repository root on a branch advertises `supports_write_stream`,
//! so the wrapper that emulates a copy or a rename the layer declines reads
//! the source as a stream and hands it to `write_stream`. These tests pin
//! what arrives there and what follows: the slot and the body kind, the
//! source's size as the `size_hint`, the wire of a source that ends within
//! the read-ahead (the bytes write's) and of one that outruns it (the
//! upload to the Xet store and one `lfsFile` commit), that the caller's
//! `if_dest` and message ride the write, that an emulated rename deletes
//! its source only after the commit landed and keeps it on every other
//! answer, and that no answer of the plugin's own turns into `Unsupported`
//! once the source was read. A root that does not write refuses, on the
//! buffered slot the wrapper picks for it and on `write_stream` alike.
//!
//! A recording layer sits between the wrapper and the Hugging Face layer:
//! it notes which slot each write arrived on and with what body, counts the
//! bytes the layer pulled from a streamed body, and reports how the layer
//! answered the native `copy` or `rename` the wrapper asked first.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use ovstorage_plugin::{
    Body, BodyStream, CancellationToken, ChecksumSet, ConfigValue, CopyOptions, CopyRequest,
    DeleteRequest, Error, ErrorCode, ErrorContext, EtagStrength, Extensions, IfDestExists, Layer,
    LayerConfig, LayerHandle, LayerKindDescriptor, ObjectInfo, ObjectKind, ReadRequest, ReadResult,
    RenameOptions, RenameRequest, Request, Result, Url, WrapperFactory, WriteOptions, WriteRequest,
    WriteResult, WriteStep,
};
use ovstorage_plugin_core::CopyRenameFallbackWrapperFactory;
use ovstorage_plugin_huggingface::REPOSITORY_STREAM_PREFIX_BYTES;
use ovstorage_plugin_test::{CapturedRequest, Route, ScriptedResponse};
use serde_json::{Value, json};
use sha1::Digest as _;

use crate::support;
use support::large_run;
use support::mock_cas::MockCas;
use support::mock_hub::{
    BUCKET_BATCH, BUCKET_PATHS_INFO, MockHub, REPO_ID, add_bucket_connection, batch_accepted_route,
    bucket_address, bucket_file_entry, bytes_response, far_future_exp, json_body, ndjson_lines,
    repo_address, repo_layer_with, route_json, route_redirect,
};
use support::repo_hub::{
    COMMIT, COMMIT_OID, HEAD_1, HEAD_2, HEAD_3, PREUPLOAD, REVISION, TOKEN, XET_WRITE_TOKEN,
    absent_at, classified, classified_as, commit_answers, commit_header, commits, file_entry, head,
    hook_crashed, landed, lfs_batches, lookups, moving_head, no_object, paths_info_at,
    preupload_answers, preuploads, refusal, requests, stale_parent, token_gets, unreadable_answer,
    wire, xet_file_entry, xet_token, xet_token_answers,
};

const MIB: usize = 1024 * 1024;
/// The bytes of a source that outruns the read-ahead: sixteen mebibytes.
const LARGE_LEN: usize = 16 * MIB;
/// The path an emulated transfer writes in the repository.
const DEST_PATH: &str = "weights/copied.bin";
/// The key of the Storage Bucket object an emulated transfer reads, its
/// `resolve` route on the Hub, and the route its bytes are served from on
/// the off-origin store.
const BUCKET_SOURCE: &str = "data/source.bin";
const BUCKET_RESOLVE: &str = "/buckets/acme/demo/resolve/data/source.bin";
const STORE_SOURCE: &str = "/xet/source";
/// The xet hash the bucket source is served under, and the one a read-back
/// entry carries.
const XET_HASH: &str = "5e1a736cda6b6453cc0ba6bf01717bfee7859a846f7b86fb6736e281e7da7491";
/// A SHA-256 no payload of these tests has.
const OTHER_SHA256: &str = "83f147f9702b6febbcb09a304ed0ac83fec90fba2545496d4739562aed88c0f0";
/// The CAS token the scripted write-token answers hand out.
const CAS_TOKEN: &str = "cas-secret-token";
/// The text a scripted refusal carries, which no message may echo.
const SECRET_TEXT: &str = "SECRET HUB TEXT";
/// How long a test waits for a transfer to return.
const TRANSFER_BACKSTOP: Duration = Duration::from_secs(120);

// === Oracles and payloads ===

/// The lowercase hex SHA-256 of `content`, computed here.
fn sha256_hex(content: &[u8]) -> String {
    sha2::Sha256::digest(content)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The git blob id of `content`, by git's own definition.
fn git_blob_oid(content: &[u8]) -> String {
    let mut hasher = sha1::Sha1::new();
    hasher.update(format!("blob {}\0", content.len()).as_bytes());
    hasher.update(content);
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// `len` pseudo-random bytes drawn from `seed`.
fn random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state: u64 = (0x9E37_79B9_7F4A_7C15 ^ (seed << 32)) | 1;
    let mut bytes = Vec::with_capacity(len + 8);
    while bytes.len() < len {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        bytes.extend_from_slice(&state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
    }
    bytes.truncate(len);
    bytes
}

// === The recording layer ===

/// What the Hugging Face layer pulled from one streamed body.
#[derive(Default)]
struct Pulled {
    /// Bytes of every chunk the layer was handed.
    bytes: AtomicU64,
    /// Bytes handed over before the last chunk: what the layer had in hand
    /// when it asked for the chunk it stopped at.
    before_last_chunk: AtomicU64,
    /// How often the body was asked, the ask that answered its end included.
    asks: AtomicUsize,
}

/// One write the wrapper sent down.
struct WriteCall {
    slot: &'static str,
    body: &'static str,
    size_hint: Option<u64>,
    pulled: Arc<Pulled>,
}

/// Everything the recording layer saw.
#[derive(Default)]
struct Seen {
    writes: Vec<WriteCall>,
    /// The code the layer answered each native `copy` with; `None` for a
    /// copy it performed.
    copies: Vec<Option<ErrorCode>>,
    /// The same for each native `rename`.
    renames: Vec<Option<ErrorCode>>,
    deletes: Vec<Url>,
}

/// A source the recording layer serves by itself, in place of the layer
/// below: a read of `address` answers a stream of `items`.
struct StandInSource {
    address: Url,
    items: Vec<Result<Vec<u8>>>,
}

/// A layer that passes everything to `inner` and records the transfers'
/// slots on the way: each write's slot, body kind and size hint, with the
/// bytes pulled from a streamed body; how `inner` answered a native copy or
/// rename; and each delete. It can cancel a token once a streamed body has
/// yielded a number of bytes, and can stand in for one source.
struct Recorder {
    inner: LayerHandle,
    seen: Arc<Mutex<Seen>>,
    cancel_after: Option<(u64, CancellationToken)>,
    stand_in: Option<StandInSource>,
}

impl Recorder {
    /// Note a write on `slot` and wrap a streamed body so its pulls are
    /// counted.
    fn observe(&self, slot: &'static str, request: Request<WriteRequest>) -> Request<WriteRequest> {
        let Request { extensions, input } = request;
        let WriteRequest {
            address,
            body,
            options,
        } = input;
        let pulled = Arc::new(Pulled::default());
        let (body, kind) = match body {
            Body::Stream(mut stream) => {
                let counted = pulled.clone();
                let cancel_after = self.cancel_after.clone();
                let body = Body::Stream(BodyStream::from_iter(std::iter::from_fn(move || {
                    counted.asks.fetch_add(1, Ordering::SeqCst);
                    let item = stream.next_chunk();
                    if let Some(Ok(chunk)) = &item {
                        let before = counted.bytes.load(Ordering::SeqCst);
                        counted.before_last_chunk.store(before, Ordering::SeqCst);
                        let after = before + chunk.len() as u64;
                        counted.bytes.store(after, Ordering::SeqCst);
                        if let Some((threshold, token)) = &cancel_after
                            && after >= *threshold
                        {
                            token.cancel();
                        }
                    }
                    item
                })));
                (body, "stream")
            }
            Body::Bytes(bytes) => (Body::Bytes(bytes), "bytes"),
            other => (other, "another body kind"),
        };
        self.seen.lock().expect("seen").writes.push(WriteCall {
            slot,
            body: kind,
            size_hint: options.size_hint,
            pulled,
        });
        Request {
            extensions,
            input: WriteRequest {
                address,
                body,
                options,
            },
        }
    }
}

#[async_trait]
impl Layer for Recorder {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        self.inner.descriptor()
    }

    fn inner_layer(&self) -> Option<&LayerHandle> {
        Some(&self.inner)
    }

    async fn read(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        if let Some(source) = &self.stand_in
            && request.input.address == source.address
        {
            let size: usize = source
                .items
                .iter()
                .filter_map(|item| item.as_ref().ok())
                .map(Vec::len)
                .sum();
            let items: Vec<Result<bytes::Bytes>> = source
                .items
                .iter()
                .cloned()
                .map(|item| item.map(bytes::Bytes::from))
                .collect();
            return Ok(ReadResult::Stream {
                stream: Box::pin(futures::stream::iter(items)),
                info: ObjectInfo {
                    address: source.address.clone(),
                    kind: ObjectKind::File,
                    etag: Some(XET_HASH.into()),
                    etag_strength: EtagStrength::Strong,
                    version: None,
                    size: Some(size as u64),
                    mtime: None,
                    checksums: ChecksumSet::new(),
                    effective_permissions: None,
                    system_metadata: None,
                    user_metadata: None,
                    modified_by: None,
                    versioned_address: None,
                },
            });
        }
        self.inner.read(request, cancel).await
    }

    async fn write(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        let request = self.observe("write", request);
        self.inner.write(request, cancel).await
    }

    async fn write_stream(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        let request = self.observe("write_stream", request);
        self.inner.write_stream(request, cancel).await
    }

    async fn copy(
        &self,
        request: Request<CopyRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        let answer = self.inner.copy(request, cancel).await;
        self.seen
            .lock()
            .expect("seen")
            .copies
            .push(answer.as_ref().err().map(Error::code));
        answer
    }

    async fn rename(
        &self,
        request: Request<RenameRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let answer = self.inner.rename(request, cancel).await;
        self.seen
            .lock()
            .expect("seen")
            .renames
            .push(answer.as_ref().err().map(Error::code));
        answer
    }

    async fn delete(
        &self,
        request: Request<DeleteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        self.seen
            .lock()
            .expect("seen")
            .deletes
            .push(request.input.address.clone());
        self.inner.delete(request, cancel).await
    }
}

// === The stack ===

/// A mock Hub, a mock store that grants xorb uploads, and the fallback
/// wrapper over a recording layer over a Hugging Face layer with a
/// repository connection and a tokened Storage Bucket connection.
struct Stack {
    hub: MockHub,
    cas: MockCas,
    wrapper: LayerHandle,
    /// The Hugging Face layer itself, for a call that bypasses the wrapper.
    layer: LayerHandle,
    seen: Arc<Mutex<Seen>>,
}

/// What a stack's recording layer does beside recording.
#[derive(Default)]
struct Staging {
    /// Laid over the repository connection's config.
    repo_config: Vec<(&'static str, ConfigValue)>,
    cancel_after: Option<(u64, CancellationToken)>,
    stand_in: Option<StandInSource>,
}

/// A stack whose repository connection is tokened and on `main`.
async fn stack() -> Stack {
    stack_with(Staging::default()).await
}

async fn stack_with(staging: Staging) -> Stack {
    let hub = MockHub::start();
    let cas = MockCas::start_with_xorb_grants();
    let layer = repo_layer_with(&hub, Some(TOKEN), staging.repo_config).await;
    add_bucket_connection(&layer, &hub, REPO_ID, Some(TOKEN)).await;
    let seen = Arc::new(Mutex::new(Seen::default()));
    let recorder: LayerHandle = Arc::new(Recorder {
        inner: layer.clone(),
        seen: seen.clone(),
        cancel_after: staging.cancel_after,
        stand_in: staging.stand_in,
    });
    let wrapper = CopyRenameFallbackWrapperFactory
        .create_wrapper("copy_rename_fallback", &LayerConfig::new(), recorder, None)
        .await
        .expect("the fallback wrapper builds over the recording layer");
    Stack {
        hub,
        cas,
        wrapper,
        layer,
        seen,
    }
}

impl Stack {
    /// Script the Hub with `routes` beside the routes that serve `content`
    /// as the bucket source: `resolve` redirecting onto the store with the
    /// object's identity, and the store answering the bytes.
    fn script(&self, content: &[u8], mut routes: Vec<Route>) {
        let size = content.len().to_string();
        let quoted = format!("\"{XET_HASH}\"");
        routes.push(route_redirect(
            "GET",
            BUCKET_RESOLVE,
            &self.hub.store_url(STORE_SOURCE),
            &[
                ("x-linked-etag", quoted.as_str()),
                ("x-linked-size", size.as_str()),
                ("x-xet-hash", XET_HASH),
            ],
        ));
        self.hub.script_hub(routes);
        self.hub.script_store(vec![Route::new(
            "GET",
            STORE_SOURCE,
            bytes_response(200, content),
        )]);
    }

    async fn copy(
        &self,
        source: Url,
        destination: Url,
        options: CopyOptions,
    ) -> Result<WriteResult> {
        let step = tokio::time::timeout(
            TRANSFER_BACKSTOP,
            self.wrapper.copy(
                Request::new(CopyRequest {
                    source,
                    destination,
                    options,
                }),
                None,
            ),
        )
        .await
        .expect("the copy returns")?;
        match step {
            WriteStep::Done(result) => Ok(result),
            other => panic!("an emulated copy completes in one step: {other:?}"),
        }
    }

    async fn rename(
        &self,
        source: Url,
        destination: Url,
        options: RenameOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        tokio::time::timeout(
            TRANSFER_BACKSTOP,
            self.wrapper.rename(
                Request::new(RenameRequest {
                    source,
                    destination,
                    options,
                }),
                cancel,
            ),
        )
        .await
        .expect("the rename returns")
    }

    /// The one write the wrapper sent down: its slot, body kind and size
    /// hint, and what the layer pulled from it.
    fn the_write(&self) -> (&'static str, &'static str, Option<u64>, Arc<Pulled>) {
        let seen = self.seen.lock().expect("seen");
        assert_eq!(seen.writes.len(), 1, "one write for the transfer");
        let call = &seen.writes[0];
        (call.slot, call.body, call.size_hint, call.pulled.clone())
    }

    /// The bucket batches the Hub has seen: an emulated rename's delete of
    /// its source is one.
    fn bucket_batches(&self) -> usize {
        requests(&self.hub.hub_captures(), "POST", BUCKET_BATCH).len()
    }
}

/// The routes an unguarded stream past the read-ahead to [`DEST_PATH`]
/// lands on: the path classed `lfs`, the head at [`HEAD_1`] with nothing at
/// the path, a write token naming `cas`, a commit that lands and a
/// read-back that finds nothing.
fn landing_routes(cas: &MockCas) -> Vec<Route> {
    vec![
        preupload_answers(vec![classified(DEST_PATH, HEAD_1)]),
        head(HEAD_1),
        absent_at(HEAD_1),
        xet_token_answers(vec![xet_token(cas.url(), far_future_exp(), CAS_TOKEN)]),
        commit_answers(vec![landed()]),
        absent_at(COMMIT_OID),
    ]
}

/// `routes` with the route of `replacement`'s method and path replaced.
fn replacing(mut routes: Vec<Route>, replacement: Route) -> Vec<Route> {
    let at = routes
        .iter()
        .position(|route| {
            route.method == replacement.method && route.path_prefix == replacement.path_prefix
        })
        .unwrap_or_else(|| {
            panic!(
                "no route for {} {}",
                replacement.method, replacement.path_prefix
            )
        });
    routes[at] = replacement;
    routes
}

/// The routes a delete of the bucket source spends: the lookup that finds
/// the file, and a batch that accepts its `deleteFile` line.
fn bucket_delete_routes(size: u64) -> Vec<Route> {
    vec![
        route_json(
            "POST",
            BUCKET_PATHS_INFO,
            200,
            &json!([bucket_file_entry(BUCKET_SOURCE, size, XET_HASH)]),
        ),
        batch_accepted_route(),
    ]
}

/// The Hub wire of an unguarded stream past the read-ahead that landed,
/// from `preupload` on.
fn large_write_wire() -> Vec<String> {
    vec![
        format!("POST {PREUPLOAD}"),
        format!("GET {REVISION}"),
        format!("POST {}", paths_info_at(HEAD_1)),
        format!("GET {XET_WRITE_TOKEN}"),
        format!("POST {COMMIT}"),
        format!("POST {}", paths_info_at(COMMIT_OID)),
    ]
}

/// The one line a commit carries beside its header.
fn commit_line(commit: &CapturedRequest) -> Value {
    let lines = ndjson_lines(commit);
    assert_eq!(lines.len(), 2, "a header and one file line: {lines:?}");
    lines[1].clone()
}

/// The `lfsFile` line naming [`DEST_PATH`] by `oid` and `size`.
fn lfs_file_line(oid: &str, size: usize) -> Value {
    json!({ "key": "lfsFile", "value": {
        "path": DEST_PATH, "algo": "sha256", "oid": oid, "size": size
    } })
}

/// A refusal of `status` carrying [`SECRET_TEXT`] in its header and body.
fn status_answer(status: u16) -> ScriptedResponse {
    refusal(status, SECRET_TEXT, SECRET_TEXT)
}

// === A copy within the repository ===

/// An emulated copy of a regular repository file arrives as a stream on
/// `write_stream`, with the source's size as its `size_hint`. The layer
/// reads the branch head, looks the source up there, finds a regular file
/// and declines the native copy; the wrapper then reads the source and
/// streams it to the destination. A source that ends within the read-ahead
/// is written as its bytes are: `preupload` with the real size and one
/// commit carrying the bytes inline. No write token is asked for and the
/// store is never reached.
#[tokio::test]
async fn an_emulated_copy_of_a_regular_file_arrives_as_a_stream_on_write_stream() {
    const SOURCE_PATH: &str = "docs/source.txt";
    const RESOLVE: &str = "/acme/demo/resolve/main/docs/source.txt";
    let content = b"a regular text file, copied by reading it and writing it\n".repeat(40);
    let oid = git_blob_oid(&content);
    let stack = stack().await;
    stack.hub.script_hub(vec![
        head(HEAD_1),
        lookups(
            HEAD_1,
            vec![vec![file_entry(SOURCE_PATH, &oid, content.len() as u64)]],
        ),
        Route::new("GET", RESOLVE, bytes_response(200, &content)),
        preupload_answers(vec![classified_as(DEST_PATH, HEAD_1, "regular")]),
        commit_answers(vec![landed()]),
        absent_at(COMMIT_OID),
    ]);

    let copied = stack
        .copy(
            repo_address(SOURCE_PATH),
            repo_address(DEST_PATH),
            CopyOptions::default(),
        )
        .await
        .expect("the copy of a regular file is emulated");

    assert_eq!(copied.info.address, repo_address(DEST_PATH));
    assert_eq!(copied.info.etag.as_deref(), Some(&*oid));
    assert_eq!(copied.info.version.as_deref(), Some(COMMIT_OID));
    assert_eq!(
        stack.seen.lock().expect("seen").copies,
        [Some(ErrorCode::Unsupported)],
        "the layer declined the native copy of a regular file"
    );
    let (slot, body, size_hint, pulled) = stack.the_write();
    assert_eq!(
        (slot, body),
        ("write_stream", "stream"),
        "the wrapper streams to a root that advertises write_stream"
    );
    assert_eq!(size_hint, Some(content.len() as u64));
    assert_eq!(pulled.bytes.load(Ordering::SeqCst), content.len() as u64);

    let captures = stack.hub.hub_captures();
    assert_eq!(
        wire(&captures),
        [
            format!("GET {REVISION}"),
            format!("POST {}", paths_info_at(HEAD_1)),
            format!("GET {RESOLVE}"),
            format!("POST {PREUPLOAD}"),
            format!("POST {COMMIT}"),
            format!("POST {}", paths_info_at(COMMIT_OID)),
        ],
        "the decline's two reads, the source, then the wire of a bytes write"
    );
    assert_eq!(
        preuploads(&captures)[0]["files"][0]["size"],
        content.len(),
        "the destination is classified with the source's real size"
    );
    let posted = commits(&captures);
    assert_eq!(posted.len(), 1);
    assert_eq!(
        commit_line(posted[0]),
        json!({ "key": "file", "value": {
            "path": DEST_PATH,
            "content": base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                &content
            ),
            "encoding": "base64",
        } }),
        "the source's bytes inline, and no oldPath"
    );
    assert!(
        token_gets(&captures).is_empty(),
        "no write token is asked for"
    );
    assert_eq!(stack.cas.hits(), 0, "the store is never reached");
}

/// An emulated copy of a regular file that outruns the read-ahead lands as
/// an LFS file: the same decline, then the source streamed to the Xet store
/// and committed as one `lfsFile` line whose `oid` is the content's
/// SHA-256. No Git LFS batch is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_emulated_copy_of_a_regular_file_past_the_prefix_lands_as_an_lfs_file() {
    const SOURCE_PATH: &str = "weights/source.bin";
    const RESOLVE: &str = "/acme/demo/resolve/main/weights/source.bin";
    let _turn = large_run().await;
    let content = random_bytes(1, LARGE_LEN);
    let digest = sha256_hex(&content);
    let stack = stack().await;
    let mut routes = replacing(
        landing_routes(&stack.cas),
        // The decline looks the source up; the write then finds nothing at
        // its destination.
        lookups(
            HEAD_1,
            vec![
                vec![file_entry(
                    SOURCE_PATH,
                    &git_blob_oid(&content),
                    LARGE_LEN as u64,
                )],
                Vec::new(),
            ],
        ),
    );
    routes.push(Route::new("GET", RESOLVE, bytes_response(200, &content)));
    stack.hub.script_hub(routes);

    let copied = stack
        .copy(
            repo_address(SOURCE_PATH),
            repo_address(DEST_PATH),
            CopyOptions::default(),
        )
        .await
        .expect("the copy is emulated");

    assert_eq!(copied.info.address, repo_address(DEST_PATH));
    assert_eq!(copied.info.etag.as_deref(), Some(&*digest));
    assert_eq!(copied.info.size, Some(LARGE_LEN as u64));
    let (slot, body, size_hint, pulled) = stack.the_write();
    assert_eq!((slot, body), ("write_stream", "stream"));
    assert_eq!(size_hint, Some(LARGE_LEN as u64));
    assert_eq!(pulled.bytes.load(Ordering::SeqCst), LARGE_LEN as u64);

    let captures = stack.hub.hub_captures();
    let mut expected = vec![
        format!("GET {REVISION}"),
        format!("POST {}", paths_info_at(HEAD_1)),
        format!("GET {RESOLVE}"),
    ];
    expected.extend(large_write_wire());
    assert_eq!(wire(&captures), expected);
    let posted = commits(&captures);
    assert_eq!(posted.len(), 1);
    assert_eq!(commit_line(posted[0]), lfs_file_line(&digest, LARGE_LEN));
    assert!(lfs_batches(&captures).is_empty(), "no LFS batch");
    assert_eq!(
        stack.cas.registered_files()[0].sha256.as_deref(),
        Some(&*digest),
        "the shard the store received carries the digest the commit names"
    );
}

// === A copy from a Storage Bucket into a repository ===

/// A copy from a Storage Bucket into a repository streams through the
/// store. The two ends are different connections, so the layer answers the
/// native copy `Unsupported` without a request; the wrapper reads the
/// bucket object and hands it to `write_stream` with the object's size as
/// the `size_hint`, which is the size `preupload` is told. The commit is one
/// `lfsFile` line naming the SHA-256 of the bytes the bucket served, and the
/// result's address is the destination.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_from_a_bucket_into_a_repository_streams_through_the_store() {
    let _turn = large_run().await;
    let content = random_bytes(2, LARGE_LEN);
    let digest = sha256_hex(&content);
    let stack = stack().await;
    stack.script(&content, landing_routes(&stack.cas));

    let copied = stack
        .copy(
            bucket_address(BUCKET_SOURCE),
            repo_address(DEST_PATH),
            CopyOptions::default(),
        )
        .await
        .expect("the cross-connection copy is emulated");

    assert_eq!(
        copied.info.address,
        repo_address(DEST_PATH),
        "the result names the destination"
    );
    assert_eq!(copied.info.etag.as_deref(), Some(&*digest));
    assert_eq!(copied.info.size, Some(16_777_216));
    assert_eq!(
        stack.seen.lock().expect("seen").copies,
        [Some(ErrorCode::Unsupported)],
        "a copy across connections is declined by the layer"
    );
    let (slot, body, size_hint, pulled) = stack.the_write();
    assert_eq!((slot, body), ("write_stream", "stream"));
    assert_eq!(size_hint, Some(16_777_216));
    assert_eq!(pulled.bytes.load(Ordering::SeqCst), 16_777_216);

    let captures = stack.hub.hub_captures();
    let mut expected = vec![format!("GET {BUCKET_RESOLVE}")];
    expected.extend(large_write_wire());
    assert_eq!(wire(&captures), expected);
    assert_eq!(
        preuploads(&captures)[0]["files"][0]["size"],
        16_777_216,
        "the source's size is the size announced"
    );
    let posted = commits(&captures);
    assert_eq!(posted.len(), 1);
    assert_eq!(commit_line(posted[0]), lfs_file_line(&digest, LARGE_LEN));
    assert!(lfs_batches(&captures).is_empty(), "no LFS batch");
    assert_eq!(
        stack.cas.registered_files()[0].sha256.as_deref(),
        Some(&*digest)
    );
    assert_eq!(stack.hub.store_hits(), 1, "the bucket object is read once");
}

/// An emulated copy carries the caller's `if_dest` and message onto the
/// write. `Fail` onto a path that exists and a stale `MatchEtag` are judged
/// at the branch head before anything is uploaded: the store is never
/// reached and the source is pulled no further than the chunk that crossed
/// the read-ahead. A message becomes the commit's summary.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_emulated_copy_carries_if_dest_and_the_message() {
    let _turn = large_run().await;
    let content = random_bytes(3, LARGE_LEN);
    let present = vec![xet_file_entry(DEST_PATH, OTHER_SHA256, 7, XET_HASH)];
    let refused = [
        (
            "Fail onto a path that exists",
            IfDestExists::Fail,
            ErrorCode::AlreadyExists,
            None,
        ),
        (
            "a stale MatchEtag",
            IfDestExists::MatchEtag(
                "0000000000000000000000000000000000000000000000000000000000000001".into(),
            ),
            ErrorCode::PreconditionFailed,
            Some(ErrorContext::Identity {
                new_etag: Some(OTHER_SHA256.into()),
            }),
        ),
    ];
    for (what, if_dest, code, context) in refused {
        let stack = stack().await;
        stack.script(
            &content,
            replacing(
                landing_routes(&stack.cas),
                lookups(HEAD_1, vec![present.clone()]),
            ),
        );

        let error = stack
            .copy(
                bucket_address(BUCKET_SOURCE),
                repo_address(DEST_PATH),
                CopyOptions {
                    if_dest,
                    ..CopyOptions::default()
                },
            )
            .await
            .expect_err("the precondition does not hold");

        assert_eq!(error.code(), code, "{what}: {error:?}");
        assert_eq!(error.context(), context.as_ref(), "{what}");
        let (slot, body, _, pulled) = stack.the_write();
        assert_eq!((slot, body), ("write_stream", "stream"), "{what}");
        assert!(
            pulled.before_last_chunk.load(Ordering::SeqCst)
                <= REPOSITORY_STREAM_PREFIX_BYTES as u64,
            "{what}: the source is pulled no further than the chunk that crossed the \
             read-ahead: {} bytes before the last chunk",
            pulled.before_last_chunk.load(Ordering::SeqCst)
        );
        assert!(
            pulled.bytes.load(Ordering::SeqCst) < LARGE_LEN as u64,
            "{what}: the source is not drained"
        );
        let captures = stack.hub.hub_captures();
        assert!(token_gets(&captures).is_empty(), "{what}: no token fetch");
        assert!(commits(&captures).is_empty(), "{what}: nothing committed");
        assert_eq!(stack.cas.hits(), 0, "{what}: nothing uploaded");
    }

    let stack = stack().await;
    stack.script(&content, landing_routes(&stack.cas));
    stack
        .copy(
            bucket_address(BUCKET_SOURCE),
            repo_address(DEST_PATH),
            CopyOptions {
                if_dest: IfDestExists::Fail,
                message: Some("Bring the weights over\n\nfrom the bucket".into()),
                ..CopyOptions::default()
            },
        )
        .await
        .expect("the guarded copy lands");
    let captures = stack.hub.hub_captures();
    let posted = commits(&captures);
    assert_eq!(posted.len(), 1);
    assert_eq!(
        commit_header(posted[0]),
        json!({
            "summary": "Bring the weights over",
            "description": "from the bucket",
            "parentCommit": HEAD_1,
        }),
        "the message is the commit's summary and description, under the head Fail judged"
    );
}

// === A rename from a Storage Bucket into a repository ===

/// The routes a bucket-to-repository rename of `size` bytes lands on, and
/// the delete of its source after it.
fn rename_routes(cas: &MockCas, size: usize) -> Vec<Route> {
    let mut routes = landing_routes(cas);
    routes.extend(bucket_delete_routes(size as u64));
    routes
}

/// An emulated rename deletes its source only after the commit landed. The
/// layer declines the rename across connections; the wrapper streams the
/// bucket object into the repository and, once `write_stream` answered
/// `Ok`, deletes the bucket object. On the Hub's wire the commit, answered
/// `200`, precedes the bucket's `deleteFile` batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_emulated_rename_deletes_its_source_only_after_the_commit_landed() {
    let _turn = large_run().await;
    let content = random_bytes(4, LARGE_LEN);
    let stack = stack().await;
    stack.script(&content, rename_routes(&stack.cas, LARGE_LEN));

    stack
        .rename(
            bucket_address(BUCKET_SOURCE),
            repo_address(DEST_PATH),
            RenameOptions::default(),
            None,
        )
        .await
        .expect("the rename is emulated");

    {
        let seen = stack.seen.lock().expect("seen");
        assert_eq!(
            seen.renames,
            [Some(ErrorCode::Unsupported)],
            "a rename across connections is declined by the layer"
        );
        assert_eq!(seen.deletes, [bucket_address(BUCKET_SOURCE)]);
    }
    let (slot, body, size_hint, _) = stack.the_write();
    assert_eq!((slot, body), ("write_stream", "stream"));
    assert_eq!(size_hint, Some(LARGE_LEN as u64));

    let captures = stack.hub.hub_captures();
    let order = wire(&captures);
    let at = |request: &str| {
        order
            .iter()
            .position(|seen| seen == request)
            .unwrap_or_else(|| panic!("{request} was not sent: {order:?}"))
    };
    let commit_at = at(&format!("POST {COMMIT}"));
    let delete_at = at(&format!("POST {BUCKET_BATCH}"));
    assert!(
        commit_at < delete_at,
        "the source is deleted only after the commit was answered: {order:?}"
    );
    let posted = commits(&captures);
    assert_eq!(posted.len(), 1);
    assert_eq!(
        commit_line(posted[0]),
        lfs_file_line(&sha256_hex(&content), LARGE_LEN)
    );
    let deleted = requests(&captures, "POST", BUCKET_BATCH);
    assert_eq!(deleted.len(), 1, "one batch: the source's delete");
    assert_eq!(
        ndjson_lines(deleted[0]),
        [json!({ "type": "deleteFile", "path": BUCKET_SOURCE })]
    );
    assert_eq!(
        json_body(requests(&captures, "POST", BUCKET_PATHS_INFO)[0]),
        json!({ "paths": [BUCKET_SOURCE] }),
        "the delete looks its source up"
    );
}

/// An emulated rename keeps its source when the write does not answer
/// `Ok`. The commit is refused because the store does not hold the object
/// (`Transient`), its answer is lost under `Fail` (`CommitAmbiguous`), the
/// branch moves three times under `Fail` (`Conflict`), a push hook crashes
/// (`InvalidArgument`), and the caller cancels during the upload
/// (`Cancelled`). In each the rename returns that answer and the bucket
/// sees no batch: its object is not deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_emulated_rename_keeps_its_source_when_the_write_does_not_answer_ok() {
    let _turn = large_run().await;
    let unguarded = RenameOptions::default;
    let exclusive = || RenameOptions {
        if_dest: IfDestExists::Fail,
        ..RenameOptions::default()
    };
    type Script = Box<dyn Fn(&MockCas) -> Vec<Route>>;
    let cases: Vec<(&str, RenameOptions, Script, ErrorCode)> = vec![
        (
            "the store does not hold the object",
            unguarded(),
            Box::new(|cas| {
                replacing(
                    rename_routes(cas, LARGE_LEN),
                    commit_answers(vec![no_object(DEST_PATH)]),
                )
            }),
            ErrorCode::Transient,
        ),
        (
            "the commit answer is lost under Fail",
            exclusive(),
            Box::new(|cas| {
                replacing(
                    rename_routes(cas, LARGE_LEN),
                    commit_answers(vec![unreadable_answer()]),
                )
            }),
            ErrorCode::CommitAmbiguous,
        ),
        (
            "three stale heads under Fail",
            exclusive(),
            Box::new(|cas| {
                let mut routes = replacing(
                    replacing(
                        rename_routes(cas, LARGE_LEN),
                        commit_answers(vec![stale_parent()]),
                    ),
                    moving_head(&[HEAD_1, HEAD_2, HEAD_3]),
                );
                routes.push(absent_at(HEAD_2));
                routes.push(absent_at(HEAD_3));
                routes
            }),
            ErrorCode::Conflict,
        ),
        (
            "a push hook crashes",
            unguarded(),
            Box::new(|cas| {
                replacing(
                    rename_routes(cas, LARGE_LEN),
                    commit_answers(vec![hook_crashed()]),
                )
            }),
            ErrorCode::InvalidArgument,
        ),
    ];
    for (seed, (what, options, script, code)) in (5u64..).zip(cases) {
        let content = random_bytes(seed, LARGE_LEN);
        let stack = stack().await;
        stack.script(&content, script(&stack.cas));

        let error = stack
            .rename(
                bucket_address(BUCKET_SOURCE),
                repo_address(DEST_PATH),
                options,
                None,
            )
            .await
            .expect_err("the write did not answer Ok");

        assert_eq!(error.code(), code, "{what}: {error:?}");
        let (slot, body, _, _) = stack.the_write();
        assert_eq!((slot, body), ("write_stream", "stream"), "{what}");
        assert!(
            !commits(&stack.hub.hub_captures()).is_empty(),
            "{what}: the upload was made and a commit sent"
        );
        assert_eq!(
            stack.bucket_batches(),
            0,
            "{what}: the source is not deleted"
        );
        assert!(
            stack.seen.lock().expect("seen").deletes.is_empty(),
            "{what}: the wrapper asked for no delete"
        );
    }

    // A cancel during the upload: the source cancels the rename once the
    // layer has pulled twelve mebibytes of it, past the read-ahead.
    let cancel = CancellationToken::new();
    let stack = stack_with(Staging {
        cancel_after: Some((12 * MIB as u64, cancel.clone())),
        ..Staging::default()
    })
    .await;
    let content = random_bytes(9, 24 * MIB);
    stack.script(&content, rename_routes(&stack.cas, content.len()));

    let error = stack
        .rename(
            bucket_address(BUCKET_SOURCE),
            repo_address(DEST_PATH),
            RenameOptions::default(),
            Some(cancel),
        )
        .await
        .expect_err("a cancelled rename does not land");

    assert_eq!(error.code(), ErrorCode::Cancelled, "{error:?}");
    let captures = stack.hub.hub_captures();
    assert!(commits(&captures).is_empty(), "nothing is committed");
    assert_eq!(stack.bucket_batches(), 0, "the source is not deleted");
    assert!(stack.seen.lock().expect("seen").deletes.is_empty());
    assert!(
        stack
            .cas
            .captures()
            .iter()
            .all(|capture| !capture.path.ends_with("/shards")),
        "a cancelled upload registers nothing"
    );
}

// === `Unsupported` after the source was read ===

/// A Hub refusal of an emulated transfer is never `Unsupported` once the
/// source was read. With the commit answered `413` after the upload, and
/// with `preupload` answered `405` after the read-ahead, the copy answers
/// `Internal`: an `Unsupported` there would say the write was not performed
/// by this layer, to a wrapper that has already read the source and to the
/// caller behind it.
///
/// The other half: an error the source itself yields keeps its code. A
/// source whose read stream fails with `Unsupported` at its second chunk
/// makes the copy answer `Unsupported`, as the source gave it, with nothing
/// committed. That is the one case in which an emulated transfer answers
/// `Unsupported` after a read: the statement is the source's about its own
/// read, not the destination's about the write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hub_refusal_of_an_emulated_transfer_is_never_unsupported_after_the_source_was_read() {
    let _turn = large_run().await;
    type Script = Box<dyn Fn(&MockCas) -> Vec<Route>>;
    let cases: Vec<(&str, Script, &str, usize)> = vec![
        (
            "the commit answered 413",
            Box::new(|cas| {
                replacing(
                    landing_routes(cas),
                    commit_answers(vec![status_answer(413)]),
                )
            }),
            "Hugging Face refused the request as too large (HTTP 413)",
            1,
        ),
        (
            "preupload answered 405",
            Box::new(|cas| {
                replacing(
                    landing_routes(cas),
                    preupload_answers(vec![status_answer(405)]),
                )
            }),
            "Hugging Face method not allowed",
            0,
        ),
    ];
    for (seed, (what, script, table_sentence, commits_sent)) in (10u64..).zip(cases) {
        let content = random_bytes(seed, LARGE_LEN);
        let stack = stack().await;
        stack.script(&content, script(&stack.cas));

        let error = stack
            .copy(
                bucket_address(BUCKET_SOURCE),
                repo_address(DEST_PATH),
                CopyOptions::default(),
            )
            .await
            .expect_err("the Hub refused");

        assert_ne!(error.code(), ErrorCode::Unsupported, "{what}: {error:?}");
        assert_eq!(error.code(), ErrorCode::Internal, "{what}: {error:?}");
        assert_eq!(
            error.message(),
            format!(
                "Hugging Face answered a streamed write, after its stream was read, with a \
                 refusal this plugin does not expect there ({table_sentence})"
            ),
            "{what}"
        );
        assert!(
            !format!("{error:?}").contains(SECRET_TEXT),
            "{what}: {error:?}"
        );
        let (slot, body, _, pulled) = stack.the_write();
        assert_eq!((slot, body), ("write_stream", "stream"), "{what}");
        assert!(
            pulled.asks.load(Ordering::SeqCst) > 0,
            "{what}: the source was read"
        );
        assert_eq!(
            commits(&stack.hub.hub_captures()).len(),
            commits_sent,
            "{what}"
        );
    }

    // The source's own `Unsupported`, at its second chunk.
    let failing = bucket_address("data/failing.bin");
    let source_error = Error::new(ErrorCode::Unsupported, "this source cannot be read further");
    let stack = stack_with(Staging {
        stand_in: Some(StandInSource {
            address: failing.clone(),
            items: vec![Ok(vec![7u8; MIB]), Err(source_error.clone())],
        }),
        ..Staging::default()
    })
    .await;
    stack.hub.script_hub(landing_routes(&stack.cas));

    let error = stack
        .copy(failing, repo_address(DEST_PATH), CopyOptions::default())
        .await
        .expect_err("the source failed");

    assert_eq!(
        error.code(),
        ErrorCode::Unsupported,
        "the source's own code: {error:?}"
    );
    assert_eq!(error.message(), "this source cannot be read further");
    let (slot, body, _, pulled) = stack.the_write();
    assert_eq!((slot, body), ("write_stream", "stream"));
    assert_eq!(
        pulled.bytes.load(Ordering::SeqCst),
        MIB as u64,
        "the layer pulled the chunk before the error"
    );
    assert_eq!(
        stack.hub.hub_hits(),
        0,
        "nothing is sent, nothing committed"
    );
    assert_eq!(stack.cas.hits(), 0);
}

// === A root that does not write ===

/// An emulated copy into a root that does not write is refused with zero
/// pulls. A `read_only` repository root does not advertise
/// `supports_write_stream`, so the wrapper reads the source into memory and
/// takes the buffered slot, where the layer answers `Unsupported` in the
/// root's own words; no request reaches the repository. `write_stream`
/// called on that root directly answers the same, and its stream is never
/// asked for a chunk.
#[tokio::test]
async fn an_emulated_copy_into_a_root_that_does_not_write_is_refused_with_zero_pulls() {
    const READ_ONLY: &str = "this huggingface connection is configured read_only";
    let content = random_bytes(12, 4096);
    let stack = stack_with(Staging {
        repo_config: vec![("read_only", ConfigValue::Bool(true))],
        ..Staging::default()
    })
    .await;
    stack.script(&content, landing_routes(&stack.cas));
    let root = stack
        .layer
        .root_info_for(&repo_address(""), &Extensions::default(), None)
        .await
        .expect("the repository root");
    assert!(
        !root.capabilities.supports_write && !root.capabilities.supports_write_stream,
        "a read_only root advertises neither write slot"
    );

    let error = stack
        .copy(
            bucket_address(BUCKET_SOURCE),
            repo_address(DEST_PATH),
            CopyOptions::default(),
        )
        .await
        .expect_err("a read_only root takes no write");

    assert_eq!(error.code(), ErrorCode::Unsupported, "{error:?}");
    assert_eq!(error.message(), READ_ONLY);
    let (slot, body, _, _) = stack.the_write();
    assert_eq!(
        (slot, body),
        ("write", "bytes"),
        "the wrapper takes its buffered branch for a root without write_stream"
    );
    assert_eq!(
        wire(&stack.hub.hub_captures()),
        [format!("GET {BUCKET_RESOLVE}")],
        "the source was read; nothing reached the repository"
    );

    let asks = Arc::new(AtomicUsize::new(0));
    let (held, dropped) = tokio::sync::oneshot::channel::<()>();
    let counted = asks.clone();
    let body = Body::Stream(BodyStream::from_iter(std::iter::from_fn(
        move || -> Option<Result<Vec<u8>>> {
            let _held = &held;
            counted.fetch_add(1, Ordering::SeqCst);
            panic!("the body stream was pulled")
        },
    )));
    let error = stack
        .layer
        .write_stream(
            Request::new(WriteRequest {
                address: repo_address(DEST_PATH),
                body,
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .expect_err("a read_only root takes no streamed write");
    assert_eq!(error.code(), ErrorCode::Unsupported, "{error:?}");
    assert_eq!(error.message(), READ_ONLY);
    // The sender goes with the stream, so the receiver resolves with an error.
    let _ = tokio::time::timeout(Duration::from_secs(10), dropped)
        .await
        .expect("the refusal dropped the body stream");
    assert_eq!(asks.load(Ordering::SeqCst), 0, "the stream is never asked");
    assert_eq!(
        stack.hub.hub_hits(),
        1,
        "no request beyond the source's read"
    );
    assert_eq!(stack.cas.hits(), 0);
}
