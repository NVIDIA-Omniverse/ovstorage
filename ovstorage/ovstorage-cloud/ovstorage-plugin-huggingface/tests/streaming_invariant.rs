// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Per-seam `streaming_invariant` tests for the Hugging Face layer's
//! streamed write bodies.
//!
//! A root that does not write is no seam at all. A repository connection
//! that is anonymous, `read_only`, or pinned to a commit or a `refs/` name
//! advertises `supports_write_stream = false`, and the honest answer to a
//! `Body::Stream` there is `Unsupported`, given on `write` and on
//! `write_stream` alike before a single chunk is pulled: never a spool to
//! memory or disk that would present as streaming under a name that says
//! so.
//!
//! A root that writes is a real seam on both slots. A tokened repository
//! root on a branch and a tokened bucket root advertise
//! `supports_write_stream`, and a stream is fed to hf-xet chunk by chunk: a
//! bucket's from its first chunk, a repository's once it has outrun the
//! read-ahead. What bounds the bytes a streamed write holds is hf-xet's
//! upload window: the client takes no more of the stream once its upload
//! slots are held by xorbs the store has not acknowledged and one more xorb
//! waits for a slot. The held tests of both seams hold the store's xorb
//! answers ([`MockCas::hold_xorb_uploads`]) under a stream of more new
//! content than that window, and observe how far the stream was pulled. The
//! chunks a repository's read-ahead pulled are the first ones hf-xet is
//! fed, so they sit inside the window and the bound is the bucket's.
//!
//! The bucket seam holds a store that takes each xorb in one request. The
//! repository seam holds one that grants each xorb an upload to a URL it
//! names, the route the Hub's store was observed to serve, and what is held
//! there is the upload to the grant's URL. While it is held, a repository
//! write has sent `preupload`, the two reads of its destination and the
//! token fetch, and nothing else: no Git LFS batch and no commit.
//!
//! The recorder sits inside the stream itself, so an observation IS a pull:
//! an arrival is the test's own iterator producing a chunk, and a release is
//! the store acknowledging a xorb. The shared invariant helper then proves
//! a root that does not write saw zero chunks and held zero bytes in flight,
//! and that neither seam ever held more than the window pulled and
//! unacknowledged. The same assertion fails on a stream that is collected
//! before it is fed, which each seam's counter-test shows.
//!
//! The held tests each move up to 320 MiB through a mock store, so they
//! run one at a time ([`run_alone`]), each on a one-worker runtime of its
//! own: the shape of the plugin's.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ovstorage_plugin::{
    Body, BodyStream, CancellationToken, ConfigValue, ErrorCode, Extensions, LayerHandle, Request,
    Result, WriteOptions, WriteRequest, WriteResult,
};
use ovstorage_plugin_test::streaming::{
    DEFAULT_CHUNK_SIZE, DEFAULT_NUM_CHUNKS, StreamingRecorder, assert_streaming_invariants,
};
use ovstorage_plugin_test::{CapturedRequest, Route};
use serde_json::json;
use sha2::Digest as _;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

mod support;
use support::mock_cas::{MockCas, XorbHold};
use support::mock_hub::{
    BUCKET_BATCH, BUCKET_PATHS_INFO, BUCKET_WRITE_TOKEN, MockHub, batch_accepted_route,
    bucket_address, bucket_layer, far_future_exp, json_response, ndjson_lines, repo_address,
    repo_layer, repo_layer_with, route_json, write_token_json, write_token_route,
};
use support::repo_hub::{
    COMMIT, COMMIT_OID, HEAD_1, LFS_BATCH, PREUPLOAD, REVISION, XET_WRITE_TOKEN, absent_at,
    classified, commit_answers, head, landed, paths_info_at, preupload_answers, wire, xet_token,
    xet_token_answers,
};

const TOKEN: &str = "hf_tok";
const FILE_PATH: &str = "weights/model.bin";
/// The CAS token the scripted write-token answers hand out.
const CAS_TOKEN: &str = "cas-secret-token";

// === The repository roots that do not write ===

/// The 64 MiB test body as a stream that records every pull: each chunk is
/// built, counted and recorded only when the consumer asks for it, so a
/// refusal that precedes the first pull leaves the recorder empty and the
/// counter at zero.
fn recording_stream(recorder: Arc<StreamingRecorder>, pulls: Arc<AtomicUsize>) -> BodyStream {
    BodyStream::from_iter((0..DEFAULT_NUM_CHUNKS).map(move |index| {
        pulls.fetch_add(1, Ordering::SeqCst);
        recorder.record_arrival(DEFAULT_CHUNK_SIZE);
        Ok(vec![index as u8; DEFAULT_CHUNK_SIZE])
    }))
}

fn stream_request(recorder: &Arc<StreamingRecorder>, pulls: &Arc<AtomicUsize>) -> WriteRequest {
    WriteRequest {
        address: repo_address(FILE_PATH),
        body: Body::Stream(recording_stream(recorder.clone(), pulls.clone())),
        options: WriteOptions::default(),
    }
}

/// The slot answered `Unsupported` in the root's own words `sentence`, the
/// stream was never pulled, nothing was held in flight, and no request
/// reached the Hub or the store.
fn assert_refused_before_a_pull(
    what: &str,
    sentence: &str,
    outcome: Result<WriteResult>,
    recorder: &StreamingRecorder,
    pulls: &AtomicUsize,
    hub: &MockHub,
) {
    let err = outcome.expect_err("a streamed body is refused");
    assert_eq!(err.code(), ErrorCode::Unsupported, "{what}: {err:?}");
    assert_eq!(err.message(), sentence, "{what}");
    assert_eq!(
        pulls.load(Ordering::SeqCst),
        0,
        "{what}: the refusal precedes the first pull"
    );
    assert_streaming_invariants(recorder, 0, Duration::ZERO, Some(0));
    assert_eq!(hub.hub_hits(), 0, "{what}: no request reaches the Hub");
    assert_eq!(hub.store_hits(), 0, "{what}: no request reaches the store");
}

/// A commit sha a connection can be pinned to.
const PINNED_SHA: &str = "1111111111111111111111111111111111111111";

/// A repository root that does not write refuses a `Body::Stream` with
/// `Unsupported`, in the root's own words, before pulling a chunk and
/// before any request, on `write` and on `write_stream` alike: an anonymous
/// connection, a `read_only` one, one pinned to a commit and one pinned to
/// a `refs/` name. None of them advertises `supports_write_stream`, and
/// that is exactly what the two slots do.
#[tokio::test]
async fn a_stream_is_refused_before_a_pull_on_a_root_that_does_not_write() {
    let roots = [
        (
            "anonymous",
            None,
            Vec::new(),
            "this huggingface connection was added without a token, so it cannot write",
        ),
        (
            "read_only",
            Some(TOKEN),
            vec![("read_only", ConfigValue::Bool(true))],
            "this huggingface connection is configured read_only",
        ),
        (
            "a commit sha",
            Some(TOKEN),
            vec![("revision", ConfigValue::String(PINNED_SHA.into()))],
            "this huggingface connection serves an immutable commit; commits need a branch",
        ),
        (
            "a refs/ name",
            Some(TOKEN),
            vec![("revision", ConfigValue::String("refs/pr/1".into()))],
            "this huggingface connection serves a git ref the Hub does not commit onto",
        ),
    ];
    for (what, token, config, sentence) in roots {
        let hub = MockHub::start();
        let layer = repo_layer_with(&hub, token, config).await;
        // Scripted after the add, so a tokened add's whoami verify does not count.
        hub.script_hub(Vec::new());

        let root = layer
            .root_info_for(&repo_address(""), &Extensions::default(), None)
            .await
            .unwrap();
        assert!(
            !root.capabilities.supports_write && !root.capabilities.supports_write_stream,
            "{what}: the root advertises neither write slot"
        );

        let recorder = Arc::new(StreamingRecorder::new());
        let pulls = Arc::new(AtomicUsize::new(0));
        let outcome = layer
            .write(Request::new(stream_request(&recorder, &pulls)), None)
            .await;
        assert_refused_before_a_pull(
            &format!("{what}: write"),
            sentence,
            outcome,
            &recorder,
            &pulls,
            &hub,
        );

        let recorder = Arc::new(StreamingRecorder::new());
        let pulls = Arc::new(AtomicUsize::new(0));
        let outcome = layer
            .write_stream(Request::new(stream_request(&recorder, &pulls)), None)
            .await;
        assert_refused_before_a_pull(
            &format!("{what}: write_stream"),
            sentence,
            outcome,
            &recorder,
            &pulls,
            &hub,
        );
    }
}

// === The seams that write ===

/// The root a held stream is written through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seam {
    /// A tokened Storage Bucket, against a store that takes each xorb in
    /// one request.
    Bucket,
    /// A tokened repository on a branch, against a store that grants each
    /// xorb an upload to a URL it names.
    Repository,
}

/// hf-xet cuts a xorb before it would pass 64 MiB of new content
/// (`MAX_XORB_BYTES`).
const XORB: usize = 64 * 1024 * 1024;
/// hf-xet starts a connection with two concurrent xorb uploads
/// (`ac_initial_upload_concurrency`) and raises that only once the
/// connection has completed one upload
/// (`ac_num_transmissions_required_for_adjustment`). A stream held from its
/// first xorb on a connection that has not written before therefore sees
/// exactly two. The held stream MUST be the first write on its connection:
/// after one completed upload of 20 MB the client raises its concurrency on
/// upload progress alone, and the window is wider.
const INITIAL_UPLOADS: usize = 2;
/// The plugin queues two chunks between its puller and hf-xet.
const QUEUED: usize = 2;
/// The size of each chunk the test's stream yields: 4 MiB.
const CHUNK: usize = DEFAULT_CHUNK_SIZE;
/// How many chunks the stream yields: 320 MiB of new content, 108 MiB more
/// than [`WINDOW`], so a write that collects its stream cannot stay under
/// the bound.
const CHUNKS: usize = 80;
/// The most a streamed write can have pulled and not had acknowledged by the
/// store: the uploads in flight, the xorb waiting for an upload slot, and
/// the chunks in the pipeline (one whose `write` returned past the last cut,
/// one inside `write`, the queue, one in the puller's hand). 212 MiB, 53
/// chunks.
///
/// With every xorb answer withheld on a fresh connection the two initial
/// slots are taken by the first two xorbs, the third cut waits for a slot,
/// and the `write` after it waits behind that cut. A xorb is cut before it
/// would pass 64 MiB, which leaves it at most one content-defined chunk
/// (128 KiB) short, so the chunk that triggers the third cut starts within
/// 384 KiB below 192 MiB and ends in the stream's chunk 48 or 49: at most 49
/// of the stream's chunks have been written and returned.
const WINDOW: usize = (INITIAL_UPLOADS + 1) * XORB + (QUEUED + 3) * CHUNK;
/// The stamps of [`stamped_chunk`] sit this far apart: half of hf-xet's
/// smallest content-defined chunk (8 KiB), so every such chunk carries at
/// least one whole stamp.
const STAMP_STRIDE: usize = 4096;
/// How long a test waits for an event the write must produce.
const EVENT_BACKSTOP: Duration = Duration::from_secs(60);
/// How long a held run waits for the stream to reach the window's last
/// chunk before it takes the stream as stalled one chunk short of it.
const STALL_WAIT: Duration = Duration::from_secs(2);
/// How long a stalled stream is watched for a pull past the window.
const QUIET_WINDOW: Duration = Duration::from_millis(200);
/// How long a test waits for a write to return once nothing holds it.
const WRITE_BACKSTOP: Duration = Duration::from_secs(120);

/// Serialises the tests that move a large stream. libtest runs the tests of
/// one binary in parallel, and overlapping 320 MiB streams with their mock
/// stores would cost over a gibibyte and contend for the CPU the timing of
/// the held runs depends on. A tokio mutex, since the counter-test panics
/// while holding it and a `std` mutex would poison.
static HELD_RUNS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Run `test` to its end with no other large-stream test running, on a
/// runtime with one worker: the shape of the plugin's own, so a write
/// spawned by the test is polled where a slot's future is. The runtime is
/// built and dropped under the lock, so everything hf-xet still holds for a
/// stream that failed or was cancelled is gone before the next test starts.
fn run_alone(test: impl Future<Output = ()>) {
    let _serial = HELD_RUNS.blocking_lock();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a one-worker runtime builds");
    runtime.block_on(test);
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

/// Chunk `index` of the test's stream: a copy of `base` stamped every
/// [`STAMP_STRIDE`] bytes with the chunk's index and the stamp's offset.
/// Every content-defined chunk hf-xet cuts from the stream therefore carries
/// a stamp no other carries, so nothing deduplicates and every byte is new
/// content, while producing a chunk costs one copy.
fn stamped_chunk(base: &[u8], index: usize) -> Vec<u8> {
    let mut chunk = base.to_vec();
    for offset in (0..chunk.len()).step_by(STAMP_STRIDE) {
        chunk[offset..offset + 8].copy_from_slice(&(index as u64).to_le_bytes());
        chunk[offset + 8..offset + 16].copy_from_slice(&(offset as u64).to_le_bytes());
    }
    chunk
}

/// What the test's stream reports from inside its iterator.
struct Probe {
    /// Records each chunk as an arrival when the iterator produces it.
    recorder: Arc<StreamingRecorder>,
    /// The count of chunks produced so far.
    pulled: watch::Sender<usize>,
    /// Owned by the stream's closure and dropped with it: the receiver
    /// resolves when the stream goes, and not before.
    dropped: oneshot::Sender<()>,
}

/// What the test keeps to observe a stream it handed to a write.
struct Watch {
    recorder: Arc<StreamingRecorder>,
    pulled: watch::Receiver<usize>,
    /// Resolves when the stream is dropped: its closure owns the sender.
    dropped: oneshot::Receiver<()>,
}

impl Watch {
    /// How many chunks the stream has produced.
    fn pulls(&self) -> usize {
        *self.pulled.borrow()
    }

    /// Wait until the stream has produced `count` chunks, for at most
    /// `limit`; whether it did.
    async fn wait_pulled(&mut self, count: usize, limit: Duration) -> bool {
        matches!(
            tokio::time::timeout(limit, self.pulled.wait_for(|pulled| *pulled >= count)).await,
            Ok(Ok(_))
        )
    }
}

fn probe() -> (Probe, Watch) {
    let recorder = Arc::new(StreamingRecorder::new());
    let (pulled, pulls) = watch::channel(0usize);
    let (held, dropped) = oneshot::channel();
    (
        Probe {
            recorder: recorder.clone(),
            pulled,
            dropped: held,
        },
        Watch {
            recorder,
            pulled: pulls,
            dropped,
        },
    )
}

/// The 320 MiB held test body: [`CHUNKS`] chunks of [`CHUNK`] bytes, each
/// built, recorded as an arrival and counted only when the consumer pulls
/// it. The stream's closure owns the probe's drop sender, so
/// [`Watch::dropped`] resolves when the stream is dropped and no earlier.
fn held_stream(probe: Probe) -> BodyStream {
    let base = random_bytes(1, CHUNK);
    let Probe {
        recorder,
        pulled,
        dropped,
    } = probe;
    BodyStream::from_iter((0..CHUNKS).map(move |index| {
        // A closure captures only what it names: naming the sender moves it
        // into the stream, where it lives until the stream is dropped.
        let _held = &dropped;
        let chunk = stamped_chunk(&base, index);
        recorder.record_arrival(chunk.len());
        pulled.send_modify(|pulled| *pulled += 1);
        Ok(chunk)
    }))
}

/// `stream` as a consumer that collects would see it: the first pull drains
/// the whole stream into memory, and the chunks are then replayed in order.
fn collected(mut stream: BodyStream) -> BodyStream {
    let mut drained: Option<std::vec::IntoIter<Result<Vec<u8>>>> = None;
    BodyStream::from_iter(std::iter::from_fn(move || {
        drained
            .get_or_insert_with(|| {
                let mut chunks = Vec::new();
                while let Some(chunk) = stream.next_chunk() {
                    chunks.push(chunk);
                }
                chunks.into_iter()
            })
            .next()
    }))
}

/// `POST paths-info` answering an empty array: the read-back finds nothing,
/// so a write reports the facts it committed.
fn absent() -> Route {
    route_json("POST", BUCKET_PATHS_INFO, 200, &json!([]))
}

/// The captured batch POSTs, in wire order.
fn batches(captures: &[CapturedRequest]) -> Vec<&CapturedRequest> {
    captures
        .iter()
        .filter(|capture| capture.method == "POST" && capture.path == BUCKET_BATCH)
        .collect()
}

fn token_gets(captures: &[CapturedRequest]) -> usize {
    captures
        .iter()
        .filter(|capture| capture.method == "GET" && capture.path == BUCKET_WRITE_TOKEN)
        .count()
}

/// How many captured requests are `method` to exactly `path`.
fn hits(captures: &[CapturedRequest], method: &str, path: &str) -> usize {
    captures
        .iter()
        .filter(|capture| capture.method == method && capture.path == path)
        .count()
}

/// The captured repository commit POSTs, in wire order.
fn commits(captures: &[CapturedRequest]) -> Vec<&CapturedRequest> {
    captures
        .iter()
        .filter(|capture| capture.method == "POST" && capture.path == COMMIT)
        .collect()
}

/// The body length of every xorb upload the store has read in full, on
/// either route: the direct `POST`, or the upload to a grant's URL.
fn xorb_uploads(cas: &MockCas) -> Vec<usize> {
    cas.captures()
        .iter()
        .filter(|capture| capture.is("POST", "/v1/xorbs/") || capture.is_grant_upload())
        .map(|capture| capture.body_len)
        .collect()
}

/// How many shard registrations have reached the store.
fn shard_registrations(cas: &MockCas) -> usize {
    cas.captures()
        .iter()
        .filter(|capture| capture.path.ends_with("/shards"))
        .count()
}

/// Spawn `write_stream` of `body` to [`FILE_PATH`] on `seam`'s root onto
/// the runtime's worker, where a slot's future is polled.
fn spawn_write_stream(
    seam: Seam,
    layer: &LayerHandle,
    body: BodyStream,
    cancel: Option<CancellationToken>,
) -> JoinHandle<Result<WriteResult>> {
    let layer = layer.clone();
    let address = match seam {
        Seam::Bucket => bucket_address(FILE_PATH),
        Seam::Repository => repo_address(FILE_PATH),
    };
    tokio::spawn(async move {
        layer
            .write_stream(
                Request::new(WriteRequest {
                    address,
                    body: Body::Stream(body),
                    options: WriteOptions::default(),
                }),
                cancel,
            )
            .await
    })
}

/// A store, a layer with one tokened connection, and the Hub scripted for
/// one write that lands, for `seam`. A bucket's store takes each xorb in
/// one request; a repository's grants each xorb an upload, as the Hub's
/// store was observed to. The repository script is `preupload` classing
/// the path, the head with nothing at the path, the write token, a commit
/// that lands and a read-back that finds nothing.
async fn connect(seam: Seam, hub: &MockHub) -> (MockCas, LayerHandle) {
    match seam {
        Seam::Bucket => {
            let cas = MockCas::start();
            let layer = bucket_layer(hub, Some(TOKEN)).await;
            hub.script_hub(vec![
                write_token_route(cas.url(), far_future_exp(), CAS_TOKEN),
                batch_accepted_route(),
                absent(),
            ]);
            (cas, layer)
        }
        Seam::Repository => {
            let cas = MockCas::start_with_xorb_grants();
            let layer = repo_layer(hub, Some(TOKEN)).await;
            hub.script_hub(vec![
                preupload_answers(vec![classified(FILE_PATH, HEAD_1)]),
                head(HEAD_1),
                absent_at(HEAD_1),
                xet_token_answers(vec![xet_token(cas.url(), far_future_exp(), CAS_TOKEN)]),
                commit_answers(vec![landed()]),
                absent_at(COMMIT_OID),
            ]);
            (cas, layer)
        }
    }
}

/// The Hub's wire of a repository stream past its read-ahead, up to its
/// upload: `preupload`, the head read, the lookup at that head and the
/// token fetch.
fn repository_wire_before_the_upload() -> Vec<String> {
    vec![
        format!("POST {PREUPLOAD}"),
        format!("GET {REVISION}"),
        format!("POST {}", paths_info_at(HEAD_1)),
        format!("GET {XET_WRITE_TOKEN}"),
    ]
}

/// The hf-xet settings the held tests are stated against are the client's
/// defaults, which `HF_XET_*` variables change.
fn assert_no_xet_environment() {
    let steering: Vec<String> = std::env::vars_os()
        .filter_map(|(name, _)| name.into_string().ok())
        .filter(|name| name.starts_with("HF_XET_"))
        .collect();
    assert!(
        steering.is_empty(),
        "these tests state hf-xet's default upload window; unset {steering:?} to run them"
    );
}

/// What a held run had done when the store held two xorbs unanswered, the
/// stream had been pulled far enough to cut a third, and the stream had
/// been given the time to fill the window.
struct Snapshot {
    /// Chunks the stream had produced.
    pulls: usize,
    /// Xorb uploads the store had read in full.
    xorbs_received: usize,
    /// Shard registrations the store had seen.
    shards: usize,
    /// What the Hub had seen of the write that makes it visible: the
    /// batches of a bucket, the commits of a repository.
    registrations: usize,
    /// `preupload` requests the Hub had seen.
    preuploads: usize,
    /// Git LFS batch requests the Hub had seen.
    lfs_batches: usize,
    /// Every request the Hub had seen, in wire order.
    hub_wire: Vec<String>,
}

/// A streamed write stalled against a store that holds every xorb answer.
struct HeldRun {
    hub: MockHub,
    cas: MockCas,
    hold: XorbHold,
    watch: Watch,
    write: JoinHandle<Result<WriteResult>>,
    snapshot: Snapshot,
    /// Keeps the connection, and with it the hf-xet session, for the run.
    _layer: LayerHandle,
}

/// A held run after the store was released and the write returned.
struct Observed {
    hub: MockHub,
    cas: MockCas,
    recorder: Arc<StreamingRecorder>,
    snapshot: Snapshot,
    result: Result<WriteResult>,
}

/// Start a streamed write of [`held_stream`], passed through `adapt`, on a
/// new connection of `seam` whose store holds every xorb answer, and wait
/// for the two events that say the write has stalled at the store: two xorb
/// uploads read in full and unanswered, and a stream pulled far enough for
/// the third xorb to have been cut. The stream is then given the time to
/// fill the window and is watched for a pull past it; the snapshot is taken
/// after that.
async fn start_held_stream(
    seam: Seam,
    adapt: fn(BodyStream) -> BodyStream,
    cancel: Option<CancellationToken>,
) -> HeldRun {
    assert_no_xet_environment();
    let hub = MockHub::start();
    // A new connection, so a new upload-concurrency controller: nothing may
    // be written through this layer before the held stream, or the window is
    // wider than `INITIAL_UPLOADS` states.
    let (cas, layer) = connect(seam, &hub).await;
    let root_address = match seam {
        Seam::Bucket => bucket_address(""),
        Seam::Repository => repo_address(""),
    };
    let root = layer
        .root_info_for(&root_address, &Extensions::default(), None)
        .await
        .unwrap();
    assert!(
        root.capabilities.supports_write_stream,
        "the seam under test is advertised"
    );

    let hold = cas.hold_xorb_uploads();
    let (probe, mut watch) = probe();
    let released = probe.recorder.clone();
    cas.on_xorb_answered(move |body_len| released.record_release(body_len));
    let write = spawn_write_stream(seam, &layer, adapt(held_stream(probe)), cancel);

    hold.wait_held(INITIAL_UPLOADS).await;
    // The third xorb cannot be cut before three times 64 MiB, less what the
    // three cuts leave short of it, has been written: inside chunk 48.
    let cut = (INITIAL_UPLOADS + 1) * XORB / CHUNK;
    assert!(
        watch.wait_pulled(cut, EVENT_BACKSTOP).await,
        "the stream was pulled {} times within {EVENT_BACKSTOP:?}, short of the {cut} that cut a \
         third xorb",
        watch.pulls()
    );
    // The last chunk the window admits is pulled only once the write has
    // taken the chunk whose `write` waits for an upload slot. A stream that
    // stalls one chunk short is as blocked, so the expiry is not a failure.
    watch.wait_pulled(WINDOW / CHUNK, STALL_WAIT).await;
    // A write that holds more than the window pulls past it while the store
    // is silent, and that pull arrives inside this window.
    watch.wait_pulled(WINDOW / CHUNK + 1, QUIET_WINDOW).await;
    let captures = hub.hub_captures();
    let snapshot = Snapshot {
        pulls: watch.pulls(),
        xorbs_received: xorb_uploads(&cas).len(),
        shards: shard_registrations(&cas),
        registrations: match seam {
            Seam::Bucket => batches(&captures).len(),
            Seam::Repository => commits(&captures).len(),
        },
        preuploads: hits(&captures, "POST", PREUPLOAD),
        lfs_batches: hits(&captures, "POST", LFS_BATCH),
        hub_wire: wire(&captures),
    };
    HeldRun {
        hub,
        cas,
        hold,
        watch,
        write,
        snapshot,
        _layer: layer,
    }
}

/// A held run to its end: the stall, the snapshot, then the store released
/// and the write awaited.
async fn drive_held_stream(seam: Seam, adapt: fn(BodyStream) -> BodyStream) -> Observed {
    let run = start_held_stream(seam, adapt, None).await;
    run.hold.release();
    let result = tokio::time::timeout(WRITE_BACKSTOP, run.write)
        .await
        .expect("the write returns once the store answers")
        .expect("the write task ends");
    Observed {
        hub: run.hub,
        cas: run.cas,
        recorder: run.watch.recorder,
        snapshot: run.snapshot,
        result,
    }
}

/// A streamed bucket write holds at most hf-xet's upload window. With the
/// store holding every xorb answer, a 320 MiB stream of new content is
/// pulled no further than [`WINDOW`] and is not drained; the store has read
/// exactly the two xorbs the connection's initial concurrency allows, before
/// any shard registration and any batch, so xorbs leave while the stream is
/// still being fed. Once the store answers, the write lands with the size
/// hf-xet counted and one `addFile` line, every byte of the stream reached
/// the store as new content, and the bytes pulled and not yet acknowledged
/// never passed the window.
#[test]
fn a_streamed_bucket_write_holds_at_most_the_xet_window() {
    run_alone(async {
        let observed = drive_held_stream(Seam::Bucket, std::convert::identity).await;

        let snapshot = &observed.snapshot;
        assert!(
            snapshot.pulls <= WINDOW / CHUNK,
            "with the store silent the stream was pulled {} times, past the window of {} chunks",
            snapshot.pulls,
            WINDOW / CHUNK
        );
        assert!(
            snapshot.pulls < CHUNKS,
            "the stream is not drained while the store is silent"
        );
        assert_eq!(
            snapshot.xorbs_received, INITIAL_UPLOADS,
            "the store read exactly the uploads the initial concurrency allows"
        );
        assert_eq!(snapshot.shards, 0, "xorbs leave before the commit");
        assert_eq!(
            snapshot.registrations, 0,
            "nothing reaches the bucket mid-stream"
        );
        assert_eq!(
            snapshot.hub_wire,
            [format!("GET {BUCKET_WRITE_TOKEN}")],
            "a bucket write has fetched its token and nothing else"
        );
        assert_eq!(
            (snapshot.preuploads, snapshot.lfs_batches),
            (0, 0),
            "a bucket write classifies nothing and batches nothing"
        );

        let result = observed.result.expect("the write lands once released");
        assert_eq!(result.info.size, Some((CHUNKS * CHUNK) as u64));
        let captures = observed.hub.hub_captures();
        let posted = batches(&captures);
        assert_eq!(posted.len(), 1, "one batch for the write");
        let lines = ndjson_lines(posted[0]);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["type"], "addFile");
        assert_eq!(lines[0]["path"], FILE_PATH);
        assert_eq!(
            lines[0]["xetHash"].as_str(),
            result.info.etag.as_deref(),
            "the line names the hash the write reports"
        );
        let uploaded: usize = xorb_uploads(&observed.cas).iter().sum();
        assert!(
            uploaded >= CHUNKS * CHUNK,
            "nothing of the stream deduplicated: {uploaded} xorb bytes for {} stream bytes",
            CHUNKS * CHUNK
        );
        assert_eq!(shard_registrations(&observed.cas), 1, "one commit");

        assert_streaming_invariants(
            &observed.recorder,
            CHUNKS,
            Duration::from_micros(100),
            Some(WINDOW),
        );
    });
}

/// The counter-test: the same run and the same assertion on a stream that
/// is collected before it is fed. The first pull the write makes drains all
/// eighty chunks, so every arrival precedes the first byte the store could
/// acknowledge and the bytes in flight reach the stream's whole 320 MiB.
/// The run itself still completes; the invariant is what fails.
#[test]
#[should_panic(expected = "max in-flight bytes")]
fn a_collected_stream_fails_the_streaming_invariant() {
    run_alone(async {
        let observed = drive_held_stream(Seam::Bucket, collected).await;
        assert_streaming_invariants(
            &observed.recorder,
            CHUNKS,
            Duration::from_micros(100),
            Some(WINDOW),
        );
    });
}

/// A cancel reaches a streamed write that is stalled on the store. With
/// every xorb answer held and the write blocked inside hf-xet behind the
/// third xorb's upload slot, cancelling returns `Cancelled` while the store
/// still holds both uploads and has answered neither: the write does not
/// wait for the store. Nothing is registered and nothing is posted, the
/// stream is not drained, and the puller drops it.
#[test]
fn a_streamed_write_cancelled_against_a_stalled_store_returns_without_it() {
    run_alone(async {
        let cancel = CancellationToken::new();
        let mut run =
            start_held_stream(Seam::Bucket, std::convert::identity, Some(cancel.clone())).await;

        // The last chunk the window admits is pulled only once the write has
        // taken the chunk whose `write` waits for an upload slot. A stream that
        // stalls one chunk short is as blocked, so the expiry is not a failure.
        run.watch
            .wait_pulled(WINDOW / CHUNK, Duration::from_secs(2))
            .await;

        cancel.cancel();
        // The store's own hold lasts far longer than this, so a write that waits
        // for the store's answers cannot return in time.
        let outcome = tokio::time::timeout(Duration::from_secs(30), &mut run.write)
            .await
            .expect("the cancelled write waited for the store")
            .expect("the write task ends");

        let err = outcome.expect_err("a cancelled write does not land");
        assert_eq!(err.code(), ErrorCode::Cancelled, "{err:?}");
        assert_eq!(err.message(), "cancelled during the streamed upload");
        assert_eq!(
            run.hold.held(),
            INITIAL_UPLOADS,
            "the store still holds the uploads it had read"
        );
        assert_eq!(
            run.cas.xorbs_answered(),
            0,
            "the write returned without one answer from the store"
        );
        assert_eq!(
            shard_registrations(&run.cas),
            0,
            "nothing of a cancelled stream is registered"
        );
        assert!(
            batches(&run.hub.hub_captures()).is_empty(),
            "nothing of a cancelled stream reaches the bucket"
        );
        assert!(
            run.watch.pulls() < CHUNKS,
            "the stream was not drained: {} pulls",
            run.watch.pulls()
        );
        // The sender goes with the stream, so the receiver resolves with an error.
        let _ = tokio::time::timeout(Duration::from_secs(10), &mut run.watch.dropped)
            .await
            .expect("the puller dropped the stream after the cancel");

        run.hold.release();
    });
}

/// A store that refuses the write token mid-stream fails the write at a
/// chunk, not at the stream's end. hf-xet reports a failed upload when the
/// next xorb is registered, and the later xorbs can find an upload slot only
/// once an earlier upload has ended, which here it does only by failing: the
/// stream cannot reach its end. The write is `Transient` with the fixed
/// sentence, nothing is registered or posted, and the cached token is
/// dropped, so the next write fetches a fresh one and lands.
#[test]
fn a_store_refusal_met_mid_stream_fails_at_a_chunk_and_drops_the_token() {
    run_alone(async {
        assert_no_xet_environment();
        let hub = MockHub::start();
        let cas = MockCas::start();
        let layer = bucket_layer(&hub, Some(TOKEN)).await;
        cas.refuse_bearer("cas-first");
        hub.script_hub(vec![
            Route::sequence(
                "GET",
                BUCKET_WRITE_TOKEN,
                vec![
                    json_response(
                        200,
                        &write_token_json(cas.url(), far_future_exp(), "cas-first"),
                    ),
                    json_response(
                        200,
                        &write_token_json(cas.url(), far_future_exp(), "cas-second"),
                    ),
                ],
            ),
            batch_accepted_route(),
            absent(),
        ]);

        let (probe, watch) = probe();
        let write = spawn_write_stream(Seam::Bucket, &layer, held_stream(probe), None);
        let err = tokio::time::timeout(WRITE_BACKSTOP, write)
            .await
            .expect("a refused stream returns")
            .expect("the write task ends")
            .expect_err("the store refused the token");

        assert_eq!(err.code(), ErrorCode::Transient, "{err:?}");
        assert_eq!(
            err.message(),
            "the Xet storage upload failed on the network or at the storage service"
        );
        assert!(
            !err.message().contains("cas-first") && !err.message().contains(cas.url()),
            "{}",
            err.message()
        );
        assert!(
            watch.pulls() < CHUNKS,
            "the refusal surfaced at a chunk, before the stream's end: {} pulls",
            watch.pulls()
        );
        assert_eq!(
            shard_registrations(&cas),
            0,
            "nothing of a refused stream is registered"
        );
        let captures = hub.hub_captures();
        assert!(
            batches(&captures).is_empty(),
            "nothing of a refused stream reaches the bucket"
        );
        assert_eq!(token_gets(&captures), 1);

        let landed = tokio::time::timeout(
            WRITE_BACKSTOP,
            layer.write(
                Request::new(WriteRequest {
                    address: bucket_address("weights/next.bin"),
                    body: Body::Bytes(random_bytes(2, 2048)),
                    options: WriteOptions::default(),
                }),
                None,
            ),
        )
        .await
        .expect("the next write returns");
        landed.expect("the next write lands under a fresh token");
        let captures = hub.hub_captures();
        assert_eq!(
            token_gets(&captures),
            2,
            "the refused token is not handed out again"
        );
        assert_eq!(
            batches(&captures).len(),
            1,
            "only the write that landed posted a batch"
        );
    });
}

// === The repository seam ===

/// The lowercase hex SHA-256 of the bytes [`held_stream`] yields, computed
/// by producing its chunks again: an oracle for the `oid` a streamed commit
/// names that is independent of the plugin and of hf-xet.
fn held_stream_sha256() -> String {
    let base = random_bytes(1, CHUNK);
    let mut hasher = sha2::Sha256::new();
    for index in 0..CHUNKS {
        hasher.update(stamped_chunk(&base, index));
    }
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A streamed repository write holds at most hf-xet's upload window, the
/// bucket's bound: the chunks its read-ahead pulled are the first ones
/// hf-xet is fed. With the store holding every upload to a grant's URL, a
/// 320 MiB stream of new content is pulled no further than [`WINDOW`] and
/// is not drained, and the store has read exactly the two xorbs the
/// connection's initial concurrency allows. The Hub has seen `preupload`,
/// the head read, the lookup at that head and the token fetch, and nothing
/// else: no Git LFS batch, no commit and no second classification. Once the
/// store answers, the write lands with the size hf-xet counted and one
/// commit of one `lfsFile` line, whose `oid` is the SHA-256 this test
/// computes over the stream's bytes and the SHA-256 the shard the store
/// received carries; no Git LFS batch is sent at any point; and the bytes
/// pulled and not yet acknowledged never passed the window.
///
/// What the snapshot's zeros prove is limited: an `lfsFile` commit and an
/// LFS batch both need the digest, which exists only at the stream's end,
/// so they fail only for a write that collects its stream before it uploads.
/// That the Hub commit follows the Xet commit is pinned in
/// `repo_stream_writes.rs`, with the shard registration held.
#[test]
fn a_streamed_repository_write_holds_at_most_the_xet_window() {
    run_alone(async {
        let observed = drive_held_stream(Seam::Repository, std::convert::identity).await;

        let snapshot = &observed.snapshot;
        assert!(
            snapshot.pulls <= WINDOW / CHUNK,
            "with the store silent the stream was pulled {} times, past the window of {} chunks",
            snapshot.pulls,
            WINDOW / CHUNK
        );
        assert!(
            snapshot.pulls < CHUNKS,
            "the stream is not drained while the store is silent"
        );
        assert_eq!(
            snapshot.xorbs_received, INITIAL_UPLOADS,
            "the store read exactly the uploads the initial concurrency allows"
        );
        assert_eq!(snapshot.shards, 0, "xorbs leave before the Xet commit");
        assert_eq!(
            snapshot.registrations, 0,
            "no commit reaches the Hub mid-stream"
        );
        assert_eq!(snapshot.lfs_batches, 0, "no LFS batch is sent mid-stream");
        assert_eq!(snapshot.preuploads, 1, "the stream is classified once");
        assert_eq!(
            snapshot.hub_wire,
            repository_wire_before_the_upload(),
            "with the store held the Hub has seen the requests before the upload and no other"
        );

        let result = observed.result.expect("the write lands once released");
        assert_eq!(result.info.size, Some((CHUNKS * CHUNK) as u64));
        let captures = observed.hub.hub_captures();
        let mut landed = repository_wire_before_the_upload();
        landed.push(format!("POST {COMMIT}"));
        landed.push(format!("POST {}", paths_info_at(COMMIT_OID)));
        assert_eq!(
            wire(&captures),
            landed,
            "one commit and its read-back follow"
        );
        let posted = commits(&captures);
        assert_eq!(posted.len(), 1, "one commit for the write");
        let lines = ndjson_lines(posted[0]);
        assert_eq!(lines.len(), 2, "a header and one file line: {lines:?}");
        let digest = held_stream_sha256();
        assert_eq!(
            lines[1],
            json!({ "key": "lfsFile", "value": {
                "path": FILE_PATH,
                "algo": "sha256",
                "oid": digest,
                "size": CHUNKS * CHUNK,
            } }),
            "the commit names the SHA-256 and the size of the bytes the stream yielded"
        );
        assert_eq!(result.info.etag.as_deref(), Some(&*digest));
        let registered = observed.cas.registered_files();
        assert_eq!(registered.len(), 1, "one file in one shard");
        assert_eq!(
            registered[0].sha256.as_deref(),
            Some(&*digest),
            "the shard the store received carries the digest the commit names"
        );
        assert_eq!(registered[0].size, (CHUNKS * CHUNK) as u64);
        assert_eq!(
            hits(&captures, "POST", LFS_BATCH),
            0,
            "a streamed write sends no LFS batch"
        );
        assert!(
            captures
                .iter()
                .all(|capture| !capture.path.contains("/info/lfs/")),
            "nothing reaches the LFS endpoints: {:?}",
            wire(&captures)
        );
        let uploaded: usize = xorb_uploads(&observed.cas).iter().sum();
        assert!(
            uploaded >= CHUNKS * CHUNK,
            "nothing of the stream deduplicated: {uploaded} xorb bytes for {} stream bytes",
            CHUNKS * CHUNK
        );
        assert!(
            observed
                .cas
                .captures()
                .iter()
                .all(|capture| !capture.is("POST", "/v1/xorbs/")),
            "every xorb went to the URL its grant named"
        );
        assert_eq!(shard_registrations(&observed.cas), 1, "one Xet commit");

        assert_streaming_invariants(
            &observed.recorder,
            CHUNKS,
            Duration::from_micros(100),
            Some(WINDOW),
        );
    });
}

/// The repository counter-test: the same run and the same assertion on a
/// stream that is collected before it is fed. The first pull, which the
/// read-ahead makes, drains all eighty chunks, so the bytes in flight reach
/// the stream's whole 320 MiB before the store acknowledges one. The run
/// itself still completes; the invariant is what fails.
#[test]
#[should_panic(expected = "max in-flight bytes")]
fn a_collected_repository_stream_fails_the_streaming_invariant() {
    run_alone(async {
        let observed = drive_held_stream(Seam::Repository, collected).await;
        assert_streaming_invariants(
            &observed.recorder,
            CHUNKS,
            Duration::from_micros(100),
            Some(WINDOW),
        );
    });
}

/// How many of [`stamped_chunk`]'s chunks make up the first chunk of
/// [`head_heavy_stream`]: 224 MiB, more than the store takes while it holds
/// every xorb answer.
const HEAD_HEAVY_PARTS: usize = 56;
/// How many 4 MiB chunks follow it.
const HEAD_HEAVY_TAIL: usize = 8;

/// A stream whose first chunk alone outruns the read-ahead and the upload
/// window: one chunk of 224 MiB of new content, then eight of 4 MiB. The
/// read-ahead hands the whole first chunk to the upload as its head.
fn head_heavy_stream(probe: Probe) -> BodyStream {
    let base = random_bytes(3, CHUNK);
    let Probe {
        recorder,
        pulled,
        dropped,
    } = probe;
    BodyStream::from_iter((0..=HEAD_HEAVY_TAIL).map(move |index| {
        let _held = &dropped;
        let chunk = if index == 0 {
            let mut first = Vec::with_capacity(HEAD_HEAVY_PARTS * CHUNK);
            for part in 0..HEAD_HEAVY_PARTS {
                first.extend_from_slice(&stamped_chunk(&base, part));
            }
            first
        } else {
            stamped_chunk(&base, HEAD_HEAVY_PARTS + index)
        };
        recorder.record_arrival(chunk.len());
        pulled.send_modify(|pulled| *pulled += 1);
        Ok(chunk)
    }))
}

/// A cancel reaches a repository write while the chunks its read-ahead
/// pulled are being fed. The stream's first chunk is 224 MiB, so the
/// read-ahead hands it over whole and hf-xet cannot take all of it while
/// the store holds every xorb answer: with two xorbs held the write is
/// still pending inside that one `write`, the stream has been asked once
/// and no more, and the Hub has seen no commit. Cancelling returns
/// `Cancelled`, naming the streamed upload, without an answer from the
/// store; nothing is registered, nothing is committed, the stream is still
/// unasked past its first chunk, and it is dropped.
#[test]
fn a_cancel_while_the_prefix_is_fed_ends_the_upload_and_leaves_the_stream_unpulled() {
    run_alone(async {
        assert_no_xet_environment();
        let hub = MockHub::start();
        let (cas, layer) = connect(Seam::Repository, &hub).await;
        let hold = cas.hold_xorb_uploads();
        let cancel = CancellationToken::new();
        let (probe, mut watch) = probe();
        let mut write = spawn_write_stream(
            Seam::Repository,
            &layer,
            head_heavy_stream(probe),
            Some(cancel.clone()),
        );

        hold.wait_held(INITIAL_UPLOADS).await;
        assert!(
            !write.is_finished(),
            "the write is parked on the store, inside the head's write"
        );
        assert_eq!(
            watch.pulls(),
            1,
            "the stream is not pulled while the read-ahead's chunk is fed"
        );
        assert_eq!(
            wire(&hub.hub_captures()),
            repository_wire_before_the_upload(),
            "the Hub has seen the requests before the upload and no commit"
        );

        cancel.cancel();
        // The store's own hold lasts far longer than this, so a write that
        // waits for the store's answers cannot return in time.
        let outcome = tokio::time::timeout(Duration::from_secs(30), &mut write)
            .await
            .expect("the cancelled write waited for the store")
            .expect("the write task ends");

        let err = outcome.expect_err("a cancelled write does not land");
        assert_eq!(err.code(), ErrorCode::Cancelled, "{err:?}");
        assert_eq!(err.message(), "cancelled during the streamed upload");
        assert_eq!(
            cas.xorbs_answered(),
            0,
            "the write returned without one answer from the store"
        );
        assert_eq!(
            shard_registrations(&cas),
            0,
            "nothing of a cancelled stream is registered"
        );
        let captures = hub.hub_captures();
        assert!(
            commits(&captures).is_empty(),
            "nothing of a cancelled stream is committed: {:?}",
            wire(&captures)
        );
        // The sender goes with the stream, so the receiver resolves with an error.
        let _ = tokio::time::timeout(Duration::from_secs(10), &mut watch.dropped)
            .await
            .expect("the stream was dropped after the cancel");
        assert_eq!(
            watch.pulls(),
            1,
            "a failure while the head is fed drops the stream unpulled"
        );

        hold.release();
    });
}
