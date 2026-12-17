// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `HubCacheWrapper` behavior at the `Stack` level: hit/miss/revalidation on
//! an etag change, the two cross-process races (`PENDING_WRITE` and
//! `ALREADY_EXISTS`), hub-down pass-through, the extension trap, handle-leak
//! accounting, the no-validator rule, stale-never behavior under concurrent
//! readers, the streaming-tee invariant, and held delegates' leases across a
//! hub reconnect (also run against a real hub in the live tier). Each test composes
//! `HubCacheWrapperFactory` above a programmable backend `Layer` through
//! [`common::build_stack`] and an in-process [`FakeHub`], and drives the
//! composition through the public `Stack` API, exactly as the other wrapper
//! suites do.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use futures::StreamExt as _;
use ovstorage::{
    CancellationToken, ConfigValue, EtagStrength, Layer, LayerConfig, LayerHandle,
    LayerKindDescriptor, ObjectInfo, ReadRequest, ReadResult, ReadStream, Request, Result, Stack,
    StatRequest, Url,
};
use ovstorage_hub_client::fake::{EntryState, FakeHub};
use ovstorage_hub_client::{HubCacheClient, HubClientConfig, KeyScheme, WriteOpen, hub_key};
use ovstorage_plugin_hub_cache::{HUB_CACHE_KIND, HubCacheWrapperFactory};

use crate::common::*;

/// An already-canonical address: the `Stack` canonicalization boundary
/// (`ovstorage_layer::address::canonicalize`) is a no-op on it, so parsing
/// this string directly derives the same key the wrapper derives from the
/// request it actually receives.
const ADDRESS: &str = "test:///assets/scene.usd";

/// The `partition` every test leaves at its config default.
const PARTITION: &str = "local";

/// The fixed body every backend in this file answers `ADDRESS` with, unless
/// a test overrides it.
const CONTENT: &[u8] = b"the cached scene body";

/// The `timeout_ms` of every stack in this file built against the fake hub
/// or through a hub proxy, the live reconnect tests' included: the deadline
/// for each hub call and cache-filesystem operation the wrapper makes. Two
/// tests keep the 1000 ms default:
/// `a_stack_pointed_at_an_endpoint_that_never_existed_serves_reads_from_the_backend`,
/// whose endpoint refuses the connection at once, and `live_hub_round_trip`,
/// which dials a real hub directly.
///
/// It is a hang bound, not the production fault detector. The wrapper
/// treats a missed deadline as a failed hub or a stalled mount and degrades
/// to the backend, which a caller cannot see by design. Under the 1000 ms
/// default, a runner stall longer than that (a disk flush during a fill's
/// `fsync`, a descheduled process) turns a healthy fill into a silent
/// fall-through: the entry never commits, and the next read misses the hub
/// and reaches the backend. The hub-cache plugin's own test fixture sets
/// the same bound for the same reason.
const TIMEOUT_MS: i64 = 60_000;

/// A `hub_cache` config pointing `endpoint` at `endpoint`, under the
/// [`TIMEOUT_MS`] hang bound; `partition` and `key_scheme` are left at
/// their defaults (`local`, `ovstorage`).
fn config_for_endpoint(endpoint: String) -> LayerConfig {
    let mut config = LayerConfig::new();
    config.insert("endpoint".to_string(), ConfigValue::String(endpoint));
    config.insert("timeout_ms".to_string(), ConfigValue::Int(TIMEOUT_MS));
    config
}

/// A `hub_cache` config pointing `endpoint` at `hub`; see
/// [`config_for_endpoint`].
fn hub_cache_config(hub: &FakeHub) -> LayerConfig {
    config_for_endpoint(hub.endpoint())
}

/// Composes [`HubCacheWrapperFactory`] above `backend`, pointed at `hub`.
async fn hub_cache_stack(backend: LayerHandle, hub: &FakeHub) -> Stack {
    build_stack(
        HUB_CACHE_KIND,
        Arc::new(HubCacheWrapperFactory),
        backend,
        hub_cache_config(hub),
    )
    .await
    .expect("the hub_cache stack builds")
}

/// The hub key a default-configured wrapper derives for `url` at `etag`.
fn key_for(url: &str, etag: &str) -> String {
    let parsed = Url::parse(url).unwrap();
    hub_key(KeyScheme::Ovstorage, PARTITION, &parsed, etag, None)
        .expect("a non-empty etag keys")
        .key
}

/// The hub key a default-configured wrapper derives for [`ADDRESS`] at
/// `etag`.
fn expected_key(etag: &str) -> String {
    key_for(ADDRESS, etag)
}

/// A `HubCacheClient` dialed directly at `hub`, for the tests that hold a
/// raw lease the wrapper's own client cannot see — the wrapper (and the
/// client it owns) is private to the composed `Stack`.
fn raw_client(hub: &FakeHub) -> HubCacheClient {
    HubCacheClient::new(HubClientConfig {
        endpoint: hub.endpoint(),
        ..HubClientConfig::default()
    })
}

// ---------------------------------------------------------------------------
// 1. hit / miss / revalidation on an etag change
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_miss_fills_a_hit_reuses_it_and_a_changed_etag_fills_a_second_entry() {
    let dir = tempfile::tempdir().unwrap();
    let hub = FakeHub::start(dir.path()).await;
    let backend = CacheProbe::new(CONTENT, Vec::new());
    let stack = hub_cache_stack(backend.clone(), &hub).await;

    // First read misses and fills.
    let first = stack.read(read_request(ADDRESS), None).await.unwrap();
    assert_eq!(collect(first).await, CONTENT);
    assert_eq!(backend.reads.load(Ordering::SeqCst), 1);
    let v1_key = expected_key(&backend.etag());
    assert!(matches!(
        hub.entry(&v1_key),
        Some(EntryState::Committed { .. })
    ));

    // Second read hits: no second backend read, identical bytes.
    let second = stack.read(read_request(ADDRESS), None).await.unwrap();
    assert_eq!(collect(second).await, CONTENT);
    assert_eq!(
        backend.reads.load(Ordering::SeqCst),
        1,
        "a hit must not re-read the backend"
    );

    // The source changes underneath the warm entry: the validator moves, so
    // the old key can no longer answer and the read misses again under the
    // new etag.
    backend.bump_version();
    let v2_key = expected_key(&backend.etag());
    assert_ne!(v1_key, v2_key, "a changed etag must derive a different key");

    let third = stack.read(read_request(ADDRESS), None).await.unwrap();
    assert_eq!(collect(third).await, CONTENT);
    assert_eq!(
        backend.reads.load(Ordering::SeqCst),
        2,
        "a changed etag is a miss, not a hit on the stale entry"
    );
    hub.wait_for("the second entry commits", |hub| {
        matches!(hub.entry(&v2_key), Some(EntryState::Committed { .. }))
    })
    .await;
    // The first entry is untouched — simply unreachable now, not
    // invalidated: write-once keys give a stale entry nothing to
    // invalidate.
    assert!(matches!(
        hub.entry(&v1_key),
        Some(EntryState::Committed { .. })
    ));

    // Fourth read hits the new entry.
    let fourth = stack.read(read_request(ADDRESS), None).await.unwrap();
    assert_eq!(collect(fourth).await, CONTENT);
    assert_eq!(
        backend.reads.load(Ordering::SeqCst),
        2,
        "the fourth read hits the v2 entry"
    );
}

// ---------------------------------------------------------------------------
// 2. PENDING_WRITE
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_pending_write_is_served_from_the_backend_without_a_second_write_attempt() {
    let dir = tempfile::tempdir().unwrap();
    let hub = FakeHub::start(dir.path()).await;
    let backend = CacheProbe::new(CONTENT, Vec::new());
    let stack = hub_cache_stack(backend.clone(), &hub).await;

    // Another client holds a raw write lease on the exact key this read
    // will derive.
    let holder = raw_client(&hub);
    let key = hub_key(
        KeyScheme::Ovstorage,
        PARTITION,
        &Url::parse(ADDRESS).unwrap(),
        &backend.etag(),
        None,
    )
    .unwrap();
    let WriteOpen::Opened(pending) = holder
        .open_for_write(
            &key.key,
            &key.provider,
            &key.extension,
            CONTENT.len() as u64,
        )
        .await
        .unwrap()
    else {
        panic!("the holder reserves the key");
    };

    let result = stack.read(read_request(ADDRESS), None).await.unwrap();
    assert_eq!(collect(result).await, CONTENT);
    assert_eq!(backend.reads.load(Ordering::SeqCst), 1);
    assert_eq!(
        hub.counters().opens_for_write,
        1,
        "a pending key is not refilled"
    );

    pending.abort().await;
}

// ---------------------------------------------------------------------------
// 3. ALREADY_EXISTS
// ---------------------------------------------------------------------------

#[tokio::test]
async fn already_exists_serves_the_backend_without_disturbing_the_committed_entry() {
    let dir = tempfile::tempdir().unwrap();
    let hub = FakeHub::start(dir.path()).await;
    let backend = CacheProbe::new(CONTENT, Vec::new());
    let stack = hub_cache_stack(backend.clone(), &hub).await;

    // Warm the cache.
    let first = stack.read(read_request(ADDRESS), None).await.unwrap();
    assert_eq!(collect(first).await, CONTENT);
    let key = expected_key(&backend.etag());
    hub.wait_for("the fill commits", |hub| {
        matches!(hub.entry(&key), Some(EntryState::Committed { .. }))
    })
    .await;
    let committed_before = hub.committed_bytes(&key);
    assert_eq!(committed_before.as_deref(), Some(CONTENT));

    // Arm the deterministic reproduction of the cross-process fill race:
    // this reader's own lookup answers not-cached even though the entry is
    // committed, as if another client's commit had landed between this
    // reader's `stat` and its own `OpenForRead`.
    hub.answer_not_cached_once(&key);

    let second = stack.read(read_request(ADDRESS), None).await.unwrap();
    assert_eq!(collect(second).await, CONTENT);
    assert_eq!(
        backend.reads.load(Ordering::SeqCst),
        2,
        "a lookup that saw not-cached still serves the backend"
    );
    assert!(
        matches!(hub.entry(&key), Some(EntryState::Committed { .. })),
        "the already-committed entry must not be disturbed by the racer's ALREADY_EXISTS"
    );
    assert_eq!(
        hub.committed_bytes(&key),
        committed_before,
        "the racer's ALREADY_EXISTS must not touch the committed bytes"
    );

    // The override was one-shot: the read after that hits normally again.
    let third = stack.read(read_request(ADDRESS), None).await.unwrap();
    assert_eq!(collect(third).await, CONTENT);
    assert_eq!(
        backend.reads.load(Ordering::SeqCst),
        2,
        "the override is consumed, so the entry answers again"
    );
}

// ---------------------------------------------------------------------------
// 4. hub-down pass-through
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_hub_that_shuts_down_serves_reads_from_the_backend() {
    let dir = tempfile::tempdir().unwrap();
    let hub = FakeHub::start(dir.path()).await;
    let backend = CacheProbe::new(CONTENT, Vec::new());
    let stack = hub_cache_stack(backend.clone(), &hub).await;
    hub.shutdown();

    for _ in 0..2 {
        let result = stack.read(read_request(ADDRESS), None).await.unwrap();
        assert_eq!(collect(result).await, CONTENT);
    }
    assert_eq!(backend.reads.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_stack_pointed_at_an_endpoint_that_never_existed_serves_reads_from_the_backend() {
    // A loopback port nothing is listening on: bind it, then drop the
    // listener before the stack ever dials it, so a connection attempt is
    // refused rather than hanging.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap().to_string();
    drop(listener);

    let backend = CacheProbe::new(CONTENT, Vec::new());
    let mut config = LayerConfig::new();
    config.insert("endpoint".to_string(), ConfigValue::String(endpoint));
    let stack = build_stack(
        HUB_CACHE_KIND,
        Arc::new(HubCacheWrapperFactory),
        backend.clone(),
        config,
    )
    .await
    .expect("the stack builds without dialing the hub");

    let result = stack.read(read_request(ADDRESS), None).await.unwrap();
    assert_eq!(collect(result).await, CONTENT);
    assert_eq!(backend.reads.load(Ordering::SeqCst), 1);
}

// ---------------------------------------------------------------------------
// 5. extension-trap guard
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_extension_trap_serves_the_backend_without_a_fill_and_leaks_no_handle() {
    let dir = tempfile::tempdir().unwrap();
    let hub = FakeHub::start(dir.path()).await;
    let backend = CacheProbe::new(CONTENT, Vec::new());
    let stack = hub_cache_stack(backend.clone(), &hub).await;

    // The entry exists under the key this read derives, but was written
    // with an extension other than the fixed one the `ovstorage` key scheme
    // always uses (`bin`), so the path the hub answers with does not exist.
    let key = expected_key(&backend.etag());
    hub.seed_entry(&key, "usd", CONTENT);

    let result = stack.read(read_request(ADDRESS), None).await.unwrap();
    assert_eq!(collect(result).await, CONTENT);
    assert_eq!(backend.reads.load(Ordering::SeqCst), 1);
    assert_eq!(
        hub.counters().opens_for_write,
        0,
        "a taken key is never refilled"
    );

    // The wrapper's client is private, so quiesce by polling the hub's own
    // handle count instead of the client directly.
    hub.wait_for_open_handles(0).await;
}

// ---------------------------------------------------------------------------
// 6. handle-leak accounting
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_mixed_sequence_of_outcomes_leaks_no_handle() {
    let dir = tempfile::tempdir().unwrap();
    let hub = FakeHub::start(dir.path()).await;
    let backend = CacheProbe::new(CONTENT, Vec::new());
    let stack = hub_cache_stack(backend.clone(), &hub).await;
    let etag = backend.etag();

    // Miss + fill.
    let miss_url = "test:///assets/miss.usd";
    let missed = stack.read(read_request(miss_url), None).await.unwrap();
    assert_eq!(collect(missed).await, CONTENT);

    // Hit, served as a leased delegate.
    let hit = stack.read(read_request(miss_url), None).await.unwrap();
    assert!(matches!(hit, ReadResult::LocalDelegate(_)));
    assert_eq!(collect(hit).await, CONTENT);

    // A trap: an entry exists but under a different extension.
    let trap_url = "test:///assets/trap.usd";
    let trap_key = key_for(trap_url, &etag);
    hub.seed_entry(&trap_key, "usd", CONTENT);
    let trapped = stack.read(read_request(trap_url), None).await.unwrap();
    assert_eq!(collect(trapped).await, CONTENT);

    // A write another client is in the middle of.
    let pending_url = "test:///assets/pending.usd";
    let pending_key = hub_key(
        KeyScheme::Ovstorage,
        PARTITION,
        &Url::parse(pending_url).unwrap(),
        &etag,
        None,
    )
    .unwrap();
    let holder = raw_client(&hub);
    let WriteOpen::Opened(pending) = holder
        .open_for_write(
            &pending_key.key,
            &pending_key.provider,
            &pending_key.extension,
            CONTENT.len() as u64,
        )
        .await
        .unwrap()
    else {
        panic!("the holder reserves the key");
    };
    let served = stack.read(read_request(pending_url), None).await.unwrap();
    assert_eq!(collect(served).await, CONTENT);
    pending.abort().await;
    hub.wait_for("the pending key is released", |hub| {
        hub.entry(&pending_key.key).is_none()
    })
    .await;

    // The hub going down mid-sequence.
    hub.shutdown();
    let down_url = "test:///assets/down.usd";
    let down = stack.read(read_request(down_url), None).await.unwrap();
    assert_eq!(collect(down).await, CONTENT);

    // Every handle this sequence opened was matched by a close or a
    // remove: nothing pins an entry once the sequence settles.
    hub.wait_for_open_handles(0).await;
    // The trap entry was never disturbed (its key was already taken).
    assert!(matches!(
        hub.entry(&trap_key),
        Some(EntryState::Committed { .. })
    ));
}

// ---------------------------------------------------------------------------
// 7. no-validator => no fill
// ---------------------------------------------------------------------------

#[tokio::test]
async fn omitting_the_stat_validator_never_touches_the_hub() {
    let dir = tempfile::tempdir().unwrap();
    let hub = FakeHub::start(dir.path()).await;
    let backend = CacheProbe::new(CONTENT, Vec::new());
    backend.omit_stat_validator();
    let stack = hub_cache_stack(backend.clone(), &hub).await;

    for _ in 0..2 {
        let result = stack.read(read_request(ADDRESS), None).await.unwrap();
        assert_eq!(collect(result).await, CONTENT);
    }
    assert_eq!(backend.reads.load(Ordering::SeqCst), 2);
    assert_eq!(hub.counters().opens_for_read, 0);
    assert_eq!(hub.counters().opens_for_write, 0);
}

// ---------------------------------------------------------------------------
// 8. stale-never under concurrent readers
// ---------------------------------------------------------------------------

/// Pulls the `info` and body out of a `ReadResult` without discarding
/// `info` the way [`common::collect`] does — the stale-never assertion needs
/// the etag every concurrent reader actually saw.
async fn collect_with_info(result: ReadResult) -> (ObjectInfo, Vec<u8>) {
    match result {
        ReadResult::Bytes { bytes, info } => (info, bytes),
        ReadResult::Stream { mut stream, info } => {
            let mut out = Vec::new();
            while let Some(chunk) = stream.next().await {
                out.extend_from_slice(&chunk.expect("stream chunk"));
            }
            (info, out)
        }
        ReadResult::LocalDelegate(local) => {
            let bytes = tokio::fs::read(&local.path)
                .await
                .expect("delegate path reads");
            (local.info, bytes)
        }
        other => panic!("unexpected read result: {other:?}"),
    }
}

/// A backend whose body embeds its own version, so a reader wrongly served a
/// stale hub entry gets provably wrong bytes back instead of the same fixed
/// [`CONTENT`] every version would produce. Without this the 8-concurrent-
/// readers test below could not fail: [`CacheProbe`]'s body never changes
/// between versions, so a reader served the stale v1 hub entry and a reader
/// served the fresh v2 body are byte-for-byte indistinguishable.
struct VersionedProbe {
    version: AtomicUsize,
}

impl VersionedProbe {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            version: AtomicUsize::new(1),
        })
    }

    fn etag(&self) -> String {
        format!("v{}", self.version.load(Ordering::SeqCst))
    }

    fn body(&self) -> Vec<u8> {
        format!("body-v{}", self.version.load(Ordering::SeqCst)).into_bytes()
    }

    fn bump_version(&self) {
        self.version.fetch_add(1, Ordering::SeqCst);
    }

    fn info(&self, address: Url) -> ObjectInfo {
        let body = self.body();
        ObjectInfo {
            etag: Some(self.etag()),
            etag_strength: EtagStrength::Strong,
            ..object_info(address, body.len() as u64)
        }
    }
}

#[async_trait::async_trait]
impl Layer for VersionedProbe {
    fn name(&self) -> &str {
        "versioned"
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        backend_descriptor(PROBE_KIND)
    }

    async fn stat(
        &self,
        request: Request<StatRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        Ok(self.info(request.input.address))
    }

    async fn read(
        &self,
        request: Request<ReadRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        Ok(ReadResult::Bytes {
            bytes: self.body(),
            info: self.info(request.input.address),
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn eight_concurrent_readers_never_see_a_stale_entry_after_the_source_changes() {
    let dir = tempfile::tempdir().unwrap();
    let hub = FakeHub::start(dir.path()).await;
    let backend = VersionedProbe::new();
    let stack = Arc::new(hub_cache_stack(backend.clone(), &hub).await);

    // Warm the v1 entry.
    let warm = stack.read(read_request(ADDRESS), None).await.unwrap();
    assert_eq!(collect(warm).await, backend.body());
    let v1_key = expected_key(&backend.etag());
    hub.wait_for("the v1 entry commits", |hub| {
        matches!(hub.entry(&v1_key), Some(EntryState::Committed { .. }))
    })
    .await;

    // The source changes underneath the warm entry.
    backend.bump_version();
    let v2_etag = backend.etag();
    let v2_body = backend.body();
    let v2_key = expected_key(&v2_etag);
    assert_ne!(v1_key, v2_key);

    let mut tasks = Vec::new();
    for _ in 0..8 {
        let stack = stack.clone();
        tasks.push(tokio::spawn(async move {
            let result = stack.read(read_request(ADDRESS), None).await.unwrap();
            collect_with_info(result).await
        }));
    }
    let mut results = Vec::new();
    for task in tasks {
        results.push(task.await.expect("reader task"));
    }

    for (info, bytes) in &results {
        assert_eq!(
            info.etag.as_deref(),
            Some(v2_etag.as_str()),
            "no reader may be served the stale v1 etag"
        );
        assert_eq!(
            bytes, &v2_body,
            "every reader gets the current backend body, not the stale hub entry's"
        );
    }

    // The v1 entry is simply unreachable now — no reader could have named
    // it, and nothing invalidates it.
    assert!(matches!(
        hub.entry(&v1_key),
        Some(EntryState::Committed { .. })
    ));
    hub.wait_for("a v2 entry commits", |hub| {
        matches!(hub.entry(&v2_key), Some(EntryState::Committed { .. }))
    })
    .await;
}

// ---------------------------------------------------------------------------
// 9. streaming invariant
// ---------------------------------------------------------------------------

/// Splits [`CONTENT`] into 4-byte chunks for the flow-counting backend.
fn flow_chunks() -> Vec<Vec<u8>> {
    CONTENT.chunks(4).map(<[u8]>::to_vec).collect()
}

/// Tracks how many chunks a [`FlowCountingBackend`]'s stream has produced
/// and how many the test has finished with, so a test can assert the
/// wrapper's tee never runs the backend ahead of its own consumer: `produced`
/// only advances when the backend's stream is polled, `released` only
/// advances when the test says a chunk is done, and `peak_in_flight` is the
/// high-water mark of `produced - released`.
#[derive(Default)]
struct FlowCounters {
    produced: AtomicUsize,
    released: AtomicUsize,
    peak_in_flight: AtomicUsize,
}

impl FlowCounters {
    fn record_produce(&self) {
        let produced = self.produced.fetch_add(1, Ordering::SeqCst) + 1;
        let released = self.released.load(Ordering::SeqCst);
        self.peak_in_flight
            .fetch_max(produced - released, Ordering::SeqCst);
    }

    fn record_release(&self) {
        self.released.fetch_add(1, Ordering::SeqCst);
    }

    fn produced(&self) -> usize {
        self.produced.load(Ordering::SeqCst)
    }

    fn peak_in_flight(&self) -> usize {
        self.peak_in_flight.load(Ordering::SeqCst)
    }
}

/// A backend whose `read` streams [`CONTENT`] one chunk at a time, producing
/// the next chunk only when its stream is polled for it — nothing is ever
/// generated ahead of the chunk the caller currently holds. `stat` reports a
/// fixed etag so the wrapper's tee engages.
struct FlowCountingBackend {
    counters: Arc<FlowCounters>,
}

impl FlowCountingBackend {
    const ETAG: &'static str = "flow-etag";

    fn new(counters: Arc<FlowCounters>) -> Arc<Self> {
        Arc::new(Self { counters })
    }

    fn info(&self, address: Url) -> ObjectInfo {
        ObjectInfo {
            etag: Some(Self::ETAG.to_string()),
            etag_strength: EtagStrength::Strong,
            ..object_info(address, CONTENT.len() as u64)
        }
    }
}

#[async_trait::async_trait]
impl Layer for FlowCountingBackend {
    fn name(&self) -> &str {
        "flow"
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        backend_descriptor(PROBE_KIND)
    }

    async fn stat(
        &self,
        request: Request<StatRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        Ok(self.info(request.input.address))
    }

    async fn read(
        &self,
        request: Request<ReadRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        let info = self.info(request.input.address);
        let counters = self.counters.clone();
        let stream: ReadStream = Box::pin(futures::stream::unfold(
            flow_chunks().into_iter(),
            move |mut chunks| {
                let counters = counters.clone();
                async move {
                    let chunk = chunks.next()?;
                    counters.record_produce();
                    Some((Ok(bytes::Bytes::from(chunk)), chunks))
                }
            },
        ));
        Ok(ReadResult::Stream { stream, info })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_streamed_fill_tees_one_chunk_at_a_time_and_a_mid_stream_drop_commits_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let hub = FakeHub::start(dir.path()).await;
    let counters = Arc::new(FlowCounters::default());
    let backend = FlowCountingBackend::new(counters.clone());
    let stack = hub_cache_stack(backend, &hub).await;

    let result = stack.read(read_request(ADDRESS), None).await.unwrap();
    let ReadResult::Stream { mut stream, info } = result else {
        panic!("a miss on a streaming backend stays a stream");
    };
    assert_eq!(info.etag.as_deref(), Some(FlowCountingBackend::ETAG));

    let total_chunks = flow_chunks().len();
    assert!(
        total_chunks > 2,
        "the test needs bytes left unpulled to drop mid-stream"
    );

    for expected_pulls in 1..=2 {
        let chunk = stream.next().await.expect("a chunk").expect("ok");
        assert_eq!(
            counters.produced(),
            expected_pulls,
            "one pull of the caller's stream must produce exactly one chunk"
        );
        assert!(
            counters.peak_in_flight() <= 1,
            "no more than one chunk may be in flight at once"
        );
        assert!(!chunk.is_empty());
        counters.record_release();
    }
    let produced_before_drop = counters.produced();

    // Drop mid-stream: the caller abandons the body before it ends. Nothing
    // else ever polls this stream, so production cannot advance further.
    drop(stream);
    assert_eq!(
        counters.produced(),
        produced_before_drop,
        "dropping the caller's stream must not pull further chunks"
    );

    let key = expected_key(FlowCountingBackend::ETAG);
    hub.wait_for("the abandoned fill leaves no committed entry", |hub| {
        hub.entry(&key).is_none()
    })
    .await;
    hub.wait_for_open_handles(0).await;
}

// ---------------------------------------------------------------------------
// 10. live tier (env-gated, opt-in)
// ---------------------------------------------------------------------------

/// Exercises a real, already-running hub at the default endpoint. Opt-in:
/// most environments have no hub listening on `127.0.0.1:14093`, so this
/// self-skips unless `OVSTORAGE_HUB_LIVE_TEST` is set, mirroring the
/// self-skip style `tests/plugin_loading.rs` uses for its environment-gated
/// legs. `make test-hub-live` runs this tier as one command, launching a
/// hub first when none is listening.
#[tokio::test]
async fn live_hub_round_trip() {
    if std::env::var_os("OVSTORAGE_HUB_LIVE_TEST").is_none() {
        eprintln!("skipping: OVSTORAGE_HUB_LIVE_TEST not set");
        return;
    }

    let backend = CacheProbe::new(CONTENT, Vec::new());
    let stack = build_stack(
        HUB_CACHE_KIND,
        Arc::new(HubCacheWrapperFactory),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .expect("the default-endpoint stack builds");

    // A unique address per run/process, so repeated runs against a real,
    // persistent hub never collide with a previous run's entry.
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let unique = format!(
        "test:///assets/live-hub-round-trip-{}-{}.usd",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    );

    let first = stack.read(read_request(&unique), None).await.unwrap();
    assert_eq!(collect(first).await, CONTENT);
    assert_eq!(backend.reads.load(Ordering::SeqCst), 1);

    let second = stack.read(read_request(&unique), None).await.unwrap();
    assert_eq!(collect(second).await, CONTENT);
    assert_eq!(
        backend.reads.load(Ordering::SeqCst),
        1,
        "the second read must hit the live hub's cached entry"
    );
}

// ---------------------------------------------------------------------------
// 11. held delegates across a hub reconnect, on the fake and the real hub
// ---------------------------------------------------------------------------
//
// A held hub_cache delegate is pinned by a hub read lease, and the hub drops
// a connection's leases when the connection ends; the layer's lease keeper
// reconnects and opens each held key again. These scenarios run the same
// body twice: against the in-process `FakeHub`, always, and against a real,
// already-running hub at the default endpoint in the live tier
// (`OVSTORAGE_HUB_LIVE_TEST`, `make test-hub-live`), where they check what
// only the real daemon can vouch for: that a key opened again on a fresh
// connection names the same file, so the keeper keeps the lease. Only the
// fake can be made to evict, so only the fake run checks, under eviction,
// that the kept lease pins the entry.
//
// The reconnect is forced by a loopback proxy between the layer and the hub,
// which ends every connection through it, as a reset connection does; the
// hub sees the disconnect and drops the leases, and the layer dials again
// through the proxy. Neither hub is told anything.

/// The message the lease keeper logs at `debug` when it keeps a lease.
const LEASE_REACQUIRED: &str = "re-acquired a held delegate's lease";

/// The message the lease keeper logs at `warn` when it loses one.
const LEASE_LOST: &str = "could not re-acquire a held delegate's lease";

/// The counter the lease keeper bumps when it loses one.
const LEASE_LOST_TOTAL: &str = "ovstorage_hub_cache_lease_lost_total";

/// How long a scenario waits for the lease keeper. Re-acquisition takes
/// milliseconds; with the hub unreachable the keeper tries five times, a
/// 5 s reconnect cooldown apart, before it gives the lease up (about 20 s).
const KEEPER_SETTLE: std::time::Duration = std::time::Duration::from_secs(60);

/// A loopback TCP proxy in front of a hub.
struct HubProxy {
    endpoint: String,
    accept: tokio::task::JoinHandle<()>,
    connections: Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    accepted: Arc<AtomicUsize>,
    refusing: Arc<std::sync::atomic::AtomicBool>,
}

impl HubProxy {
    async fn start(upstream: &str) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap().to_string();
        let upstream = upstream.to_string();
        let connections = Arc::new(std::sync::Mutex::new(Vec::new()));
        let accepted = Arc::new(AtomicUsize::new(0));
        let refusing = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let accept = tokio::spawn({
            let connections = Arc::clone(&connections);
            let accepted = Arc::clone(&accepted);
            let refusing = Arc::clone(&refusing);
            async move {
                while let Ok((mut inbound, _)) = listener.accept().await {
                    accepted.fetch_add(1, Ordering::SeqCst);
                    if refusing.load(Ordering::SeqCst) {
                        continue; // dropped: closed before the handshake
                    }
                    let upstream = upstream.clone();
                    let relay = tokio::spawn(async move {
                        if let Ok(mut outbound) = tokio::net::TcpStream::connect(&upstream).await {
                            let _ =
                                tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                        }
                    });
                    connections.lock().unwrap().push(relay);
                }
            }
        });
        Self {
            endpoint,
            accept,
            connections,
            accepted,
            refusing,
        }
    }

    /// Ends every connection through the proxy, on both sides.
    fn reset(&self) {
        for relay in self.connections.lock().unwrap().drain(..) {
            relay.abort();
        }
    }

    /// While set, the proxy closes every connection it accepts at once, so
    /// a client cannot reach the hub through it.
    fn refuse(&self, refusing: bool) {
        self.refusing.store(refusing, Ordering::SeqCst);
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
}

impl Drop for HubProxy {
    fn drop(&mut self) {
        self.accept.abort();
        self.reset();
    }
}

/// Counts [`LEASE_LOST_TOTAL`] for `metrics::with_local_recorder`; every
/// other metric goes nowhere.
#[derive(Default)]
struct LeaseLostRecorder(Arc<std::sync::atomic::AtomicU64>);

impl metrics::Recorder for LeaseLostRecorder {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }

    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        if key.name() == LEASE_LOST_TOTAL {
            metrics::Counter::from_arc(Arc::clone(&self.0))
        } else {
            metrics::Counter::noop()
        }
    }

    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }

    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

/// Runs `scenario` on a current-thread runtime with a log capture and a
/// [`LeaseLostRecorder`] scoped to this thread, so the lease keeper's
/// background task, which runs on the same thread, is seen by both. Returns
/// the captured logs and how many leases were counted lost.
fn with_keeper_observed<Fut>(scenario: impl FnOnce(CapturedLogs) -> Fut) -> (CapturedLogs, u64)
where
    Fut: std::future::Future<Output = ()>,
{
    let recorder = LeaseLostRecorder::default();
    let lost = Arc::clone(&recorder.0);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let logs = {
        let capture = ovstorage_test_log::ThreadLogs::start();
        let logs = capture.recording();
        metrics::with_local_recorder(&recorder, || runtime.block_on(scenario(Arc::clone(&logs))));
        logs
    };
    (logs, lost.load(Ordering::SeqCst))
}

/// Polls `ready` until it holds, panicking naming `what` after
/// [`KEEPER_SETTLE`].
async fn keeper_settles(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + KEEPER_SETTLE;
    while !ready() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

/// An address no earlier run used, so a persistent real hub never answers
/// one of these scenarios from a previous run's entry.
fn fresh_address(scenario: &str) -> String {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        "test:///assets/{scenario}-{}-{nanos}-{}.usd",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    )
}

/// A `hub_cache` stack over a fresh backend, reaching the hub through
/// `proxy`, and a delegate from a hit on a fresh address, held.
async fn held_hub_delegate(proxy: &HubProxy, scenario: &str) -> (Stack, ovstorage::LocalDelegate) {
    let backend = CacheProbe::new(CONTENT, Vec::new());
    let stack = build_stack(
        HUB_CACHE_KIND,
        Arc::new(HubCacheWrapperFactory),
        backend.clone(),
        config_for_endpoint(proxy.endpoint.clone()),
    )
    .await
    .expect("the hub_cache stack builds");
    let address = fresh_address(scenario);
    assert_eq!(
        collect(stack.read(read_request(&address), None).await.unwrap()).await,
        CONTENT
    );
    let held = stack
        .materialize(read_request(&address), None)
        .await
        .expect("the filled entry serves a delegate");
    assert_eq!(
        backend.reads.load(Ordering::SeqCst),
        1,
        "setup: the delegate comes from the hub, not the backend"
    );
    assert!(held.guard.is_some(), "a hub hit's delegate is pinned");
    (stack, held)
}

/// A held delegate's lease is re-acquired after a reconnect: the key opened
/// again names the same file, which keeps its identity and bytes, and
/// nothing is reported lost.
///
/// `pressure`, when the hub is a [`FakeHub`], is evicted with everything no
/// client holds once the keeper settles, beside an unleased control entry:
/// the held entry must be the one that stays. A real hub offers no way to
/// force eviction, so the live run proves only that the reopened key names
/// the same file and the keeper keeps the lease, not that the lease pins it.
async fn held_delegate_lease_survives_a_reconnect(
    hub: &str,
    logs: CapturedLogs,
    pressure: Option<&FakeHub>,
) {
    let proxy = HubProxy::start(hub).await;
    let (_stack, held) = held_hub_delegate(&proxy, "reconnect").await;
    let identity = same_file::Handle::from_path(&held.path).unwrap();
    let control = pressure.map(|hub| hub.seed_entry("control", "bin", b"nobody holds this"));
    let dialled = proxy.accepted();

    proxy.reset();
    keeper_settles("the held delegate's lease to be re-acquired", || {
        !logs
            .matching(tracing::Level::DEBUG, LEASE_REACQUIRED)
            .is_empty()
            || !logs.matching(tracing::Level::WARN, LEASE_LOST).is_empty()
    })
    .await;
    assert!(
        logs.matching(tracing::Level::WARN, LEASE_LOST).is_empty(),
        "the hub must hand the same file back on a fresh connection: {:?}",
        logs.matching(tracing::Level::WARN, LEASE_LOST)
    );
    assert!(
        proxy.accepted() > dialled,
        "the layer dialled the hub again"
    );
    if let (Some(hub), Some(control)) = (pressure, control) {
        assert!(hub.evict_unleased() >= 1, "eviction took the control entry");
        assert!(!control.exists());
    }
    assert!(same_file::Handle::from_path(&held.path).unwrap() == identity);
    assert_eq!(std::fs::read(&held.path).unwrap(), CONTENT);
    drop(held);
}

/// A lease the layer cannot re-acquire, because the hub cannot be reached
/// again, is logged at `warn` and counted, once; the delegate keeps
/// reporting pinned and its file stays readable while the hub keeps it.
async fn lease_reacquire_failure_is_reported_at(hub: &str, logs: CapturedLogs) {
    let proxy = HubProxy::start(hub).await;
    let (_stack, held) = held_hub_delegate(&proxy, "reacquire-failure").await;

    proxy.refuse(true);
    proxy.reset();
    keeper_settles("the lost lease to be reported", || {
        !logs.matching(tracing::Level::WARN, LEASE_LOST).is_empty()
    })
    .await;
    proxy.refuse(false);
    assert!(held.guard.is_some());
    assert_eq!(std::fs::read(&held.path).unwrap(), CONTENT);
    drop(held);
}

/// Whether the live tier is on; see `live_hub_round_trip`.
fn live_hub() -> bool {
    if std::env::var_os("OVSTORAGE_HUB_LIVE_TEST").is_none() {
        eprintln!("skipping: OVSTORAGE_HUB_LIVE_TEST not set");
        return false;
    }
    true
}

#[test]
fn held_delegate_lease_is_reacquired_after_reconnect() {
    let (logs, lost) = with_keeper_observed(|logs| async move {
        let dir = tempfile::tempdir().unwrap();
        let hub = FakeHub::start(dir.path()).await;
        held_delegate_lease_survives_a_reconnect(&hub.endpoint(), logs, Some(&hub)).await;
    });
    assert_eq!(lost, 0);
    assert_eq!(
        logs.matching(tracing::Level::DEBUG, LEASE_REACQUIRED).len(),
        1
    );
}

#[test]
fn lease_reacquire_failure_is_reported() {
    let (logs, lost) = with_keeper_observed(|logs| async move {
        let dir = tempfile::tempdir().unwrap();
        let hub = FakeHub::start(dir.path()).await;
        lease_reacquire_failure_is_reported_at(&hub.endpoint(), logs).await;
    });
    assert_eq!(lost, 1);
    assert_eq!(logs.matching(tracing::Level::WARN, LEASE_LOST).len(), 1);
}

#[test]
fn live_held_delegate_lease_is_reacquired_after_reconnect() {
    if !live_hub() {
        return;
    }
    let (logs, lost) = with_keeper_observed(|logs| async move {
        held_delegate_lease_survives_a_reconnect(
            ovstorage_hub_client::DEFAULT_HUB_ENDPOINT,
            logs,
            None,
        )
        .await;
    });
    assert_eq!(lost, 0);
    assert_eq!(
        logs.matching(tracing::Level::DEBUG, LEASE_REACQUIRED).len(),
        1
    );
}

#[test]
fn live_lease_reacquire_failure_is_reported() {
    if !live_hub() {
        return;
    }
    let (logs, lost) = with_keeper_observed(|logs| async move {
        lease_reacquire_failure_is_reported_at(ovstorage_hub_client::DEFAULT_HUB_ENDPOINT, logs)
            .await;
    });
    assert_eq!(lost, 1);
    assert_eq!(logs.matching(tracing::Level::WARN, LEASE_LOST).len(), 1);
}
