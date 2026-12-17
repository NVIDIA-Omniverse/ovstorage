// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Planning, validation and ordered streaming for parallel HTTP range reads.

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Weak};
use std::task::Poll;
use std::time::{Duration, SystemTime};

use ::reqwest::header::{
    AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, COOKIE, DATE, ETAG, HeaderMap,
    HeaderName, HeaderValue, IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE,
    IF_UNMODIFIED_SINCE, LAST_MODIFIED, PROXY_AUTHORIZATION, RANGE, REFERER, RETRY_AFTER, VARY,
};
use ::reqwest::{RequestBuilder, Response, StatusCode};
use bytes::{Buf, Bytes, BytesMut};
use futures::StreamExt;
use futures::future::{BoxFuture, Either};
use futures::stream;
use ovstorage_layer::normalize_wire_etag;
use parking_lot::Mutex;
use tokio::sync::{Notify, Semaphore, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use url::Url;

use crate::{
    ByteRange, CancellationToken, ConfigField, ConfigFieldKind, ConfigValue, Error, ErrorCode,
    EtagStrength, ReadStream, ResponseParsing, Result,
};

/// cbindgen:ignore
pub const PART_BYTES_KEY: &str = "parallel_read_part_bytes";
/// cbindgen:ignore
pub const MAX_IN_FLIGHT_KEY: &str = "parallel_read_max_in_flight";
// On a live 1.45 GiB S3 read through the follower, the stock single plugin
// worker delivered a median 555 MB/s at 8 MiB × 8, 7.1 times one stream, while
// 40–51% busy. 16 MiB × 8 reached 594 MB/s for twice the prefetch memory, and
// 4 MiB × 8 reached 511 MB/s with twice the ranged GETs. See “Parallel ranged
// reads” in docs/public/configuration.md.
/// cbindgen:ignore
pub const DEFAULT_PART_BYTES: u64 = 8 * 1024 * 1024;
/// cbindgen:ignore
pub const DEFAULT_MAX_IN_FLIGHT: u32 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParallelReadConfig {
    pub part_bytes: u64,
    pub max_in_flight: u32,
}

impl Default for ParallelReadConfig {
    fn default() -> Self {
        Self {
            part_bytes: DEFAULT_PART_BYTES,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
        }
    }
}

impl ParallelReadConfig {
    /// cbindgen:ignore
    pub const DISABLED: Self = Self {
        part_bytes: 0,
        max_in_flight: 0,
    };

    pub fn enabled(&self) -> bool {
        self.part_bytes > 0 && self.max_in_flight > 0
    }

    pub fn from_config(config: &HashMap<String, ConfigValue>) -> Result<Self> {
        fn integer<T: TryFrom<i64>>(
            config: &HashMap<String, ConfigValue>,
            key: &str,
            default: T,
        ) -> Result<T> {
            let Some(value) = config.get(key) else {
                return Ok(default);
            };
            if let ConfigValue::Int(n) = value
                && let Ok(value) = T::try_from(*n)
            {
                return Ok(value);
            }
            Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("{key} must be a non-negative integer within the supported range"),
            ))
        }

        Ok(Self {
            part_bytes: integer(config, PART_BYTES_KEY, DEFAULT_PART_BYTES)?,
            max_in_flight: integer(config, MAX_IN_FLIGHT_KEY, DEFAULT_MAX_IN_FLIGHT)?,
        })
    }
}

/// Settings shared by layers that split large HTTP reads.
pub fn config_fields() -> Vec<ConfigField> {
    let field = |key: &str, display_name: &str, default: i64, help: &str| ConfigField {
        key: key.into(),
        display_name: display_name.into(),
        kind: ConfigFieldKind::Integer,
        required: false,
        default: Some(ConfigValue::Int(default)),
        help: Some(help.into()),
        example: None,
        group: None,
        advanced: true,
    };
    vec![
        field(
            PART_BYTES_KEY,
            "Parallel read part size (bytes)",
            DEFAULT_PART_BYTES as i64,
            "Maximum bytes per part of a split HTTP read. Set to 0 to turn splitting off.",
        ),
        field(
            MAX_IN_FLIGHT_KEY,
            "Parallel read in-flight limit",
            DEFAULT_MAX_IN_FLIGHT.into(),
            "Maximum in-flight parts per origin, shared by every read through this layer. Set to 0 to turn splitting off.",
        ),
    ]
}

/// Part admission shared by all connections in a single backend layer.
#[derive(Clone, Debug, Default)]
pub struct LayerPartLimits {
    origins: Arc<Mutex<HashMap<String, Weak<OriginAdmission>>>>,
}

impl LayerPartLimits {
    pub fn for_connection(&self, config: ParallelReadConfig) -> PartLimiter {
        PartLimiter {
            layer: Some(self.clone()),
            ..PartLimiter::new(config)
        }
    }

    fn origin_for(&self, url: &Url) -> Arc<OriginAdmission> {
        origin_pool_for(&self.origins, url, OriginAdmission::default)
    }
}

fn origin_pool_for<T>(
    origins: &Mutex<HashMap<String, Weak<T>>>,
    url: &Url,
    create: impl FnOnce() -> T,
) -> Arc<T> {
    let key = url.origin().ascii_serialization();
    let mut origins = origins.lock();
    if let Some(pool) = origins.get(&key).and_then(Weak::upgrade) {
        return pool;
    }
    // Reads, waiters and held permits own their pool. Discard idle entries
    // as new pools are created, including for redirect destinations.
    origins.retain(|_, pool| pool.strong_count() != 0);
    let pool = Arc::new(create());
    origins.insert(key, Arc::downgrade(&pool));
    pool
}

#[derive(Debug, Default)]
struct ActiveParts {
    count: u32,
    by_limit: BTreeMap<u32, u32>,
}

#[derive(Debug, Default)]
struct OriginAdmission {
    queue: tokio::sync::Mutex<()>,
    active: Mutex<ActiveParts>,
    released: Notify,
}

impl OriginAdmission {
    async fn acquire(self: &Arc<Self>, limit: u32) -> LayerPermit {
        // FIFO admission lets a lower-limit connection wait for current parts to drain.
        let _turn = self.queue.lock().await;
        loop {
            {
                let mut active = self.active.lock();
                let available_limit = active
                    .by_limit
                    .first_key_value()
                    .map_or(limit, |(&lowest, _)| limit.min(lowest));
                if active.count < available_limit {
                    active.count += 1;
                    *active.by_limit.entry(limit).or_default() += 1;
                    return LayerPermit {
                        origin: self.clone(),
                        limit,
                    };
                }
            }
            // Only the head of the queue waits here. notify_one retains a release
            // that occurs between unlocking the counter and polling this future.
            self.released.notified().await;
        }
    }
}

struct LayerPermit {
    origin: Arc<OriginAdmission>,
    limit: u32,
}

impl Drop for LayerPermit {
    fn drop(&mut self) {
        let mut active = self.origin.active.lock();
        active.count -= 1;
        let count = active
            .by_limit
            .get_mut(&self.limit)
            .expect("active part limit");
        *count -= 1;
        if *count == 0 {
            active.by_limit.remove(&self.limit);
        }
        drop(active);
        self.origin.released.notify_one();
    }
}

/// Read settings and admission for one follower or plugin connection.
#[derive(Clone)]
pub struct PartLimiter {
    config: ParallelReadConfig,
    origins: Arc<Mutex<HashMap<String, Weak<Semaphore>>>>,
    layer: Option<LayerPartLimits>,
}

impl PartLimiter {
    pub fn new(config: ParallelReadConfig) -> Self {
        Self {
            config,
            origins: Arc::default(),
            layer: None,
        }
    }

    pub fn config(&self) -> ParallelReadConfig {
        self.config
    }

    /// Fixed-capacity semaphore used by senders that take their own permits.
    pub fn semaphore_for(&self, url: &Url) -> Arc<Semaphore> {
        origin_pool_for(&self.origins, url, || {
            Semaphore::new(self.config.max_in_flight as usize)
        })
    }

    fn admission_for(&self, url: &Url) -> PartAdmission {
        match &self.layer {
            Some(layer) => PartAdmission::Layer(layer.origin_for(url), self.config.max_in_flight),
            None => PartAdmission::Fixed(self.semaphore_for(url)),
        }
    }

    /// Admit one ranged request to the origin receiving this hop.
    pub async fn acquire_for(&self, url: &Url) -> Result<PartPermit> {
        self.admission_for(url).acquire().await
    }
}

/// Holds an origin slot until the ranged response is consumed or dropped.
pub struct PartPermit {
    _hold: Either<tokio::sync::OwnedSemaphorePermit, LayerPermit>,
}

#[derive(Clone)]
enum PartAdmission {
    Fixed(Arc<Semaphore>),
    Layer(Arc<OriginAdmission>, u32),
}

impl PartAdmission {
    async fn acquire(self) -> Result<PartPermit> {
        let hold = match self {
            Self::Fixed(semaphore) => Either::Left(
                outside_probe_deadline(semaphore.acquire_owned())
                    .await
                    .map_err(|_| {
                        Error::new(ErrorCode::Internal, "range request semaphore closed")
                    })?,
            ),
            Self::Layer(origin, limit) => {
                Either::Right(outside_probe_deadline(origin.acquire(limit)).await)
            }
        };
        Ok(PartPermit { _hold: hold })
    }
}

pub fn should_split(config: ParallelReadConfig, span_len: u64) -> bool {
    config.enabled() && span_len > config.part_bytes
}

struct PartRanges {
    next_start: Option<u64>,
    end_inclusive: u64,
    part_bytes: u64,
}

impl PartRanges {
    fn new(start: u64, end_inclusive: u64, part_bytes: u64) -> Self {
        Self {
            next_start: (start <= end_inclusive && part_bytes > 0).then_some(start),
            end_inclusive,
            part_bytes,
        }
    }
}

impl Iterator for PartRanges {
    type Item = ByteRange;

    fn next(&mut self) -> Option<ByteRange> {
        let start = self.next_start?;
        let end = start
            .saturating_add(self.part_bytes - 1)
            .min(self.end_inclusive);
        self.next_start = (end < self.end_inclusive).then(|| end + 1);
        Some(ByteRange {
            start,
            end_inclusive: Some(end),
        })
    }
}

/// Partition a closed span in wire order. An empty span or zero part size yields no parts.
pub fn plan_parts(start: u64, end_inclusive: u64, part_bytes: u64) -> Vec<ByteRange> {
    PartRanges::new(start, end_inclusive, part_bytes).collect()
}

/// A sender checks the status, Content-Range, length and validator before returning a part.
pub enum PartAnswer {
    Ranged(Response),
    /// The sender mapped an HTTP error and retained the origin's retry hint.
    HttpError(Error, Option<Duration>),
    /// The response did not establish the requested range of the original resource.
    Declined,
    /// The sender cannot fetch this part for the read, although nothing shows
    /// the object changed: for example, its credentials were refreshed since
    /// the read began. A probe declines, so the original response finishes
    /// the read. A committed part fails the read with this error at once,
    /// without retrying the part.
    Unusable(Error),
}

impl PartAnswer {
    /// During discovery the original GET can finish if the origin refuses Range.
    /// Authorization, precondition and retryable errors go through the sender's error handling.
    pub fn handles_status(status: StatusCode, is_probe: bool) -> bool {
        match status {
            StatusCode::RANGE_NOT_SATISFIABLE => true,
            StatusCode::FORBIDDEN
            | StatusCode::PRECONDITION_FAILED
            | StatusCode::REQUEST_TIMEOUT
            | StatusCode::TOO_MANY_REQUESTS => false,
            StatusCode::NOT_IMPLEMENTED => is_probe,
            status => status.is_success() || (is_probe && status.is_client_error()),
        }
    }

    /// Classify a part response after the sender checks HTTP errors and the target URL.
    /// A decline keeps the original stream during the probe and fails a committed read.
    pub fn from_response(
        response: Response,
        range: &ByteRange,
        total: u64,
        guard: &PartGuard,
        is_probe: bool,
    ) -> Result<Self> {
        let matches_range = validate_part_206(&response, range, total).is_ok();
        // A probe's 206 without the validator shows no change, but cannot prove
        // its bytes are the original's either. RFC 9110 requires a repeated
        // ETag but not a repeated Last-Modified. The original response is one
        // version's bytes, so it finishes the read alone.
        // A validator that is present must still match, so a missing one
        // cannot hide a detected change.
        if is_probe && matches_range && !guard.carries_repeated(response.headers()) {
            guard.check_present(response.headers())?;
            return Ok(Self::Declined);
        }
        // A changed object may return both a different total and a new validator.
        // During discovery a malformed 206 can still decline to the original body.
        if matches_range || (!is_probe && response.status().is_success()) {
            guard.check_repeated(response.headers())?;
        }
        Ok(if matches_range {
            Self::Ranged(response)
        } else {
            Self::Declined
        })
    }
}

/// Read the origin's requested retry delay, in seconds or as an HTTP date.
pub fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    let value = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let date = httpdate::parse_http_date(value).ok()?;
    Some(date.duration_since(SystemTime::now()).unwrap_or_default())
}

pub trait PartSender: Send + Sync + 'static {
    /// Send the exact closed range. A failed precondition yields `ObjectModified`.
    fn send_part(&self, range: ByteRange, is_probe: bool)
    -> BoxFuture<'static, Result<PartAnswer>>;

    /// Whether the sender applies its own retry policy before returning a header-phase error.
    fn retries_send_errors(&self) -> bool {
        false
    }

    /// Whether the sender selects and holds an origin permit for each live redirect target.
    fn manages_origin_permits(&self) -> bool {
        false
    }

    /// How long a part's body may deliver no bytes before the part resumes
    /// from what it has, as after a broken transfer. Not every sender's client
    /// has a read timeout, so the fetcher enforces this one for all of them.
    fn part_idle_timeout(&self) -> Duration {
        PART_IDLE_TIMEOUT
    }
}

/// The idle budget of a part's body, matching the `http` plugin's body idle
/// timeout. A part that stalls longer resumes and releases its origin slot
/// while it waits for a new one.
/// cbindgen:ignore
pub const PART_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a part that holds its origin slot may wait for response headers.
/// The idle budget starts only once a body exists, so a sender whose client
/// has no timeout of its own bounds this wait with [`part_response_headers`].
/// cbindgen:ignore
pub const PART_HEADER_TIMEOUT: Duration = PART_IDLE_TIMEOUT;

/// Await a part's response headers, sent once the part holds its origin slot,
/// for at most [`PART_HEADER_TIMEOUT`]. Expiry drops the request and answers
/// `Transient`, so the caller releases the slot and the retry policy runs.
///
/// # Errors
///
/// `send`'s own error, or [`ErrorCode::Transient`] when the headers do not
/// arrive in time.
pub async fn part_response_headers<T>(
    send: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    response_headers_within(PART_HEADER_TIMEOUT, send).await
}

async fn response_headers_within<T>(
    budget: Duration,
    send: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    tokio::time::timeout(budget, send)
        .await
        .unwrap_or_else(|_| {
            Err(Error::new(
                ErrorCode::Transient,
                format!(
                    "range request received no response headers within {}s",
                    budget.as_secs()
                ),
            ))
        })
}

// Give a prompt probe a head start so a large frame from the original GET
// need not be retained across the split. Afterward the caller drains the
// original while the ranged request can still establish range support.
/// cbindgen:ignore
const PROBE_HEAD_START: Duration = Duration::from_millis(200);
tokio::task_local! {
    static PROBE_DEADLINE: Cell<Option<Instant>>;
}

/// Let the caller drain the original response while discovery waits for an
/// origin slot, a grant lock, or credentials. Preserve the remaining head start.
pub async fn outside_probe_deadline<F: Future>(wait: F) -> F::Output {
    struct ResumeClock(Duration);
    impl Drop for ResumeClock {
        fn drop(&mut self) {
            let _ = PROBE_DEADLINE.try_with(|clock| clock.set(Some(Instant::now() + self.0)));
        }
    }
    let _resume = PROBE_DEADLINE
        .try_with(Cell::take)
        .ok()
        .flatten()
        .map(|end| ResumeClock(end.saturating_duration_since(Instant::now())));
    wait.await
}

async fn probe_headers<F: Future>(request: F, progress: &watch::Sender<ProbeStatus>) -> F::Output {
    let end = Instant::now() + PROBE_HEAD_START;
    PROBE_DEADLINE
        .scope(Cell::new(Some(end)), async {
            let timer = tokio::time::sleep_until(end);
            tokio::pin!(request, timer);
            futures::future::poll_fn(|cx| {
                if let Poll::Ready(answer) = request.as_mut().poll(cx) {
                    return Poll::Ready(answer);
                }
                // Admission waits pause the clock. Once admitted, the probe can
                // still complete after the caller starts draining the original.
                let drain_original = match PROBE_DEADLINE.with(Cell::get) {
                    Some(end) => {
                        if timer.deadline() != end {
                            timer.as_mut().reset(end);
                        }
                        timer.as_mut().poll(cx).is_ready()
                    }
                    None => true,
                };
                progress.send_if_modified(|status| {
                    if drain_original == matches!(status, ProbeStatus::DrainOriginal) {
                        return false;
                    }
                    *status = if drain_original {
                        ProbeStatus::DrainOriginal
                    } else {
                        ProbeStatus::Headers
                    };
                    true
                });
                Poll::Pending
            })
            .await
        })
        .await
}

pub struct ParallelRead {
    /// The original response, already positioned at the beginning of `span`.
    pub first: ReadStream,
    pub span: ByteRange,
    pub origin: Url,
    pub sender: Arc<dyn PartSender>,
    pub limiter: PartLimiter,
    pub max_part_resumes: u32,
}

/// Drop the read and its workers on host cancellation, even when the consumer
/// parks after a frame. The watcher starts on the first poll with the workers.
pub fn cancellable_read_stream(body: ReadStream, cancel: Option<CancellationToken>) -> ReadStream {
    let Some(cancel) = cancel else { return body };
    Box::pin(stream::once(async move {
        let body = Arc::new(Mutex::new(Some(body)));
        let parked = Arc::downgrade(&body);
        let stop = cancel.clone();
        let watcher = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            stop.cancelled().await;
            if let Some(parked) = parked.upgrade() {
                parked.lock().take();
            }
        }));
        let frames = stream::poll_fn(move |cx| {
            // If the watcher has taken the body, cancellation supplies the final frame.
            body.lock().as_mut().map_or(Poll::Pending, |body| body.as_mut().poll_next(cx))
        });
        stream::unfold(Some((frames, cancel, watcher)), |state| async move {
            let (mut frames, cancel, watcher) = state?;
            tokio::select! {
                biased;
                () = cancel.cancelled() => Some((Err(Error::new(ErrorCode::Cancelled, "cancelled by host")), None)),
                item = frames.next() => item.map(|item| (item, Some((frames, cancel, watcher)))),
            }
        })
    }).flatten())
}

/// Stream the prefix from the original response and probe before committing to parallel reads.
/// Planning and requests start when the caller first polls the returned stream.
pub fn parallel_read_stream(read: ParallelRead) -> ReadStream {
    Box::pin(stream::once(async move { start_read(read, None) }).flatten())
}

/// If a renewed grant moves onto the cache route, drop all part workers and
/// fetch the unread suffix in one guarded transfer.
pub fn follow_part_route<F>(
    mut parts: ReadStream,
    switch_to_cache: CancellationToken,
    mut offset: u64,
    end: u64,
    resume: impl FnOnce(ByteRange) -> F + Send + 'static,
) -> ReadStream
where
    F: Future<Output = Result<ReadStream>> + Send,
{
    Box::pin(async_stream::try_stream! {
        loop {
            let frame = tokio::select! {
                biased;
                () = switch_to_cache.cancelled() => break,
                frame = parts.next() => frame,
            };
            // Polling parts can complete the handoff after select polls the token.
            if switch_to_cache.is_cancelled() {
                break;
            }
            let Some(frame) = frame else { return };
            let bytes = frame?;
            offset += bytes.len() as u64;
            yield bytes;
        }
        drop(parts);
        if offset > end {
            return;
        }
        let mut stream = resume(ByteRange { start: offset, end_inclusive: Some(end) }).await?;
        let mut remaining = end - offset + 1;
        while let Some(frame) = stream.next().await {
            let bytes = frame?;
            remaining = remaining.checked_sub(bytes.len() as u64).ok_or_else(|| {
                Error::new(ErrorCode::Internal, "cache-routed continuation exceeded the requested range")
            })?;
            yield bytes;
        }
        if remaining != 0 {
            Err(Error::new(ErrorCode::Transient, "cache-routed continuation ended before the requested range"))?;
        }
    })
}

/// A failed prefix asks whether it may buffer a bounded recovery in the window.
/// A declined probe instead requires continuing the full original stream.
/// This Rust-only channel stays inside the part fetcher and its caller.
/// cbindgen:ignore
pub type PrefixRecoveryRequest = oneshot::Sender<bool>;

/// Coordinate a resumable prefix and the probe within the same prefetch limit.
pub fn parallel_read_stream_with_prefix_recovery(
    read: ParallelRead,
    recovery: oneshot::Receiver<PrefixRecoveryRequest>,
) -> ReadStream {
    Box::pin(stream::once(async move { start_read(read, Some(recovery)) }).flatten())
}

fn start_read(
    read: ParallelRead,
    recovery: Option<oneshot::Receiver<PrefixRecoveryRequest>>,
) -> ReadStream {
    let config = read.limiter.config();
    let Some(end) = read.span.end_inclusive else {
        return read.first;
    };
    let Some(len) = end
        .checked_sub(read.span.start)
        .and_then(|n| n.checked_add(1))
    else {
        return read.first;
    };
    if !should_split(config, len) {
        return read.first;
    }

    let mut ranges = PartRanges::new(read.span.start, end, config.part_bytes);
    let prefix = ranges.next().expect("a split read has a prefix");
    let prefix_len = prefix.end_inclusive.unwrap() - prefix.start + 1;
    let mut window = PartWindow {
        admission: (!read.sender.manages_origin_permits())
            .then(|| read.limiter.admission_for(&read.origin)),
        sender: read.sender,
        max_resumes: read.max_part_resumes,
        limit: config.max_in_flight as usize,
        ranges,
        tasks: JoinSet::new(),
        ready: HashMap::new(),
        next_offset: prefix.start + prefix_len,
        original_overlap: 0,
    };
    // A recoverable prefix and a completed probe each need up to one part.
    // Reserve the only slot for the prefix until its last byte is delivered.
    let probe = if recovery.is_some() && window.limit == 1 {
        Probe::Deferred
    } else {
        window.start_probe()
    };

    let state = SplitRead {
        window,
        first: Some(read.first),
        remaining: prefix_len,
        probe: Some(probe),
        recovery,
        bounded_recovery: false,
        declared_len: len,
        suffix_len: len - prefix_len,
    };
    Box::pin(stream::try_unfold(state, |mut state| async move {
        Ok(state.next_chunk().await?.map(|chunk| (chunk, state)))
    }))
}

type ProbeVerdict = Result<bool>;

enum ProbeStatus {
    Headers,
    DrainOriginal,
    Complete(ProbeVerdict),
}

enum Probe {
    Deferred,
    Pending(watch::Receiver<ProbeStatus>),
    Known(ProbeVerdict),
}

impl Probe {
    // A queued or slow probe lets the caller drain the original GET.
    async fn wait_for_progress(&mut self, allow_original: bool) {
        if let Self::Pending(rx) = self {
            let verdict = match rx
                .wait_for(|status| {
                    matches!(status, ProbeStatus::Complete(_))
                        || (allow_original && matches!(status, ProbeStatus::DrainOriginal))
                })
                .await
            {
                Ok(status) => match &*status {
                    ProbeStatus::Complete(verdict) => Some(verdict.clone()),
                    ProbeStatus::DrainOriginal => None,
                    ProbeStatus::Headers => unreachable!("still waiting for headers"),
                },
                Err(_) => Some(Err(task_stopped())),
            };
            if let Some(verdict) = verdict {
                *self = Self::Known(verdict);
            }
        }
    }

    fn accepted(&self) -> Result<bool> {
        match self {
            Self::Known(verdict) => verdict.clone(),
            Self::Deferred | Self::Pending(_) => unreachable!("probe headers must be ready"),
        }
    }
}

struct SplitRead {
    window: PartWindow,
    first: Option<ReadStream>,
    remaining: u64,
    probe: Option<Probe>,
    recovery: Option<oneshot::Receiver<PrefixRecoveryRequest>>,
    // After a bounded recovery, polling the prefix past its end opens a suffix GET.
    bounded_recovery: bool,
    declared_len: u64,
    suffix_len: u64,
}

impl SplitRead {
    /// Commit to the parts or extend the original stream's budget to the end of the span.
    fn resolve_probe(&mut self, probe: Probe) -> Result<bool> {
        let accepted = probe.accepted()?;
        if accepted {
            self.first = None;
        } else {
            self.remaining += self.suffix_len;
        }
        Ok(accepted)
    }

    fn continue_original(&mut self) {
        self.probe = None;
        self.window.tasks = JoinSet::new();
        self.remaining += self.suffix_len;
        self.suffix_len = 0;
    }

    async fn next_chunk(&mut self) -> Result<Option<Bytes>> {
        while let Some(first) = &mut self.first {
            if let Some(probe) = &mut self.probe {
                probe.wait_for_progress(!self.bounded_recovery).await;
            }
            if let Some(Probe::Known(Err(error))) = &self.probe {
                return Err(error.clone());
            }
            let probing = matches!(self.probe, Some(Probe::Pending(_)));
            if self.remaining == 0
                && !probing
                && let Some(probe) = self.probe.take()
            {
                self.resolve_probe(probe)?;
                continue;
            }

            let frame = tokio::select! {
                biased;
                changed = async {
                    let Some(Probe::Pending(rx)) = &mut self.probe else { unreachable!() };
                    rx.changed().await
                }, if probing => {
                    if changed.is_err() {
                        self.probe = Some(Probe::Known(Err(task_stopped())));
                    }
                    continue;
                }
                request = async { self.recovery.as_mut().expect("pending recovery").await },
                    if self.recovery.is_some() => {
                    self.recovery = None;
                    if let Ok(reply) = request {
                        if probing {
                            // Let the failed original resume from its high-water mark.
                            // A queued or slow probe does not reserve its suffix.
                            self.continue_original();
                        }
                        let bounded = match &self.probe {
                            Some(Probe::Deferred) => true,
                            Some(probe) => probe.accepted()?,
                            None => false,
                        };
                        self.bounded_recovery = bounded;
                        let _ = reply.send(bounded);
                    }
                    continue;
                }
                frame = first.next() => frame,
            };
            let chunk = match frame {
                Some(Ok(chunk)) => chunk,
                terminal => {
                    // If the original covered the prefix, an accepted probe can
                    // still supply all unread bytes after the original terminates.
                    if probing && self.remaining == 0 {
                        let mut probe = self.probe.take().expect("pending probe");
                        probe.wait_for_progress(false).await;
                        if self.resolve_probe(probe)? {
                            continue;
                        }
                    }
                    terminal.transpose()?;
                    if self.remaining != 0 {
                        return Err(Error::new(
                            ErrorCode::Transient,
                            format!(
                                "first response ended before its declared length of {} bytes",
                                self.declared_len
                            ),
                        ));
                    }
                    return Ok(None);
                }
            };
            let len = chunk.len() as u64;
            if len >= self.remaining && (probing || matches!(self.probe, Some(Probe::Deferred))) {
                // Give the caller the whole frame. A serial origin can finish the
                // original GET while the probe waits for a slot or its headers.
                let crossing = len - self.remaining;
                self.suffix_len = self.suffix_len.checked_sub(crossing).ok_or_else(|| {
                    Error::new(
                        ErrorCode::Internal,
                        "first response exceeded its declared length",
                    )
                })?;
                self.remaining = len;
                if self.suffix_len == 0 {
                    self.continue_original();
                } else if probing {
                    self.window.original_overlap += crossing;
                } else {
                    // A single-slot follower starts discovery after delivering the prefix.
                    self.window.next_offset += crossing;
                    self.window.ranges.next_start = Some(self.window.next_offset);
                    self.probe = Some(self.window.start_probe());
                }
            }
            if len > self.remaining
                && let Some(probe) = self.probe.take()
                && self.resolve_probe(probe)?
            {
                // A slice would retain the entire crossing allocation in the yielded frame.
                return Ok(Some(Bytes::copy_from_slice(
                    &chunk[..self.remaining as usize],
                )));
            }
            if len > self.remaining {
                return Err(Error::new(
                    ErrorCode::Internal,
                    "first response exceeded its declared length",
                ));
            }
            self.remaining -= len;
            return Ok(Some(chunk));
        }
        self.window.next_chunk().await
    }
}

fn task_stopped() -> Error {
    Error::new(
        ErrorCode::Internal,
        "range task ended without reporting a result",
    )
}

struct PartWindow {
    sender: Arc<dyn PartSender>,
    admission: Option<PartAdmission>,
    max_resumes: u32,
    limit: usize,
    ranges: PartRanges,
    tasks: JoinSet<Result<(u64, Bytes)>>,
    ready: HashMap<u64, Bytes>,
    next_offset: u64,
    // Suffix bytes already delivered from the original GET during discovery.
    original_overlap: u64,
}

impl PartWindow {
    fn start_probe(&mut self) -> Probe {
        let (tx, rx) = watch::channel(ProbeStatus::Headers);
        self.spawn_next(Some(tx));
        Probe::Pending(rx)
    }

    fn spawn_next(&mut self, probe: Option<watch::Sender<ProbeStatus>>) {
        let range = self.ranges.next().expect("a planned part is available");
        let offset = range.start;
        let admission = self.admission.clone();
        let sender = self.sender.clone();
        let max_resumes = self.max_resumes;
        self.tasks.spawn(async move {
            let bytes = fetch_part(admission, sender, range, max_resumes, probe).await?;
            Ok((offset, bytes))
        });
    }

    fn fill(&mut self) {
        while self.tasks.len() + self.ready.len() < self.limit && self.ranges.next_start.is_some() {
            self.spawn_next(None);
        }
    }

    async fn next_chunk(&mut self) -> Result<Option<Bytes>> {
        if self.original_overlap >= self.ranges.part_bytes {
            // The original GET covered the entire probed range during discovery.
            // Release its body and buffer before starting the remaining ranges.
            self.tasks.shutdown().await;
            self.next_offset += std::mem::take(&mut self.original_overlap);
            self.ranges.next_start = Some(self.next_offset);
        }
        self.fill();
        // Observe failures even if an earlier part is still waiting for its body.
        while !self.ready.contains_key(&self.next_offset) {
            let Some(result) = self.tasks.join_next().await else {
                return Ok(None);
            };
            let (offset, bytes) =
                result.map_err(|error| Error::new(ErrorCode::Internal, error.to_string()))??;
            self.ready.insert(offset, bytes);
        }
        let mut chunk = self.ready.remove(&self.next_offset).expect("part is ready");
        self.next_offset = self.next_offset.saturating_add(chunk.len() as u64);
        self.fill();
        let skip = std::mem::take(&mut self.original_overlap);
        chunk.advance(skip as usize);
        Ok(Some(chunk))
    }
}

/// Allocate the byte buffer for one validated range without reserving extra growth capacity.
pub fn range_buffer(len: u64) -> Result<Vec<u8>> {
    let size = usize::try_from(len).map_err(|_| {
        Error::new(
            ErrorCode::ResourceExhausted,
            format!("range length {len} exceeds addressable memory"),
        )
    })?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(size).map_err(|error| {
        Error::new(
            ErrorCode::ResourceExhausted,
            format!("could not allocate {len} bytes for range: {error}"),
        )
    })?;
    Ok(bytes)
}

async fn fetch_part(
    admission: Option<PartAdmission>,
    sender: Arc<dyn PartSender>,
    mut range: ByteRange,
    mut resumes: u32,
    mut probe: Option<watch::Sender<ProbeStatus>>,
) -> Result<Bytes> {
    let end = range
        .end_inclusive
        .expect("planned parts have a closed end");
    let start = range.start;
    let len = end - start + 1;
    let mut retry_delay = Duration::from_millis(100);
    let mut bytes = Vec::new();
    loop {
        range.start = start + bytes.len() as u64;
        let is_probe = probe.is_some();
        let request = async {
            loop {
                let permit = match &admission {
                    Some(admission) => Some(admission.clone().acquire().await?),
                    None => None,
                };
                let answer = sender.send_part(range.clone(), is_probe).await;
                let retry = match &answer {
                    Ok(PartAnswer::HttpError(error, hint)) if error.code().retryable() => {
                        Some(*hint)
                    }
                    Err(error) if error.code().retryable() => Some(None),
                    _ => None,
                };
                if let Some(hint) = retry
                    && resumes > 0
                    && !sender.retries_send_errors()
                {
                    drop(permit);
                    resumes -= 1;
                    let max_delay = Duration::from_secs(30);
                    tokio::time::sleep(hint.unwrap_or(retry_delay).min(max_delay)).await;
                    retry_delay = (retry_delay * 2).min(max_delay);
                    continue;
                }
                let answer = match answer {
                    Ok(PartAnswer::Unusable(_)) if is_probe => PartAnswer::Declined,
                    Ok(PartAnswer::Unusable(error)) => return Err(error),
                    Ok(PartAnswer::HttpError(error, _)) | Err(error) => {
                        if !is_probe
                            || matches!(
                                error.code(),
                                ErrorCode::ObjectModified | ErrorCode::Cancelled
                            )
                        {
                            return Err(error);
                        }
                        // Discovery can finish on the original GET after exhausting retries.
                        PartAnswer::Declined
                    }
                    Ok(answer) => answer,
                };
                // Release a declined probe's slot before broadcasting its verdict.
                let permit = permit.filter(|_| matches!(answer, PartAnswer::Ranged(_)));
                return Ok((permit, answer));
            }
        };
        let answer = if let Some(progress) = &probe {
            probe_headers(request, progress).await
        } else {
            request.await
        };
        if let Some(probe) = probe.take() {
            let verdict = answer
                .as_ref()
                .map(|(_, answer)| matches!(answer, PartAnswer::Ranged(_)))
                .map_err(Clone::clone);
            let _ = probe.send(ProbeStatus::Complete(verdict));
            if matches!(answer, Ok((_, PartAnswer::Declined))) {
                return Ok(Bytes::new());
            }
        }
        // A committed part that comes back as something other than its range,
        // such as a 200 or a redirect to another URL, does not show that the
        // object changed. A retried read either splits again or stays on one
        // stream.
        let (_permit, PartAnswer::Ranged(mut response)) = answer? else {
            return Err(Error::new(
                ErrorCode::Transient,
                format!(
                    "range {start}-{end} was not answered with that range of the original \
                     resource (a 200, or a redirect to another URL)"
                ),
            ));
        };
        if bytes.capacity() == 0 {
            bytes = range_buffer(len)?;
        }
        let idle = sender.part_idle_timeout();
        let body_error = loop {
            let Ok(next) = tokio::time::timeout(idle, response.chunk()).await else {
                break "no body bytes within the idle timeout";
            };
            match next {
                Ok(Some(chunk)) => {
                    if chunk.len() as u64 > len - bytes.len() as u64 {
                        return Err(Error::new(
                            ErrorCode::Internal,
                            "range response exceeded its declared length",
                        ));
                    }
                    bytes.extend_from_slice(&chunk);
                }
                Ok(None) if bytes.len() as u64 == len => return Ok(Bytes::from(bytes)),
                Ok(None) => break "short body",
                Err(_) => break "body error",
            }
        };
        drop(response);
        if resumes == 0 || bytes.len() as u64 == len {
            return Err(Error::new(
                ErrorCode::Transient,
                format!(
                    "range {start}-{end} received {} of {len} bytes ({body_error})",
                    bytes.len()
                ),
            ));
        }
        resumes -= 1;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContentRange {
    pub start: u64,
    pub end: u64,
    pub total: Option<u64>,
}

/// Parse a satisfiable byte Content-Range with a known or unknown object length.
pub fn parse_content_range(value: &str) -> Option<ContentRange> {
    let (unit, rest) = value.trim().split_once(char::is_whitespace)?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let (span, total) = rest.split_once('/')?;
    let (start, end) = span.split_once('-')?;
    let start = start.trim().parse::<u64>().ok()?;
    let end = end.trim().parse::<u64>().ok()?;
    let total = match total.trim() {
        "*" => None,
        value => Some(value.parse::<u64>().ok()?),
    };
    if end < start || total.is_some_and(|len| end >= len) {
        return None;
    }
    Some(ContentRange { start, end, total })
}

/// Verify the response describes exactly the requested part of the original object.
pub fn validate_part_206(response: &Response, range: &ByteRange, total: u64) -> Result<()> {
    if response.status() != StatusCode::PARTIAL_CONTENT {
        return Err(Error::new(
            ErrorCode::Internal,
            format!(
                "expected 206 for ranged read, received {}",
                response.status()
            ),
        ));
    }
    let headers = response.headers();
    for value in headers.get_all(CONTENT_TYPE) {
        let mime = value
            .as_bytes()
            .split(|&b| b == b';')
            .next()
            .unwrap_or_default();
        if mime
            .trim_ascii()
            .eq_ignore_ascii_case(b"multipart/byteranges")
        {
            return Err(Error::new(
                ErrorCode::Internal,
                "multipart response to single range",
            ));
        }
    }
    let mut ranges = headers.get_all(CONTENT_RANGE).iter();
    let parsed = ranges
        .next()
        .and_then(|v| parse_content_range(v.to_str().ok()?));
    let Some(parsed) = parsed.filter(|p| {
        ranges.next().is_none()
            && p.start == range.start
            && Some(p.end) == range.end_inclusive
            && p.total == Some(total)
    }) else {
        return Err(Error::new(
            ErrorCode::Internal,
            "Content-Range does not match the requested part and total",
        ));
    };
    let span = parsed.end - parsed.start + 1;
    for value in headers.get_all(CONTENT_LENGTH) {
        let length = value
            .to_str()
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        if length != Some(span) {
            return Err(Error::new(
                ErrorCode::Internal,
                "Content-Length does not match the requested part",
            ));
        }
    }
    Ok(())
}

/// Parse the initial response's representation selectors. A wildcard, malformed
/// field or more than 64 distinct names leaves the representation unknown.
/// Empty list elements are ignored, as RFC 9110 section 5.6.1 requires.
pub fn vary_fields(headers: &HeaderMap) -> Option<HashSet<HeaderName>> {
    let mut names = HashSet::new();
    for line in headers.get_all(VARY) {
        for token in line.to_str().ok()?.split(',') {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            let name = HeaderName::from_bytes(token.as_bytes()).ok()?;
            if name == "*" {
                return None;
            }
            names.insert(name);
            if names.len() > 64 {
                return None;
            }
        }
    }
    Some(names)
}

/// A part changes Range and can add a condition. If Vary selects the condition,
/// the initial request must already have sent exactly that value.
pub fn vary_allows_parts(
    vary: Option<&HashSet<HeaderName>>,
    initial_request: Option<&HeaderMap>,
    precondition: Option<&(HeaderName, HeaderValue)>,
) -> bool {
    vary.is_some_and(|fields| {
        !fields.contains(&RANGE)
            && precondition.is_none_or(|(name, value)| {
                !fields.contains(name)
                    || initial_request.is_some_and(|headers| {
                        headers.get_all(name).iter().eq(std::iter::once(value))
                    })
            })
    })
}

/// Request headers whose value a direct part can send differently from the
/// initial request. Every part sets its own `Range` and adds a condition, a
/// credential refresh can change the credentials, and a redirect hop sets
/// `Referer`. A response that `Vary` selects by one of them stays one stream.
/// cbindgen:ignore
pub const PART_VARIANT_REQUEST_HEADERS: [HeaderName; 10] = [
    RANGE,
    IF_MATCH,
    IF_NONE_MATCH,
    IF_MODIFIED_SINCE,
    IF_UNMODIFIED_SINCE,
    IF_RANGE,
    AUTHORIZATION,
    PROXY_AUTHORIZATION,
    COOKIE,
    REFERER,
];

/// Version evidence from the first response and the HTTP condition for subsequent requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartGuard {
    pub repeat: Option<(String, HeaderValue)>,
    // Weaker version headers still have to agree when independent strong
    // evidence qualifies the read for splitting.
    additional_headers: Vec<(String, HeaderValue)>,
    pub precondition: Option<(HeaderName, HeaderValue)>,
    pub declared_etag: Option<String>,
}

fn nonempty_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a HeaderValue>> {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    if values.any(|value| Some(value) != first) {
        return Err(Error::new(
            ErrorCode::ObjectModified,
            format!("conflicting {name} values in range validator headers"),
        ));
    }
    Ok(first.filter(|value| !value.is_empty()))
}

// Origins also return bare entity tags. Compare their opaque bytes with the
// contents of a quoted tag, while preserving the weak-tag prefix.
fn etag_bytes(value: &HeaderValue) -> &[u8] {
    let bytes = value.as_bytes();
    bytes
        .strip_prefix(b"\"")
        .and_then(|s| s.strip_suffix(b"\""))
        .unwrap_or(bytes)
}

fn if_match_value(etag: &HeaderValue) -> HeaderValue {
    let bytes = etag.as_bytes();
    if bytes.starts_with(b"\"") || bytes.starts_with(b"W/") {
        return etag.clone();
    }
    let mut quoted = BytesMut::with_capacity(bytes.len() + 2);
    quoted.extend_from_slice(b"\"");
    quoted.extend_from_slice(bytes);
    quoted.extend_from_slice(b"\"");
    HeaderValue::from_maybe_shared(quoted.freeze()).expect("quoting valid header bytes is valid")
}

/// The response Date, if present. Identical valid repetitions are accepted.
/// A malformed or conflicting Date yields an empty, deliberately invalid
/// value: callers distinguish it from absence.
pub fn response_date(headers: &HeaderMap) -> Option<&str> {
    response_http_date(headers, DATE.as_str())
}

/// Resolve an HTTP-date response header, accepting identical valid repetitions.
/// Malformed, non-ASCII or conflicting values yield an empty, deliberately
/// invalid value rather than absence.
pub fn response_http_date<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    Some(
        first
            .to_str()
            .ok()
            .filter(|date| httpdate::parse_http_date(date).is_ok() && values.all(|v| v == first))
            .unwrap_or_default(),
    )
}

fn last_modified_is_strong(last_modified: &str, date: &str) -> bool {
    let (Ok(modified), Ok(date)) = (
        httpdate::parse_http_date(last_modified),
        httpdate::parse_http_date(date),
    ) else {
        return false;
    };
    date.duration_since(modified)
        .is_ok_and(|age| age >= Duration::from_secs(60))
}

impl PartGuard {
    /// Select a direct read's wire guard only if ranged, conditional GETs can
    /// retrieve the same representation as the initial response.
    ///
    /// A direct read's parts repeat its request headers, except for the ones
    /// in [`PART_VARIANT_REQUEST_HEADERS`]. `Vary` may therefore name any
    /// other header: either the read sends it unchanged on every part, or it
    /// never sends it. The CORS selectors that GCS and the Hugging Face CDN
    /// list, such as `Origin`, `X-Origin` and `Access-Control-Request-Method`,
    /// are of the second kind.
    ///
    /// An `ETag` that is not a quoted entity tag says nothing about how the
    /// origin compares it in `If-Match`: quoting it is a guess, and the GCS
    /// JSON API's media endpoint compares the bare value verbatim, answering
    /// a quoted one with 412. Every part must still agree with such a tag,
    /// but the precondition comes from a strong `Last-Modified`, and
    /// without one the read stays on one stream.
    pub fn for_direct_parts(headers: &HeaderMap) -> Option<Self> {
        Self::admitted_by_vary(headers, Self::from_response(headers, None, None)?)
    }

    /// [`Self::for_direct_parts`] for a provider that knows how its origin
    /// compares the `ETag` it sends and sets each part's precondition itself.
    /// The tag is repeated as the response spelled it, bare or quoted, and
    /// the `Vary` rule is the same.
    pub fn for_provider_parts(headers: &HeaderMap) -> Option<Self> {
        let guard = match nonempty_header(headers, ETAG.as_str()).ok()? {
            // Only a provider explicitly opting into its own wire comparison
            // can use a bare ETag as primary evidence.
            Some(tag) if !tag.as_bytes().starts_with(b"W/") => Self {
                repeat: Some((ETAG.as_str().into(), tag.clone())),
                additional_headers: Vec::new(),
                precondition: Some((IF_MATCH, if_match_value(tag))),
                declared_etag: None,
            },
            _ => Self::from_response(headers, None, None)?,
        };
        Self::admitted_by_vary(headers, guard)
    }

    fn admitted_by_vary(headers: &HeaderMap, guard: Self) -> Option<Self> {
        let vary = vary_fields(headers)?;
        if PART_VARIANT_REQUEST_HEADERS
            .iter()
            .any(|name| vary.contains(name))
        {
            return None;
        }
        vary_allows_parts(Some(&vary), None, guard.precondition.as_ref()).then_some(guard)
    }

    /// Select a validator for ranged parts. Pass a custom header only when the
    /// producer declares its value strong enough to identify the bytes.
    pub fn from_response(
        headers: &HeaderMap,
        validator_header: Option<&str>,
        declared_strong_etag: Option<&str>,
    ) -> Option<Self> {
        let wire_etag = nonempty_header(headers, ETAG.as_str()).ok()?;
        let strong_wire_etag = wire_etag.filter(|tag| {
            let bytes = tag.as_bytes();
            // A wire entity tag's quotes must bound the field value. The
            // normalizer trims Unicode whitespace, but that is not HTTP OWS.
            // Lossy decoding preserves the obs-text syntax for classification;
            // requests and comparisons use the original octets.
            bytes.starts_with(b"\"")
                && bytes.ends_with(b"\"")
                && normalize_wire_etag(&String::from_utf8_lossy(bytes)).1 == EtagStrength::Strong
        });
        let mut guard = Self::select(
            headers,
            validator_header,
            declared_strong_etag,
            strong_wire_etag,
        )?;
        if strong_wire_etag.is_none()
            && let Some(tag) = wire_etag
        {
            guard
                .additional_headers
                .push((ETAG.as_str().into(), tag.clone()));
        }
        Some(guard)
    }

    /// A producer's configured header is repeated even when an independent
    /// validator supplies the evidence needed to split a redirected read.
    pub fn for_redirect_parts(headers: &HeaderMap, parsing: &ResponseParsing) -> Option<Self> {
        let configured = parsing.etag_header.as_deref();
        if parsing.etag_strength == EtagStrength::Strong {
            return Self::from_response(headers, configured, parsing.declared_etag.as_deref());
        }
        let mut guard = Self::from_response(headers, None, None)?;
        if let Some(name) = configured.filter(|name| !name.eq_ignore_ascii_case(ETAG.as_str()))
            && let Some(value) = nonempty_header(headers, name).ok()?
        {
            guard.additional_headers.push((name.into(), value.clone()));
        }
        Some(guard)
    }

    /// Select a validator for resuming a single stream, with the same strong
    /// evidence required for ranged parts. Pass a custom header only when the
    /// producer declares it strong.
    pub fn for_unsplit_resume(
        headers: &HeaderMap,
        validator_header: Option<&str>,
        declared_strong_etag: Option<&str>,
    ) -> Option<Self> {
        Self::from_response(headers, validator_header, declared_strong_etag)
    }

    fn select(
        headers: &HeaderMap,
        validator_header: Option<&str>,
        declared_strong_etag: Option<&str>,
        strong_wire_etag: Option<&HeaderValue>,
    ) -> Option<Self> {
        let declared = declared_strong_etag.filter(|s| !s.is_empty());
        let custom = match validator_header.filter(|name| !name.eq_ignore_ascii_case(ETAG.as_str()))
        {
            Some(name) => nonempty_header(headers, name)
                .ok()?
                .map(|value| (name, value)),
            None => None,
        };
        if let Some((name, value)) =
            custom.or_else(|| strong_wire_etag.map(|value| (ETAG.as_str(), value)))
        {
            // A custom validator (e.g. GCS generation) can be repeated, but only
            // the origin's literal strong entity tag belongs in If-Match.
            let precondition = strong_wire_etag.map(|etag| (IF_MATCH, etag.clone()));
            return Some(Self {
                repeat: Some((name.into(), value.clone())),
                additional_headers: Vec::new(),
                precondition,
                declared_etag: declared.map(str::to_owned),
            });
        }
        if let Some(etag) = declared {
            return Some(Self {
                repeat: None,
                additional_headers: Vec::new(),
                precondition: None,
                declared_etag: Some(etag.into()),
            });
        }
        let modified = nonempty_header(headers, LAST_MODIFIED.as_str()).ok()??;
        let date = response_date(headers)?;
        last_modified_is_strong(modified.to_str().ok()?.trim(), date).then(|| Self {
            repeat: Some((LAST_MODIFIED.as_str().into(), modified.clone())),
            additional_headers: Vec::new(),
            precondition: Some((IF_UNMODIFIED_SINCE, modified.clone())),
            declared_etag: None,
        })
    }

    /// Whether `headers` carries every validator that [`Self::check_repeated`]
    /// compares. Conflicting values count as carried, so the check reports them.
    pub fn carries_repeated(&self, headers: &HeaderMap) -> bool {
        self.repeat
            .iter()
            .chain(&self.additional_headers)
            .all(|(name, _)| !matches!(nonempty_header(headers, name), Ok(None)))
    }

    pub fn check_repeated(&self, headers: &HeaderMap) -> Result<()> {
        self.check_validators(headers, true)
    }

    /// Like [`Self::check_repeated`], but a validator `headers` omits passes.
    pub fn check_present(&self, headers: &HeaderMap) -> Result<()> {
        self.check_validators(headers, false)
    }

    fn check_validators(&self, headers: &HeaderMap, require_all: bool) -> Result<()> {
        for (name, expected) in self.repeat.iter().chain(&self.additional_headers) {
            let actual = nonempty_header(headers, name)?;
            if actual.is_none() && !require_all {
                continue;
            }
            if actual.is_none_or(|actual| {
                if name.eq_ignore_ascii_case(ETAG.as_str()) {
                    etag_bytes(actual) != etag_bytes(expected)
                } else {
                    actual != expected
                }
            }) {
                return Err(Error::new(
                    ErrorCode::ObjectModified,
                    format!("range response did not repeat the original {name} validator"),
                ));
            }
        }
        Ok(())
    }

    pub fn apply(&self, builder: RequestBuilder) -> RequestBuilder {
        match &self.precondition {
            Some((name, value)) => builder.header(name, value),
            None => builder,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::FutureExt;

    fn closed(start: u64, end: u64) -> ByteRange {
        ByteRange {
            start,
            end_inclusive: Some(end),
        }
    }

    #[test]
    fn range_discovery_accepts_refusals_but_preserves_preconditions_and_server_errors() {
        for status in [
            StatusCode::BAD_REQUEST,
            StatusCode::METHOD_NOT_ALLOWED,
            StatusCode::NOT_IMPLEMENTED,
        ] {
            assert!(PartAnswer::handles_status(status, true));
            assert!(!PartAnswer::handles_status(status, false));
        }
        for status in [
            StatusCode::FORBIDDEN,
            StatusCode::REQUEST_TIMEOUT,
            StatusCode::PRECONDITION_FAILED,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            assert!(!PartAnswer::handles_status(status, true));
        }
    }

    #[test]
    fn config_defaults_match_descriptors_and_either_zero_disables() {
        let defaults = ParallelReadConfig::default();
        assert_eq!(
            ParallelReadConfig::from_config(&HashMap::new()).unwrap(),
            defaults
        );
        assert_eq!(
            (defaults.part_bytes, defaults.max_in_flight),
            (8 * 1024 * 1024, 8)
        );
        let fields = config_fields();
        assert_eq!(fields.len(), 2);
        for (key, value) in [
            (PART_BYTES_KEY, DEFAULT_PART_BYTES as i64),
            (MAX_IN_FLIGHT_KEY, DEFAULT_MAX_IN_FLIGHT.into()),
        ] {
            let field = fields.iter().find(|f| f.key == key).unwrap();
            assert_eq!(field.kind, ConfigFieldKind::Integer);
            assert!(field.advanced);
            assert_eq!(field.default, Some(ConfigValue::Int(value)));
            let config = ParallelReadConfig::from_config(&HashMap::from([(
                key.into(),
                ConfigValue::Int(0),
            )]))
            .unwrap();
            assert!(!config.enabled());
            assert!(!should_split(config, u64::MAX));
        }
        let config = ParallelReadConfig::from_config(&HashMap::from([
            (PART_BYTES_KEY.into(), ConfigValue::Int(5)),
            (MAX_IN_FLIGHT_KEY.into(), ConfigValue::Int(2)),
        ]))
        .unwrap();
        assert_eq!((config.part_bytes, config.max_in_flight), (5, 2));
        assert!(!should_split(config, 5));
        assert!(should_split(config, 6));
        assert!(!ParallelReadConfig::DISABLED.enabled());
    }

    #[test]
    fn invalid_config_names_the_offending_key() {
        for (key, value) in [
            (PART_BYTES_KEY, ConfigValue::String("8".into())),
            (PART_BYTES_KEY, ConfigValue::Int(-1)),
            (MAX_IN_FLIGHT_KEY, ConfigValue::Bool(true)),
            (MAX_IN_FLIGHT_KEY, ConfigValue::Int(i64::from(u32::MAX) + 1)),
        ] {
            let err =
                ParallelReadConfig::from_config(&HashMap::from([(key.into(), value)])).unwrap_err();
            assert_eq!(err.code(), ErrorCode::InvalidArgument);
            assert!(err.to_string().contains(key));
        }
    }

    #[test]
    fn permits_are_shared_across_reads_to_the_same_origin() {
        let limiter = PartLimiter::new(ParallelReadConfig {
            part_bytes: 4,
            max_in_flight: 1,
        });
        let other_read = limiter.clone();
        let sem = limiter.semaphore_for(&Url::parse("https://example.org/a").unwrap());
        let permit = sem.try_acquire().unwrap();
        let same = other_read.semaphore_for(&Url::parse("https://example.org:443/b?q=1").unwrap());
        assert!(same.try_acquire().is_err());
        for url in [
            "http://example.org:443/a",
            "https://example.org:8443/a",
            "https://other.org/a",
        ] {
            assert_eq!(
                other_read
                    .semaphore_for(&Url::parse(url).unwrap())
                    .available_permits(),
                1
            );
        }
        drop(permit);
        assert_eq!(same.available_permits(), 1);
    }

    #[tokio::test]
    async fn fixed_origin_pools_live_until_the_last_part_finishes() {
        let limiter = PartLimiter::new(ParallelReadConfig {
            max_in_flight: 1,
            ..ParallelReadConfig::default()
        });
        let first = Url::parse("https://first.example.org/object").unwrap();
        let second = Url::parse("https://second.example.org/object").unwrap();
        let pool = limiter.semaphore_for(&first);
        let first_pool = Arc::downgrade(&pool);
        let held = pool.try_acquire_owned().unwrap();
        let mut queued = Box::pin(limiter.acquire_for(&first));
        assert!(futures::poll!(queued.as_mut()).is_pending());
        drop(held);

        // The queued acquisition is the only owner while lookup prunes idle pools.
        drop(limiter.semaphore_for(&second));
        assert_eq!(limiter.semaphore_for(&first).available_permits(), 0);
        drop(queued.await.unwrap());
        assert!(first_pool.upgrade().is_none());

        let _second_pool = limiter.semaphore_for(&second);
        assert_eq!(limiter.origins.lock().len(), 1);
    }

    #[tokio::test]
    async fn mixed_connection_limits_are_fair_and_scoped_to_a_layer_and_origin() {
        let layer = LayerPartLimits::default();
        let url = Url::parse("https://example.org/a").unwrap();
        let origin = layer.origin_for(&url);
        let a = origin.acquire(3).await;
        let b = origin.acquire(3).await;
        let mut low = Box::pin(origin.acquire(1));
        assert!(futures::poll!(low.as_mut()).is_pending());
        let mut high = Box::pin(origin.acquire(3));
        assert!(futures::poll!(high.as_mut()).is_pending());
        // Both another origin and another layer admit work independently.
        for separate in [
            layer.origin_for(&Url::parse("https://other.org/a").unwrap()),
            LayerPartLimits::default().origin_for(&url),
        ] {
            assert!(separate.acquire(1).now_or_never().is_some());
        }
        drop(a);
        assert!(futures::poll!(low.as_mut()).is_pending());
        drop(b);
        let sole = low.await;
        assert!(futures::poll!(high.as_mut()).is_pending());
        drop(sole);
        let _a = high.await;
        // Cancelling a queued low-limit part immediately permits a high-limit waiter.
        let mut cancelled = Box::pin(origin.acquire(1));
        assert!(futures::poll!(cancelled.as_mut()).is_pending());
        let mut next = Box::pin(origin.acquire(3));
        assert!(futures::poll!(next.as_mut()).is_pending());
        drop(cancelled);
        let _b = next
            .now_or_never()
            .expect("cancelled waiter released its position");
        let _c = origin
            .acquire(3)
            .now_or_never()
            .expect("full capacity restored");
        assert!(origin.acquire(3).now_or_never().is_none());
    }

    #[test]
    fn idle_destinations_do_not_accumulate_in_a_layer() {
        let layer = LayerPartLimits::default();
        let first = Url::parse("https://first.example.org/object").unwrap();
        let second = Url::parse("https://second.example.org/object").unwrap();
        let first_pool = layer.origin_for(&first);
        drop(layer.origin_for(&second));
        assert!(Arc::ptr_eq(&first_pool, &layer.origin_for(&first)));
        drop(first_pool);
        let _second_pool = layer.origin_for(&second);
        let origins = layer.origins.lock();
        assert_eq!(origins.len(), 1);
        assert!(origins.contains_key("https://second.example.org"));
    }

    #[test]
    fn an_unaddressable_range_buffer_returns_resource_exhausted() {
        let error = range_buffer(u64::MAX).unwrap_err();
        assert_eq!(error.code(), ErrorCode::ResourceExhausted);
    }

    #[test]
    fn parts_cover_the_closed_span_in_order() {
        assert_eq!(plan_parts(5, 12, 4), [closed(5, 8), closed(9, 12)]);
        assert_eq!(
            plan_parts(5, 13, 4),
            [closed(5, 8), closed(9, 12), closed(13, 13)]
        );
        assert_eq!(plan_parts(5, 8, 4), [closed(5, 8)]);
        assert_eq!(plan_parts(5, 6, 4), [closed(5, 6)]);
        assert_eq!(
            plan_parts(u64::MAX - 1, u64::MAX, 4),
            [closed(u64::MAX - 1, u64::MAX)]
        );
        assert!(plan_parts(5, 4, 1).is_empty());
        assert!(plan_parts(5, 8, 0).is_empty());
    }

    #[test]
    fn parses_only_satisfiable_content_ranges() {
        assert_eq!(
            parse_content_range(" Bytes  2-3/4 "),
            Some(ContentRange {
                start: 2,
                end: 3,
                total: Some(4)
            })
        );
        assert_eq!(
            parse_content_range("bytes 0-0/*"),
            Some(ContentRange {
                start: 0,
                end: 0,
                total: None
            })
        );
        for invalid in [
            "items 0-1/3",
            "bytes */4",
            "bytes 3-2/*",
            "bytes 0-0/0",
            "bytes 1-4/4",
            "bytes 1-2",
            "bytes 0-x/4",
        ] {
            assert_eq!(parse_content_range(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn part_response_requires_a_single_exact_range_and_consistent_length() {
        let response = |status, content_range, length, mime| {
            let mut builder = http::Response::builder()
                .status(status)
                .header(ETAG, "\"v1\"");
            for (name, value) in [
                (CONTENT_RANGE, content_range),
                (CONTENT_LENGTH, length),
                (CONTENT_TYPE, mime),
            ] {
                if let Some(value) = value {
                    builder = builder.header(name, value);
                }
            }
            Response::from(builder.body("").unwrap())
        };
        let initial = response(200u16, None, None, None);
        let guard = PartGuard::from_response(initial.headers(), None, None).unwrap();
        let range = closed(5, 7);
        let expected = Some("bytes 5-7/12");
        for length in [Some("3"), None] {
            let part = response(206, expected, length, None);
            assert!(matches!(
                PartAnswer::from_response(part, &range, 12, &guard, true),
                Ok(PartAnswer::Ranged(_))
            ));
        }
        for bad in [
            response(200, expected, None, None),
            response(206, None, None, None),
            response(206, Some("bytes bad/12"), None, None),
            response(206, Some("bytes 4-7/12"), None, None),
            response(206, Some("bytes 5-6/12"), None, None),
            response(206, Some("bytes 5-7/13"), None, None),
            response(206, Some("bytes 5-7/*"), None, None),
            response(206, expected, Some("4"), None),
            response(206, expected, Some("invalid"), None),
            response(
                206,
                expected,
                None,
                Some("Multipart/ByteRanges; boundary=abc"),
            ),
        ] {
            assert_eq!(
                validate_part_206(&bad, &range, 12).unwrap_err().code(),
                ErrorCode::Internal
            );
            assert!(matches!(
                PartAnswer::from_response(bad, &range, 12, &guard, true),
                Ok(PartAnswer::Declined)
            ));
        }
        let mut changed = response(206, expected, None, None);
        changed
            .headers_mut()
            .insert(ETAG, HeaderValue::from_static("\"v2\""));
        assert!(matches!(
            PartAnswer::from_response(changed, &range, 12, &guard, true),
            Err(error) if error.code() == ErrorCode::ObjectModified
        ));
    }

    /// A probe's 206 that leaves the validator off declines, because the
    /// original response is one version's bytes and can finish the read. A
    /// committed part without it, or a probe with a different one, still
    /// proves nothing about its bytes and fails the read.
    #[test]
    fn a_probe_without_the_validator_declines() {
        let range = closed(4, 7);
        for (name, value) in [(ETAG, "\"v1\""), (LAST_MODIFIED, MODIFIED)] {
            let mut headers = HeaderMap::new();
            headers.insert(DATE, HeaderValue::from_static(MINUTE_LATER));
            headers.insert(name.clone(), HeaderValue::from_static(value));
            let guard = PartGuard::from_response(&headers, None, None).unwrap();
            let response = |validator: Option<&str>| {
                let mut builder = http::Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(CONTENT_RANGE, "bytes 4-7/12");
                if let Some(validator) = validator {
                    builder = builder.header(name.clone(), validator);
                }
                Response::from(builder.body("efgh").unwrap())
            };
            assert!(matches!(
                PartAnswer::from_response(response(None), &range, 12, &guard, true),
                Ok(PartAnswer::Declined)
            ));
            assert!(matches!(
                PartAnswer::from_response(response(Some(value)), &range, 12, &guard, true),
                Ok(PartAnswer::Ranged(_))
            ));
            for (validator, probe) in [(None, false), (Some(MINUTE_LATER), true)] {
                assert!(matches!(
                    PartAnswer::from_response(response(validator), &range, 12, &guard, probe),
                    Err(error) if error.code() == ErrorCode::ObjectModified
                ));
            }
        }
    }

    /// With two validators, a probe 206 that omits one and changes the other
    /// reports the change. Only when every present validator matches does a
    /// missing one decline to the original response.
    #[test]
    fn a_probe_missing_one_validator_still_reports_a_change_in_another() {
        let range = closed(4, 7);
        let mut headers = HeaderMap::new();
        headers.insert(ETAG, HeaderValue::from_static("\"v1\""));
        let mut guard = PartGuard::from_response(&headers, None, None).unwrap();
        guard
            .additional_headers
            .push(("x-version".into(), HeaderValue::from_static("7")));
        let response = |etag: &'static str| {
            Response::from(
                http::Response::builder()
                    .status(StatusCode::PARTIAL_CONTENT)
                    .header(CONTENT_RANGE, "bytes 4-7/12")
                    .header(ETAG, etag)
                    .body("efgh")
                    .unwrap(),
            )
        };
        assert!(matches!(
            PartAnswer::from_response(response("\"v2\""), &range, 12, &guard, true),
            Err(error) if error.code() == ErrorCode::ObjectModified
        ));
        assert!(matches!(
            PartAnswer::from_response(response("\"v1\""), &range, 12, &guard, true),
            Ok(PartAnswer::Declined)
        ));
    }

    fn request_headers(guard: &PartGuard) -> HeaderMap {
        let request = guard
            .apply(::reqwest::Client::new().get("https://example.org"))
            .build()
            .unwrap();
        request.headers().clone()
    }

    #[test]
    fn a_committed_successful_response_checks_the_validator_before_declining_a_range() {
        let mut headers = HeaderMap::new();
        headers.insert("x-generation", HeaderValue::from_static("123"));
        let guard = PartGuard::from_response(&headers, Some("x-generation"), None).unwrap();
        assert!(guard.precondition.is_none());
        let range = closed(4, 7);
        for status in [StatusCode::OK, StatusCode::PARTIAL_CONTENT] {
            let response = |generation| {
                Response::from(
                    http::Response::builder()
                        .status(status)
                        .header(CONTENT_RANGE, "bytes 4-7/12")
                        .header("x-generation", generation)
                        .body("abcd")
                        .unwrap(),
                )
            };
            assert!(matches!(
                PartAnswer::from_response(response("456"), &range, 8, &guard, false),
                Err(error) if error.code() == ErrorCode::ObjectModified
            ));
            for (generation, probe) in [("123", false), ("456", true)] {
                assert!(matches!(
                    PartAnswer::from_response(response(generation), &range, 8, &guard, probe),
                    Ok(PartAnswer::Declined)
                ));
            }
        }
    }

    #[test]
    fn conflicting_validator_field_lines_cannot_select_or_confirm_a_version() {
        for name in ["etag", "x-generation", "last-modified"] {
            let mut headers = HeaderMap::new();
            headers.insert(DATE, HeaderValue::from_static(MINUTE_LATER));
            let original = match name {
                "last-modified" => MODIFIED,
                "etag" => "\"v1\"",
                _ => "v1",
            };
            headers.insert(name, HeaderValue::from_static(original));
            let configured = (name == "x-generation").then_some(name);
            let guard = PartGuard::from_response(&headers, configured, None).unwrap();
            headers.append(name, HeaderValue::from_static(original));
            guard.check_repeated(&headers).unwrap();
            headers.append(name, HeaderValue::from_static("different"));
            assert_eq!(
                guard.check_repeated(&headers).unwrap_err().code(),
                ErrorCode::ObjectModified
            );
            assert!(PartGuard::from_response(&headers, configured, None).is_none());
        }
    }

    #[test]
    fn custom_validator_repeats_but_if_match_uses_only_the_response_etag() {
        let mut headers = HeaderMap::new();
        let generation = "x-goog-generation";
        headers.insert(generation, HeaderValue::from_static("123"));
        headers.insert(ETAG, HeaderValue::from_static("\"literal\""));
        let guard = PartGuard::from_response(&headers, Some(generation), Some("declared")).unwrap();
        assert_eq!(
            guard.repeat,
            Some((generation.into(), HeaderValue::from_static("123")))
        );
        assert_eq!(guard.declared_etag.as_deref(), Some("declared"));
        let sent = request_headers(&guard);
        assert_eq!(sent[IF_MATCH], "\"literal\"");
        assert!(!sent.contains_key(generation));
        headers.remove(ETAG);
        guard.check_repeated(&headers).unwrap();
        let guard = PartGuard::from_response(&headers, Some(generation), None).unwrap();
        assert!(guard.precondition.is_none());
        assert!(request_headers(&guard).is_empty());
    }

    #[test]
    fn direct_parts_require_every_vary_selector_to_be_stable() {
        let mut headers = HeaderMap::new();
        headers.insert(ETAG, HeaderValue::from_static("\"v1\""));
        headers.insert(VARY, HeaderValue::from_static("Accept, Origin"));
        headers.append(
            VARY,
            HeaderValue::from_static("Accept-Encoding, User-Agent"),
        );
        assert!(PartGuard::for_direct_parts(&headers).is_some());
        for selector in [
            "Range",
            "If-Match",
            "If-None-Match",
            "If-Modified-Since",
            "If-Unmodified-Since",
            "If-Range",
            "Authorization",
            "Proxy-Authorization",
            "Cookie",
            "Referer",
            "*",
            "bad name",
        ] {
            let mut varied = headers.clone();
            varied.append(VARY, HeaderValue::from_static(selector));
            assert!(PartGuard::for_direct_parts(&varied).is_none(), "{selector}");
        }
    }

    /// The selectors the live services send. Parts never send these
    /// headers, so they cannot select another representation for a part.
    #[test]
    fn direct_parts_split_under_the_live_services_cors_selectors() {
        let mut gcs = HeaderMap::new();
        // The media ETag is bare, so a strong Last-Modified guards the parts.
        gcs.insert(ETAG, HeaderValue::from_static("CM+J6NibldYCEAE="));
        gcs.insert(LAST_MODIFIED, HeaderValue::from_static(MODIFIED));
        gcs.insert(DATE, HeaderValue::from_static(MINUTE_LATER));
        for selector in ["X-Goog-Allowed-Resources", "Origin", "X-Origin"] {
            gcs.append(VARY, HeaderValue::from_static(selector));
        }
        assert!(PartGuard::for_direct_parts(&gcs).is_some());

        let mut hf_cdn = HeaderMap::new();
        hf_cdn.insert(ETAG, HeaderValue::from_static("\"cdn-v1\""));
        hf_cdn.insert(
            VARY,
            HeaderValue::from_static(
                "origin, access-control-request-method, access-control-request-headers",
            ),
        );
        assert!(PartGuard::for_direct_parts(&hf_cdn).is_some());

        let mut custom = HeaderMap::new();
        custom.insert(ETAG, HeaderValue::from_static("\"v1\""));
        custom.insert(VARY, HeaderValue::from_static("X-Private-Grant"));
        assert!(PartGuard::for_direct_parts(&custom).is_some());
    }

    /// RFC 9110 section 5.6.1: a recipient ignores empty list elements.
    #[test]
    fn vary_ignores_empty_list_elements() {
        let mut headers = HeaderMap::new();
        headers.insert(ETAG, HeaderValue::from_static("\"v1\""));
        headers.insert(VARY, HeaderValue::from_static("Accept-Encoding,"));
        headers.append(VARY, HeaderValue::from_static(""));
        headers.append(VARY, HeaderValue::from_static(" , Origin ,, "));
        let fields = vary_fields(&headers).expect("empty elements are ignored");
        assert_eq!(
            fields,
            HashSet::from([
                HeaderName::from_static("accept-encoding"),
                HeaderName::from_static("origin"),
            ])
        );
        assert!(PartGuard::for_direct_parts(&headers).is_some());
    }

    #[test]
    fn custom_version_headers_repeat_verbatim() {
        let mut headers = HeaderMap::new();
        let name = "x-version";
        headers.insert(name, HeaderValue::from_static("\"v1\""));
        let guard = PartGuard::from_response(&headers, Some(name), None).unwrap();
        guard.check_repeated(&headers).unwrap();
        headers.insert(name, HeaderValue::from_static("v1"));
        assert_eq!(
            guard.check_repeated(&headers).unwrap_err().code(),
            ErrorCode::ObjectModified
        );
    }

    #[test]
    fn non_utf8_entity_tags_preserve_their_octets() {
        let mut headers = HeaderMap::new();
        let tag = HeaderValue::from_bytes(b"\"caf\xe9\"").unwrap();
        headers.insert(ETAG, tag.clone());
        let guard = PartGuard::from_response(&headers, None, None).unwrap();
        assert_eq!(request_headers(&guard)[IF_MATCH], tag);
        guard.check_repeated(&headers).unwrap();
        headers.insert(ETAG, HeaderValue::from_bytes(b"\"caf\xe8\"").unwrap());
        assert_eq!(
            guard.check_repeated(&headers).unwrap_err().code(),
            ErrorCode::ObjectModified
        );
    }

    #[tokio::test]
    async fn a_part_without_response_headers_fails_transient_after_the_header_budget() {
        let budget = Duration::from_millis(20);
        let started = tokio::time::Instant::now();
        let error = response_headers_within(budget, std::future::pending::<Result<()>>())
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Transient);
        assert!(started.elapsed() >= budget);
        response_headers_within(budget, async { Ok(()) })
            .await
            .unwrap();
    }

    #[test]
    fn a_direct_read_never_sends_a_bare_etag_as_if_match() {
        let mut headers = HeaderMap::new();
        headers.insert(ETAG, HeaderValue::from_static("CK42EA1="));
        // Without another strong validator the read stays on one stream.
        assert!(PartGuard::for_direct_parts(&headers).is_none());
        headers.insert(LAST_MODIFIED, HeaderValue::from_static(MODIFIED));
        headers.insert(DATE, HeaderValue::from_static(MINUTE_LATER));
        let guard = PartGuard::for_direct_parts(&headers).unwrap();
        let sent = request_headers(&guard);
        assert!(sent.get(IF_MATCH).is_none());
        assert_eq!(sent[IF_UNMODIFIED_SINCE], MODIFIED);
        guard.check_repeated(&headers).unwrap();
        // The bare tag must still repeat on every part.
        headers.insert(ETAG, HeaderValue::from_static("CK42EA2="));
        assert_eq!(
            guard.check_repeated(&headers).unwrap_err().code(),
            ErrorCode::ObjectModified
        );
        // A quoted tag keeps guarding parts with `If-Match`.
        headers.insert(ETAG, HeaderValue::from_static("\"v1\""));
        let guard = PartGuard::for_direct_parts(&headers).unwrap();
        assert_eq!(request_headers(&guard)[IF_MATCH], "\"v1\"");
    }

    #[test]
    fn provider_parts_keep_the_explicit_bare_etag_comparison() {
        let mut headers = HeaderMap::new();
        headers.insert(ETAG, HeaderValue::from_static("abc"));
        let guard = PartGuard::for_provider_parts(&headers).unwrap();
        assert_eq!(
            guard.repeat,
            Some(("etag".into(), HeaderValue::from_static("abc")))
        );
        assert_eq!(request_headers(&guard)[IF_MATCH], "\"abc\"");
        headers.insert(ETAG, HeaderValue::from_static("\"abc\""));
        guard.check_repeated(&headers).unwrap();
        headers.insert(ETAG, HeaderValue::from_static("changed"));
        assert_eq!(
            guard.check_repeated(&headers).unwrap_err().code(),
            ErrorCode::ObjectModified
        );
        headers.remove(ETAG);
        assert_eq!(
            guard.check_repeated(&headers).unwrap_err().code(),
            ErrorCode::ObjectModified
        );
    }

    const MODIFIED: &str = "Sun, 06 Nov 1994 08:49:37 GMT";
    const MINUTE_LATER: &str = "Sun, 06 Nov 1994 08:50:37 GMT";

    #[test]
    fn nonstrong_wire_etags_only_repeat_when_other_evidence_guards_the_splice() {
        let parsing = ResponseParsing::default();
        let declared = ResponseParsing {
            declared_etag: Some("strong".into()),
            etag_strength: EtagStrength::Strong,
            ..Default::default()
        };
        for wire_tag in [
            "v1",
            "\"unterminated",
            "\"has space\"",
            "W/\"v1\"",
            "\"\"",
            "\u{a0}\"v1\"\u{a0}",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(ETAG, HeaderValue::from_bytes(wire_tag.as_bytes()).unwrap());
            headers.insert(LAST_MODIFIED, HeaderValue::from_static(MODIFIED));
            assert!(
                PartGuard::for_redirect_parts(&headers, &parsing).is_none(),
                "{wire_tag}"
            );
            assert!(
                PartGuard::for_direct_parts(&headers).is_none(),
                "{wire_tag}"
            );
            assert!(
                PartGuard::for_unsplit_resume(&headers, Some("etag"), None).is_none(),
                "{wire_tag}"
            );

            let declared_guard = PartGuard::for_redirect_parts(&headers, &declared).unwrap();
            assert_eq!(declared_guard.declared_etag.as_deref(), Some("strong"));
            assert!(request_headers(&declared_guard).is_empty());
            assert_eq!(
                PartGuard::for_unsplit_resume(&headers, Some("etag"), Some("strong")),
                Some(declared_guard.clone()),
            );
            headers.insert(DATE, HeaderValue::from_static(MINUTE_LATER));
            let dated = PartGuard::for_redirect_parts(&headers, &parsing).unwrap();
            let sent = request_headers(&dated);
            assert_eq!(sent[IF_UNMODIFIED_SINCE], MODIFIED);
            assert!(!sent.contains_key(IF_MATCH));
            for guard in [declared_guard, dated] {
                guard.check_repeated(&headers).unwrap();
                let mut changed = headers.clone();
                changed.insert(ETAG, HeaderValue::from_static("different"));
                assert_eq!(
                    guard.check_repeated(&changed).unwrap_err().code(),
                    ErrorCode::ObjectModified,
                );
                changed.remove(ETAG);
                assert_eq!(
                    guard.check_repeated(&changed).unwrap_err().code(),
                    ErrorCode::ObjectModified,
                );
            }
        }
    }

    #[test]
    fn missing_custom_validator_uses_the_wire_etag_before_other_guards() {
        let mut headers = HeaderMap::new();
        headers.insert(ETAG, HeaderValue::from_static("\"v1\""));
        headers.insert(LAST_MODIFIED, HeaderValue::from_static(MODIFIED));
        headers.insert(DATE, HeaderValue::from_static(MINUTE_LATER));
        let guard =
            PartGuard::from_response(&headers, Some("x-generation"), Some("declared")).unwrap();
        assert_eq!(request_headers(&guard)[IF_MATCH], "\"v1\"");
        headers.insert(ETAG, HeaderValue::from_static("\"v2\""));
        assert_eq!(
            guard.check_repeated(&headers).unwrap_err().code(),
            ErrorCode::ObjectModified
        );
    }

    #[test]
    fn weak_wire_etag_yields_to_other_guards_and_never_sets_if_match() {
        let mut headers = HeaderMap::new();
        headers.insert(ETAG, HeaderValue::from_static("W/\"v1\""));
        assert!(PartGuard::from_response(&headers, Some("ETag"), None).is_none());
        let guard = PartGuard::from_response(&headers, None, Some("declared")).unwrap();
        assert_eq!(guard.declared_etag.as_deref(), Some("declared"));
        assert!(request_headers(&guard).is_empty());
        headers.insert(LAST_MODIFIED, HeaderValue::from_static(MODIFIED));
        headers.insert(DATE, HeaderValue::from_static(MINUTE_LATER));
        let guard = PartGuard::from_response(&headers, None, None).unwrap();
        assert_eq!(request_headers(&guard)[IF_UNMODIFIED_SINCE], MODIFIED);
        headers.insert("x-generation", HeaderValue::from_static("123"));
        let guard = PartGuard::from_response(&headers, Some("x-generation"), None).unwrap();
        assert!(request_headers(&guard).is_empty());
        assert_eq!(
            guard.repeat,
            Some(("x-generation".into(), HeaderValue::from_static("123")))
        );
    }

    #[test]
    fn parts_repeat_weak_wire_and_configured_versions_alongside_the_qualifying_guard() {
        let mut initial = HeaderMap::new();
        initial.insert(ETAG, HeaderValue::from_static("W/\"v1\""));
        initial.insert("x-version", HeaderValue::from_static("first"));
        initial.insert(LAST_MODIFIED, HeaderValue::from_static(MODIFIED));
        initial.insert(DATE, HeaderValue::from_static(MINUTE_LATER));

        let declared = PartGuard::from_response(&initial, None, Some("strong")).unwrap();
        assert!(declared.precondition.is_none());
        let parsing = ResponseParsing {
            etag_header: Some("x-version".into()),
            ..Default::default()
        };
        let dated = PartGuard::for_redirect_parts(&initial, &parsing).unwrap();
        assert_eq!(request_headers(&dated)[IF_UNMODIFIED_SINCE], MODIFIED);
        for guard in [&declared, &dated] {
            guard.check_repeated(&initial).unwrap();
            let mut changed = initial.clone();
            changed.insert(ETAG, HeaderValue::from_static("W/\"v2\""));
            assert_eq!(
                guard.check_repeated(&changed).unwrap_err().code(),
                ErrorCode::ObjectModified
            );
        }
        initial.append("x-version", HeaderValue::from_static("second"));
        assert_eq!(
            dated.check_repeated(&initial).unwrap_err().code(),
            ErrorCode::ObjectModified
        );
        assert!(PartGuard::for_redirect_parts(&initial, &parsing).is_none());
    }

    #[test]
    fn declared_etag_takes_priority_over_last_modified_without_a_wire_condition() {
        let mut headers = HeaderMap::new();
        headers.insert(ETAG, HeaderValue::from_static(""));
        headers.insert(LAST_MODIFIED, HeaderValue::from_static(MODIFIED));
        headers.insert(DATE, HeaderValue::from_static(MINUTE_LATER));
        let guard = PartGuard::from_response(&headers, None, Some("omni1")).unwrap();
        assert_eq!(guard.declared_etag.as_deref(), Some("omni1"));
        assert!(guard.repeat.is_none());
        assert!(request_headers(&guard).is_empty());
        guard.check_repeated(&HeaderMap::new()).unwrap();
    }

    #[test]
    fn last_modified_requires_a_date_at_least_sixty_seconds_later() {
        let mut headers = HeaderMap::new();
        assert!(PartGuard::from_response(&headers, None, None).is_none());
        headers.insert(LAST_MODIFIED, HeaderValue::from_static(MODIFIED));
        assert!(PartGuard::from_response(&headers, None, None).is_none());
        for weak in [
            "Sun, 06 Nov 1994 08:50:36 GMT",
            "Sun, 06 Nov 1994 08:49:36 GMT",
            "invalid",
        ] {
            headers.insert(DATE, HeaderValue::from_static(weak));
            assert!(PartGuard::from_response(&headers, None, None).is_none());
        }
        let aged = HeaderValue::from_static(MINUTE_LATER);
        for other in [
            HeaderValue::from_static("Sun, 06 Nov 1994 08:50:36 GMT"),
            HeaderValue::from_static("invalid"),
            HeaderValue::from_bytes(b"\xff").unwrap(),
        ] {
            for (first, second) in [(&aged, &other), (&other, &aged)] {
                headers.insert(DATE, first.clone());
                headers.append(DATE, second.clone());
                assert!(PartGuard::from_response(&headers, None, None).is_none());
            }
        }
        headers.insert(DATE, aged.clone());
        let guard = PartGuard::from_response(&headers, None, Some("")).unwrap();
        headers.append(DATE, aged);
        assert_eq!(
            PartGuard::from_response(&headers, None, None).as_ref(),
            Some(&guard)
        );
        assert_eq!(
            guard.repeat,
            Some(("last-modified".into(), HeaderValue::from_static(MODIFIED)))
        );
        assert!(guard.declared_etag.is_none());
        assert_eq!(request_headers(&guard)[IF_UNMODIFIED_SINCE], MODIFIED);
        guard.check_repeated(&headers).unwrap();
        headers.remove(LAST_MODIFIED);
        assert_eq!(
            guard.check_repeated(&headers).unwrap_err().code(),
            ErrorCode::ObjectModified
        );
    }
}

#[cfg(test)]
mod stream_tests {
    use super::*;
    use ::reqwest::Client;
    use ::reqwest::header::RANGE;
    use futures::TryStreamExt;
    use std::io;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::mpsc;
    use tokio::time::timeout;

    const OBJECT: &[u8] = b"abcdefghijklmnopqrstuvwxyz012345";
    const PART: usize = 4;
    const PART_REQUESTS: usize = OBJECT.len() / PART - 1;
    const GUARD: Duration = Duration::from_secs(10);

    struct HttpSender {
        client: Client,
        url: Url,
        guard: PartGuard,
        // Counts the part requests whose response headers (or failure) this
        // read has received.
        answers: Arc<watch::Sender<usize>>,
    }

    impl PartSender for HttpSender {
        fn send_part(
            &self,
            range: ByteRange,
            is_probe: bool,
        ) -> BoxFuture<'static, Result<PartAnswer>> {
            let end = range.end_inclusive.unwrap();
            let request = self
                .guard
                .apply(self.client.get(self.url.clone()))
                .header(RANGE, format!("bytes={}-{end}", range.start));
            let guard = self.guard.clone();
            let answers = self.answers.clone();
            Box::pin(async move {
                let response = request.send().await;
                answers.send_modify(|count| *count += 1);
                let response =
                    response.map_err(|e| Error::new(ErrorCode::Transient, e.to_string()))?;
                match response.status() {
                    StatusCode::PRECONDITION_FAILED => Err(Error::new(
                        ErrorCode::ObjectModified,
                        "part precondition failed",
                    )),
                    status if PartAnswer::handles_status(status, is_probe) => {
                        PartAnswer::from_response(
                            response,
                            &range,
                            OBJECT.len() as u64,
                            &guard,
                            is_probe,
                        )
                    }
                    status => Ok(PartAnswer::HttpError(
                        Error::new(
                            if status.is_server_error() {
                                ErrorCode::Transient
                            } else {
                                ErrorCode::Internal
                            },
                            format!("part returned {status}"),
                        ),
                        retry_after(response.headers()),
                    )),
                }
            })
        }
    }

    // Each handle paces one connection after its response headers have been sent.
    // Tests can complete later ranges first, truncate one, or keep a request open.
    struct PendingBody {
        start: usize,
        end: usize,
        write: oneshot::Sender<usize>,
    }

    impl PendingBody {
        fn finish(self) {
            self.write.send(self.end - self.start + 1).unwrap();
        }
    }

    #[derive(Default)]
    struct Counts {
        active: AtomicUsize,
        peak: AtomicUsize,
        ranged: AtomicUsize,
        whole: AtomicUsize,
    }

    struct Origin {
        url: Url,
        requests: mpsc::UnboundedReceiver<PendingBody>,
        counts: Arc<Counts>,
        server: tokio::task::JoinHandle<()>,
    }

    impl Drop for Origin {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    impl Origin {
        async fn new<S: Into<Option<StatusCode>> + 'static>(status: fn(usize) -> S) -> Self {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let url =
                Url::parse(&format!("http://{}/object", listener.local_addr().unwrap())).unwrap();
            let (tx, requests) = mpsc::unbounded_channel();
            let counts = Arc::new(Counts::default());
            let observed = counts.clone();
            let server = tokio::spawn(async move {
                loop {
                    let (socket, _) = listener.accept().await.unwrap();
                    let tx = tx.clone();
                    let counts = observed.clone();
                    tokio::spawn(async move {
                        let _ = serve(socket, |start| status(start).into(), tx, counts).await;
                    });
                }
            });
            Self {
                url,
                requests,
                counts,
                server,
            }
        }

        async fn read(&self, limiter: &PartLimiter) -> ParallelRead {
            self.read_with_answers(limiter).await.0
        }

        /// A read whose original response yields nothing until the first part
        /// request has its answer. A test runtime has one thread, so the probe
        /// has settled before the reader sees any original bytes, however long
        /// the probe took. Without this, a probe slower than its head start
        /// lets the original deliver the whole object as one crossing frame.
        async fn split_read(&self, limiter: &PartLimiter) -> ParallelRead {
            self.read_after_answers(limiter, 1).await
        }

        async fn read_after_answers(&self, limiter: &PartLimiter, answers: usize) -> ParallelRead {
            let (mut read, counter) = self.read_with_answers(limiter).await;
            read.first = after_answers(read.first, &counter, answers);
            read
        }

        async fn read_with_answers(
            &self,
            limiter: &PartLimiter,
        ) -> (ParallelRead, Arc<watch::Sender<usize>>) {
            let answers = Arc::new(watch::Sender::new(0));
            let client = Client::builder().no_proxy().http1_only().build().unwrap();
            let first = client.get(self.url.clone()).send().await.unwrap();
            let guard = PartGuard::from_response(first.headers(), None, None).unwrap();
            let read = ParallelRead {
                first: Box::pin(
                    first
                        .bytes_stream()
                        .map_err(|e| Error::new(ErrorCode::Transient, e.to_string())),
                ),
                span: ByteRange {
                    start: 0,
                    end_inclusive: Some(OBJECT.len() as u64 - 1),
                },
                origin: self.url.clone(),
                sender: Arc::new(HttpSender {
                    client,
                    url: self.url.clone(),
                    guard,
                    answers: answers.clone(),
                }),
                limiter: limiter.clone(),
                max_part_resumes: 1,
            };
            (read, answers)
        }

        async fn request(&mut self) -> PendingBody {
            timeout(GUARD, self.requests.recv()).await.unwrap().unwrap()
        }

        async fn finish_requests(&mut self, count: usize) {
            for _ in 0..count {
                self.request().await.finish();
            }
        }

        async fn wait_active(&self, expected: usize) {
            timeout(GUARD, async {
                while self.counts.active.load(Ordering::SeqCst) != expected {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
    }

    /// Hold `first` back until the read's sender has `answers` part answers.
    fn after_answers(
        first: ReadStream,
        counter: &watch::Sender<usize>,
        answers: usize,
    ) -> ReadStream {
        let mut answered = counter.subscribe();
        Box::pin(
            stream::once(async move {
                let _ = answered.wait_for(|count| *count >= answers).await;
                first
            })
            .flatten(),
        )
    }

    async fn serve(
        socket: TcpStream,
        status: impl Fn(usize) -> Option<StatusCode>,
        tx: mpsc::UnboundedSender<PendingBody>,
        counts: Arc<Counts>,
    ) -> io::Result<()> {
        let mut reader = BufReader::new(socket);
        let mut line = String::new();
        let mut range = None;
        loop {
            line.clear();
            if reader.read_line(&mut line).await? == 0 {
                return Ok(());
            }
            if line == "\r\n" {
                break;
            }
            if let Some(spec) = line.to_ascii_lowercase().strip_prefix("range: bytes=") {
                let (a, b) = spec.trim().split_once('-').unwrap();
                range = Some((a.parse::<usize>().unwrap(), b.parse::<usize>().unwrap()));
            }
        }
        let mut socket = reader.into_inner();
        let total = OBJECT.len();
        let Some((start, end)) = range else {
            counts.whole.fetch_add(1, Ordering::SeqCst);
            let head = format!(
                "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nConnection: close\r\nContent-Length: {total}\r\n\r\n"
            );
            return socket.write_all(&[head.as_bytes(), OBJECT].concat()).await;
        };

        counts.ranged.fetch_add(1, Ordering::SeqCst);
        let active = counts.active.fetch_add(1, Ordering::SeqCst) + 1;
        counts.peak.fetch_max(active, Ordering::SeqCst);
        let result = async {
            let Some(status) = status(start) else {
                // Close the range connection before sending response headers.
                return Ok(());
            };
            let len = end - start + 1;
            let headers = match status {
                StatusCode::OK => format!("Content-Length: {total}\r\n"),
                StatusCode::PARTIAL_CONTENT => format!(
                    "Content-Length: {len}\r\nContent-Range: bytes {start}-{end}/{total}\r\n"
                ),
                _ => "Content-Length: 0\r\n".to_owned(),
            };
            let head =
                format!("HTTP/1.1 {status}\r\nETag: \"v1\"\r\nConnection: close\r\n{headers}\r\n");
            socket.write_all(head.as_bytes()).await?;
            if status == StatusCode::OK {
                return socket.write_all(OBJECT).await;
            }
            if status == StatusCode::PARTIAL_CONTENT {
                let (write, release) = oneshot::channel();
                tx.send(PendingBody { start, end, write }).unwrap();
                let mut eof = [0];
                tokio::select! {
                    length = release => {
                        if let Ok(n) = length {
                            socket.write_all(&OBJECT[start..start + n]).await?;
                        }
                    }
                    // The client dropped the response while its body was stalled.
                    _ = socket.read(&mut eof) => {}
                }
            }
            Ok(())
        }
        .await;
        counts.active.fetch_sub(1, Ordering::SeqCst);
        result
    }

    fn ranged(_: usize) -> StatusCode {
        StatusCode::PARTIAL_CONTENT
    }

    fn limiter(limit: u32) -> PartLimiter {
        PartLimiter::new(ParallelReadConfig {
            part_bytes: PART as u64,
            max_in_flight: limit,
        })
    }

    async fn collect(read: ReadStream) -> Vec<u8> {
        timeout(
            GUARD,
            read.try_fold(Vec::new(), |mut bytes, chunk| async move {
                bytes.extend_from_slice(&chunk);
                Ok(bytes)
            }),
        )
        .await
        .unwrap()
        .unwrap()
    }

    // Consume exactly the prefix, regardless of TCP chunk boundaries.
    async fn prefix(stream: &mut ReadStream) {
        let mut prefix = Vec::new();
        while prefix.len() < PART {
            let chunk = timeout(GUARD, stream.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            prefix.extend_from_slice(&chunk);
        }
        assert_eq!(prefix, &OBJECT[..PART]);
    }

    // Drive the verdict and fan-out while every part body is held at the origin.
    async fn stalled_window(
        origin: &mut Origin,
        stream: &mut ReadStream,
        limit: usize,
    ) -> Vec<PendingBody> {
        prefix(stream).await;
        tokio::select! {
            item = stream.next() => panic!("part arrived before its body was released: {item:?}"),
            requests = async {
                let mut window = Vec::new();
                for _ in 0..limit { window.push(origin.request().await); }
                window.sort_by_key(|p| p.start);
                window
            } => requests,
        }
    }

    #[tokio::test]
    async fn ordered_delivery_bounds_prefetch_even_when_the_next_part_is_slow() {
        let mut origin = Origin::new(ranged).await;
        let limiter = limiter(3);
        let slots = limiter.semaphore_for(&origin.url);
        let mut stream = parallel_read_stream(origin.split_read(&limiter).await);
        let mut window = stalled_window(&mut origin, &mut stream, 3).await;
        assert_eq!(
            window.iter().map(|p| p.start).collect::<Vec<_>>(),
            [4, 8, 12]
        );
        window.pop().unwrap().finish();
        window.pop().unwrap().finish();
        // Both later workers have buffered their bodies and released their slots.
        drop(
            timeout(GUARD, slots.acquire_many(2))
                .await
                .unwrap()
                .unwrap(),
        );
        assert!(futures::poll!(stream.next()).is_pending());
        window.pop().unwrap().finish();
        assert_eq!(
            stream.next().await.unwrap().unwrap(),
            &OBJECT[PART..2 * PART]
        );
        // A parked consumer still owns the two out-of-order buffers. Only the
        // delivered part frees room for another request.
        let next = origin.request().await;
        assert_eq!(next.start, 4 * PART);
        assert!(
            timeout(Duration::from_millis(100), origin.requests.recv())
                .await
                .is_err()
        );
        next.finish();
        let (suffix, ()) = tokio::join!(collect(stream), origin.finish_requests(PART_REQUESTS - 4));
        assert_eq!(suffix, &OBJECT[2 * PART..]);
        assert_eq!(origin.counts.peak.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn concurrent_reads_share_the_origin_limit() {
        let mut origin = Origin::new(ranged).await;
        let limiter = limiter(2);
        let a = parallel_read_stream(origin.split_read(&limiter).await);
        let b = parallel_read_stream(origin.split_read(&limiter).await);
        let (a, b, ()) = tokio::join!(collect(a), collect(b), async {
            let one = origin.request().await;
            let two = origin.request().await;
            two.finish();
            one.finish();
            origin.finish_requests(2 * PART_REQUESTS - 2).await;
        });
        assert_eq!(a, OBJECT);
        assert_eq!(b, OBJECT);
        assert_eq!(origin.counts.peak.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn accepted_probe_releases_the_crossing_allocation_before_yielding() {
        let mut origin = Origin::new(ranged).await;
        let (mut read, answers) = origin.read_with_answers(&limiter(1)).await;
        let original: Arc<[u8]> = OBJECT.into();
        let backing = Arc::downgrade(&original);
        read.first = after_answers(
            Box::pin(stream::iter([Ok(Bytes::from_owner(original))])),
            &answers,
            1,
        );

        let mut stream = parallel_read_stream(read);
        let first = timeout(GUARD, stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(first.as_ref(), &OBJECT[..PART]);
        assert!(backing.upgrade().is_none());
        assert_eq!(origin.counts.ranged.load(Ordering::SeqCst), 1);
        let (rest, ()) = tokio::join!(collect(stream), origin.finish_requests(PART_REQUESTS));
        assert_eq!(rest, &OBJECT[PART..]);
    }

    #[tokio::test]
    async fn delayed_probe_headers_do_not_pin_a_crossing_frame() {
        const PART_LEN: usize = 1024;
        const FRAME_LEN: usize = 8 * PART_LEN;

        struct GatedSender {
            object: Bytes,
            requests: mpsc::UnboundedSender<ByteRange>,
            headers: Arc<Notify>,
            accepted: bool,
        }
        impl PartSender for GatedSender {
            fn send_part(
                &self,
                range: ByteRange,
                is_probe: bool,
            ) -> BoxFuture<'static, Result<PartAnswer>> {
                self.requests.send(range.clone()).unwrap();
                let headers = self.headers.clone();
                let accepted = self.accepted;
                let object = self.object.clone();
                Box::pin(async move {
                    if is_probe {
                        headers.notified().await;
                        if !accepted {
                            return Ok(PartAnswer::Declined);
                        }
                    }
                    let end = range.end_inclusive.unwrap();
                    let response = http::Response::builder()
                        .status(StatusCode::PARTIAL_CONTENT)
                        .header(
                            CONTENT_RANGE,
                            format!("bytes {}-{end}/{}", range.start, object.len()),
                        )
                        .body(object.slice(range.start as usize..=end as usize))
                        .unwrap();
                    Ok(PartAnswer::Ranged(response.into()))
                })
            }
        }

        let object: Bytes = (0..FRAME_LEN + 2 * PART_LEN)
            .map(|i| (i % 251) as u8)
            .collect();
        for deferred in [false, true] {
            for accepted in [false, true] {
                let (created, mut backing) = oneshot::channel();
                let (release, suffix) = oneshot::channel();
                let suffix_bytes = object.slice(FRAME_LEN..);
                let initial = object.clone();
                let first = stream::once(async move {
                    let frame: Arc<[u8]> = initial[..FRAME_LEN].into();
                    created.send(Arc::downgrade(&frame)).unwrap();
                    Ok(Bytes::from_owner(frame))
                })
                .chain(stream::once(async move {
                    suffix.await.unwrap();
                    Ok(suffix_bytes)
                }));
                let headers = Arc::new(Notify::new());
                let (requests, mut seen) = mpsc::unbounded_channel();
                let read = ParallelRead {
                    first: Box::pin(first),
                    span: ByteRange {
                        start: 0,
                        end_inclusive: Some(object.len() as u64 - 1),
                    },
                    origin: Url::parse("http://fixture.test/object").unwrap(),
                    sender: Arc::new(GatedSender {
                        object: object.clone(),
                        requests,
                        headers: headers.clone(),
                        accepted,
                    }),
                    limiter: PartLimiter::new(ParallelReadConfig {
                        part_bytes: PART_LEN as u64,
                        max_in_flight: 1,
                    }),
                    max_part_resumes: 0,
                };
                let (_reserve, recovery) = oneshot::channel();
                let mut body = if deferred {
                    parallel_read_stream_with_prefix_recovery(read, recovery)
                } else {
                    parallel_read_stream(read)
                };
                let frame = timeout(Duration::from_secs(1), body.next())
                    .await
                    .expect("a ready original frame is delivered during the header wait")
                    .unwrap()
                    .unwrap();
                assert_eq!(frame.as_ref(), &object[..FRAME_LEN]);
                let mut delivered = frame.to_vec();
                drop(frame);
                assert!(backing.try_recv().unwrap().upgrade().is_none());

                let probe_range = timeout(GUARD, seen.recv()).await.unwrap().unwrap();
                let probe_start = if deferred { FRAME_LEN } else { PART_LEN };
                assert_eq!(probe_range.start, probe_start as u64);
                if accepted && !deferred {
                    tokio::time::sleep(Duration::from_millis(2100)).await;
                }
                headers.notify_one();
                if !accepted {
                    release.send(()).unwrap();
                }
                delivered.extend(collect(body).await);
                assert_eq!(delivered, object);
                assert_eq!(
                    seen.len(),
                    if accepted {
                        // A deferred probe already supplied the first suffix part.
                        (object.len() - FRAME_LEN) / PART_LEN - usize::from(deferred)
                    } else {
                        0
                    }
                );
            }
        }
    }

    #[tokio::test]
    async fn cancelling_an_admission_wait_resumes_the_probe_deadline() {
        let (progress, _) = watch::channel(ProbeStatus::Headers);
        probe_headers(
            async {
                let mut wait = Box::pin(outside_probe_deadline(std::future::pending::<()>()));
                assert!(futures::poll!(&mut wait).is_pending());
                assert!(PROBE_DEADLINE.with(Cell::get).is_none());
                drop(wait);
                assert!(PROBE_DEADLINE.with(Cell::get).is_some());
            },
            &progress,
        )
        .await;
    }

    #[tokio::test]
    async fn a_queued_probe_delivers_original_frames_then_splits_at_the_unread_offset() {
        // Cover a frame inside the prefix, one on the boundary, one using part
        // of the queued probe and one covering multiple planned ranges.
        for delivered in [PART - 1, PART, PART + 2, 3 * PART + 2] {
            let mut origin = Origin::new(ranged).await;
            let limiter = limiter(1);
            let slots = limiter.semaphore_for(&origin.url);
            let held = slots.clone().acquire_owned().await.unwrap();
            let mut read = origin.read(&limiter).await;
            let (release, paused) = oneshot::channel();
            read.first = Box::pin(
                stream::iter([Ok(Bytes::from_static(&OBJECT[..delivered]))]).chain(stream::once(
                    async move {
                        paused.await.unwrap();
                        Ok(Bytes::from_static(&OBJECT[delivered..]))
                    },
                )),
            );
            let mut body = parallel_read_stream(read);
            let first = timeout(Duration::from_secs(1), body.next())
                .await
                .expect("the held origin slot must not delay the ready original frame")
                .unwrap()
                .unwrap();
            assert_eq!(first.as_ref(), &OBJECT[..delivered]);
            if delivered < PART {
                tokio::time::sleep(PROBE_HEAD_START + Duration::from_millis(200)).await;
            }
            assert_eq!(origin.counts.ranged.load(Ordering::SeqCst), 0);

            drop(held);
            let probe = origin.request().await;
            assert_eq!((probe.start, probe.end), (PART, 2 * PART - 1));
            let stalled = if delivered >= 2 * PART {
                // The redundant probe body stays open. Its slot must be released
                // before the re-planned suffix can arrive.
                Some(probe)
            } else {
                probe.finish();
                // Ensure acceptance before making the next original frame ready.
                drop(
                    timeout(GUARD, slots.acquire_owned())
                        .await
                        .unwrap()
                        .unwrap(),
                );
                let _ = release.send(());
                None
            };
            let next = delivered.max(2 * PART);
            let remaining = (OBJECT.len() - next).div_ceil(PART);
            let (rest, ()) = tokio::join!(collect(body), async {
                for offset in (next..OBJECT.len()).step_by(PART) {
                    let part = origin.request().await;
                    assert_eq!(part.start, offset);
                    part.finish();
                }
            });
            assert_eq!(rest, &OBJECT[delivered..]);
            assert!(stalled.is_none_or(|probe| probe.write.is_closed()));
            assert_eq!(origin.counts.ranged.load(Ordering::SeqCst), remaining + 1);
        }
    }

    #[tokio::test]
    async fn declined_queued_probe_keeps_the_crossing_bytes_and_the_terminal_error() {
        let origin = Origin::new(|_| StatusCode::OK).await;
        let limiter = limiter(1);
        let slots = limiter.semaphore_for(&origin.url);
        let held = slots.clone().acquire_owned().await.unwrap();
        let mut read = origin.read(&limiter).await;
        let cut = PART + 2;
        let error = Error::new(ErrorCode::Internal, "original response failed verification");
        read.first = Box::pin(stream::iter([
            Ok(Bytes::from_static(&OBJECT[..cut])),
            Ok(Bytes::from_static(&OBJECT[cut..])),
            Err(error.clone()),
        ]));
        let mut body = parallel_read_stream(read);
        assert_eq!(body.next().await.unwrap().unwrap(), &OBJECT[..cut]);
        assert_eq!(origin.counts.ranged.load(Ordering::SeqCst), 0);
        drop(held);
        drop(
            timeout(GUARD, slots.acquire_owned())
                .await
                .unwrap()
                .unwrap(),
        );
        assert_eq!(body.next().await.unwrap().unwrap(), &OBJECT[cut..]);
        assert_eq!(body.next().await.unwrap().unwrap_err(), error);
        assert!(body.next().await.is_none());
        assert_eq!(origin.counts.ranged.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn an_original_ending_after_the_prefix_can_still_use_the_queued_probe() {
        for terminal in [
            None,
            Some(Err(Error::new(ErrorCode::Transient, "body error"))),
        ] {
            let mut origin = Origin::new(ranged).await;
            let limiter = limiter(1);
            let held = limiter
                .semaphore_for(&origin.url)
                .acquire_owned()
                .await
                .unwrap();
            let mut read = origin.read(&limiter).await;
            let cut = PART + 1;
            read.first = Box::pin(
                stream::iter([Ok(Bytes::from_static(&OBJECT[..cut]))])
                    .chain(stream::iter(terminal)),
            );
            let mut body = parallel_read_stream(read);
            assert_eq!(body.next().await.unwrap().unwrap(), &OBJECT[..cut]);
            let mut rest = Box::pin(collect(body));
            assert!(futures::poll!(rest.as_mut()).is_pending());
            drop(held);
            let (bytes, ()) = tokio::join!(rest, origin.finish_requests(PART_REQUESTS));
            assert_eq!(bytes, &OBJECT[cut..]);
        }
    }

    #[tokio::test]
    async fn a_throttled_probe_leaves_the_original_response_available_before_retry_after() {
        struct Throttled(AtomicUsize);
        impl PartSender for Throttled {
            fn send_part(
                &self,
                _: ByteRange,
                is_probe: bool,
            ) -> BoxFuture<'static, Result<PartAnswer>> {
                assert!(is_probe);
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {
                    Ok(PartAnswer::HttpError(
                        Error::new(ErrorCode::Transient, "HTTP 429"),
                        Some(Duration::from_secs(30)),
                    ))
                })
            }
        }
        let origin = Origin::new(ranged).await;
        let mut read = origin.read(&limiter(1)).await;
        let sender = Arc::new(Throttled(AtomicUsize::new(0)));
        read.sender = sender.clone();
        read.max_part_resumes = 5;
        let bytes = timeout(Duration::from_secs(2), collect(parallel_read_stream(read)))
            .await
            .expect("the healthy original response finishes before another range retry");
        assert_eq!(bytes, OBJECT);
        assert_eq!(sender.0.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn decline_preserves_the_crossing_chunk_and_continues_the_first_response() {
        let origin = Origin::new(|_| StatusCode::OK).await;
        let mut read = origin.read(&limiter(3)).await;
        // Force a chunk across the prefix boundary and another chunk after it.
        read.first = Box::pin(stream::iter([
            Ok(Bytes::from_static(&OBJECT[..7])),
            Ok(Bytes::from_static(&OBJECT[7..])),
        ]));
        let mut stream = parallel_read_stream(read);
        assert_eq!(stream.next().await.unwrap().unwrap().as_ref(), &OBJECT[..7]);
        assert_eq!(collect(stream).await, &OBJECT[7..]);
        assert_eq!(origin.counts.ranged.load(Ordering::SeqCst), 1);
        assert_eq!(origin.counts.whole.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn decline_preserves_the_first_streams_terminal_error() {
        let origin = Origin::new(|_| StatusCode::OK).await;
        let mut read = origin.read(&limiter(2)).await;
        let error = Error::new(ErrorCode::Internal, "first response failed verification");
        read.first = Box::pin(stream::iter([
            Ok(Bytes::from_static(OBJECT)),
            Err(error.clone()),
        ]));
        let observed = parallel_read_stream(read)
            .try_for_each(|_| async { Ok(()) })
            .await;
        assert_eq!(observed, Err(error));
    }

    #[tokio::test]
    async fn exhausted_http_probe_retries_continue_on_the_original_response() {
        let origin = Origin::new(|_| StatusCode::SERVICE_UNAVAILABLE).await;
        // The original waits for the retried probe, so it cannot finish the
        // read before the retry is sent.
        assert_eq!(
            collect(parallel_read_stream(
                origin.read_after_answers(&limiter(1), 2).await
            ))
            .await,
            OBJECT
        );
        assert_eq!(origin.counts.ranged.load(Ordering::SeqCst), 2);
        assert_eq!(origin.counts.whole.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn exhausted_transport_probe_retries_continue_on_the_original_response() {
        let origin = Origin::new(|_| None).await;
        let mut read = origin.read(&limiter(1)).await;
        let first = read.first;
        let counts = origin.counts.clone();
        let slot = read.limiter.semaphore_for(&origin.url);
        read.first = Box::pin(
            stream::once(async move {
                // Keep the original body available until the last probe attempt finishes.
                while counts.ranged.load(Ordering::SeqCst) < 2 {
                    tokio::task::yield_now().await;
                }
                drop(slot.acquire().await.unwrap());
                first
            })
            .flatten(),
        );
        assert_eq!(collect(parallel_read_stream(read)).await, OBJECT);
        assert_eq!(origin.counts.ranged.load(Ordering::SeqCst), 2);
        assert_eq!(origin.counts.whole.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn exhausted_transport_retries_on_a_committed_part_fail_the_read() {
        let mut origin =
            Origin::new(|start| (start == PART).then_some(StatusCode::PARTIAL_CONTENT)).await;
        let read = parallel_read_stream(origin.read(&limiter(1)).await);
        let (result, ()) = tokio::join!(
            read.try_for_each(|_| async { Ok(()) }),
            origin.finish_requests(1)
        );
        assert_eq!(result.unwrap_err().code(), ErrorCode::Transient);
        assert_eq!(origin.counts.ranged.load(Ordering::SeqCst), 3);
        assert_eq!(origin.counts.whole.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn decline_rejects_surplus_bytes_in_the_crossing_or_a_later_frame() {
        let origin = Origin::new(|_| StatusCode::OK).await;
        for split in [0, PART, PART + 1, OBJECT.len()] {
            let mut read = origin.read(&limiter(2)).await;
            read.first = Box::pin(stream::iter([
                Ok(Bytes::from_static(&OBJECT[..split])),
                Ok(Bytes::from([&OBJECT[split..], b"!"].concat())),
            ]));
            let error = parallel_read_stream(read)
                .try_for_each(|_| async { Ok(()) })
                .await
                .unwrap_err();
            assert_eq!(error.code(), ErrorCode::Internal);
            assert_eq!(
                error.message(),
                "first response exceeded its declared length"
            );
        }
    }

    #[tokio::test]
    async fn unpolled_and_unsplit_reads_use_no_part_requests() {
        let origin = Origin::new(ranged).await;
        let limit = limiter(2);
        let unpolled = parallel_read_stream(origin.read(&limit).await);
        assert!(limit.origins.lock().is_empty());
        drop(unpolled);
        let mut single = origin.read(&limit).await;
        single.span.end_inclusive = Some(PART as u64 - 1);
        single.first = Box::pin(stream::iter([Ok(Bytes::from_static(&OBJECT[..PART]))]));
        assert_eq!(collect(parallel_read_stream(single)).await, &OBJECT[..PART]);
        let disabled = origin.read(&limiter(0)).await;
        assert_eq!(collect(parallel_read_stream(disabled)).await, OBJECT);
        assert_eq!(origin.counts.ranged.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn parked_part_retains_only_its_range_length_across_uneven_frames() {
        struct FramedPart(Arc<Notify>);

        impl PartSender for FramedPart {
            fn send_part(
                &self,
                range: ByteRange,
                _is_probe: bool,
            ) -> BoxFuture<'static, Result<PartAnswer>> {
                assert_eq!((range.start, range.end_inclusive), (16, Some(31)));
                let finished = self.0.clone();
                Box::pin(async move {
                    let frames = [&OBJECT[16..27], &OBJECT[27..]]
                        .map(|frame| Ok::<_, io::Error>(Bytes::from_static(frame)));
                    let body = stream::iter(frames).chain(stream::poll_fn(move |_| {
                        finished.notify_one();
                        Poll::Ready(None)
                    }));
                    let response = http::Response::new(::reqwest::Body::wrap_stream(body));
                    Ok(PartAnswer::Ranged(response.into()))
                })
            }
        }

        let finished = Arc::new(Notify::new());
        let read = ParallelRead {
            first: Box::pin(stream::iter([Ok(Bytes::from_static(&OBJECT[..16]))])),
            span: ByteRange {
                start: 0,
                end_inclusive: Some(31),
            },
            origin: Url::parse("https://example.test/object").unwrap(),
            sender: Arc::new(FramedPart(finished.clone())),
            limiter: PartLimiter::new(ParallelReadConfig {
                part_bytes: 16,
                max_in_flight: 1,
            }),
            max_part_resumes: 0,
        };
        let mut body = parallel_read_stream(read);
        assert_eq!(body.next().await.unwrap().unwrap(), &OBJECT[..16]);
        timeout(GUARD, finished.notified()).await.unwrap();
        let parked = body.next().await.unwrap().unwrap().try_into_mut().unwrap();
        assert_eq!(&parked[..], &OBJECT[16..]);
        assert_eq!(parked.capacity(), 16);
    }

    #[tokio::test]
    async fn truncated_part_resumes_at_the_first_missing_byte() {
        let mut origin = Origin::new(ranged).await;
        let stream = parallel_read_stream(origin.read(&limiter(1)).await);
        let (object, ()) = tokio::join!(collect(stream), async {
            let part = origin.request().await;
            assert_eq!((part.start, part.end), (4, 7));
            part.write.send(2).unwrap();
            let suffix = origin.request().await;
            assert_eq!((suffix.start, suffix.end), (6, 7));
            suffix.finish();
            origin.finish_requests(PART_REQUESTS - 1).await;
        });
        assert_eq!(object, OBJECT);
        assert_eq!(origin.counts.whole.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn one_slot_keeps_the_probe_deferred_until_the_recovered_prefix_is_delivered() {
        let mut origin = Origin::new(ranged).await;
        let mut read = origin.read(&limiter(1)).await;
        let (reserve, recovery) = oneshot::channel::<PrefixRecoveryRequest>();
        read.first = Box::pin(
            stream::once(async move {
                let (reply, verdict) = oneshot::channel();
                reserve.send(reply).unwrap();
                assert!(verdict.await.unwrap());
                Ok(Bytes::from_static(&OBJECT[..PART - 1]))
            })
            .chain(stream::iter([Ok(Bytes::from_static(
                &OBJECT[PART - 1..PART],
            ))])),
        );
        let mut stream = parallel_read_stream_with_prefix_recovery(read, recovery);
        let first = timeout(GUARD, stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(first.as_ref(), &OBJECT[..PART - 1]);
        assert!(
            timeout(Duration::from_millis(50), origin.requests.recv())
                .await
                .is_err()
        );

        let (rest, ()) = tokio::join!(collect(stream), origin.finish_requests(PART_REQUESTS));
        assert_eq!(rest, &OBJECT[PART - 1..]);
        assert_eq!(origin.counts.ranged.load(Ordering::SeqCst), PART_REQUESTS);
    }

    #[tokio::test]
    async fn huge_span_starts_just_the_probe() {
        let mut origin = Origin::new(ranged).await;
        let mut read = origin.split_read(&limiter(3)).await;
        read.span.end_inclusive = Some(u64::MAX - 1);
        let mut stream = parallel_read_stream(read);
        prefix(&mut stream).await;
        let probe = origin.request().await;
        assert_eq!((probe.start, probe.end), (PART, 2 * PART - 1));
        assert_eq!(origin.counts.ranged.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn transient_send_failure_retries_just_the_failed_range() {
        struct FailOnce {
            inner: Arc<dyn PartSender>,
            start: u64,
            attempts: AtomicUsize,
        }
        impl PartSender for FailOnce {
            fn send_part(
                &self,
                range: ByteRange,
                is_probe: bool,
            ) -> BoxFuture<'static, Result<PartAnswer>> {
                if range.start == self.start && self.attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Box::pin(async {
                        Err(Error::new(ErrorCode::Transient, "connection reset"))
                    });
                }
                self.inner.send_part(range, is_probe)
            }
        }

        // A probe and an ordinary part both retain their range and retry budget.
        for start in [PART, 2 * PART] {
            let mut origin = Origin::new(ranged).await;
            let mut read = origin.read(&limiter(2)).await;
            let sender = Arc::new(FailOnce {
                inner: read.sender,
                start: start as u64,
                attempts: AtomicUsize::new(0),
            });
            read.sender = sender.clone();
            let (object, ()) = tokio::join!(
                collect(parallel_read_stream(read)),
                origin.finish_requests(PART_REQUESTS)
            );
            assert_eq!(object, OBJECT);
            assert_eq!(sender.attempts.load(Ordering::SeqCst), 2);
            assert_eq!(origin.counts.whole.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn exhausted_resumes_end_the_read_without_delivering_a_partial_part() {
        let mut origin = Origin::new(ranged).await;
        let mut stream = parallel_read_stream(origin.split_read(&limiter(1)).await);
        prefix(&mut stream).await;
        let (item, ()) = tokio::join!(timeout(GUARD, stream.next()), async {
            origin.request().await.write.send(2).unwrap();
            origin.request().await.write.send(1).unwrap();
        });
        assert_eq!(
            item.unwrap().unwrap().unwrap_err().code(),
            ErrorCode::Transient
        );
        assert!(stream.next().await.is_none());
        assert_eq!(origin.counts.ranged.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn dropping_the_stream_aborts_all_stalled_requests() {
        let mut origin = Origin::new(ranged).await;
        let limiter = limiter(3);
        let mut stream = parallel_read_stream(origin.split_read(&limiter).await);
        let window = stalled_window(&mut origin, &mut stream, 3).await;
        drop(stream);
        origin.wait_active(0).await;
        assert!(window.into_iter().all(|p| p.write.is_closed()));
        assert_eq!(limiter.semaphore_for(&origin.url).available_permits(), 3);
        assert_eq!(origin.counts.ranged.load(Ordering::SeqCst), 3);
    }

    /// Wraps a sender so its parts give up on a silent body sooner.
    struct ShortIdle(Arc<dyn PartSender>, Duration);

    impl PartSender for ShortIdle {
        fn send_part(
            &self,
            range: ByteRange,
            is_probe: bool,
        ) -> BoxFuture<'static, Result<PartAnswer>> {
            self.0.send_part(range, is_probe)
        }

        fn part_idle_timeout(&self) -> Duration {
            self.1
        }
    }

    /// Answers one range with `Unusable` and counts how often it was asked.
    struct UnusableAt {
        inner: Arc<dyn PartSender>,
        start: u64,
        asked: Arc<AtomicUsize>,
    }

    impl PartSender for UnusableAt {
        fn send_part(
            &self,
            range: ByteRange,
            is_probe: bool,
        ) -> BoxFuture<'static, Result<PartAnswer>> {
            if range.start != self.start {
                return self.inner.send_part(range, is_probe);
            }
            self.asked.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                Ok(PartAnswer::Unusable(Error::new(
                    ErrorCode::Transient,
                    "credentials changed",
                )))
            })
        }
    }

    /// An unusable probe declines, so the original response finishes the
    /// read. An unusable committed part fails the read with its own error.
    /// Neither is retried: the sender already knows a retry cannot help.
    #[tokio::test]
    async fn an_unusable_part_is_not_retried() {
        let mut origin = Origin::new(ranged).await;
        let asked = Arc::new(AtomicUsize::new(0));
        let mut read = origin.read(&limiter(2)).await;
        read.max_part_resumes = 3;
        // The original holds its suffix back long enough for retries to show.
        read.first = Box::pin(
            stream::iter([Ok(Bytes::from_static(&OBJECT[..PART]))]).chain(stream::once(async {
                tokio::time::sleep(Duration::from_millis(400)).await;
                Ok(Bytes::from_static(&OBJECT[PART..]))
            })),
        );
        read.sender = Arc::new(UnusableAt {
            inner: read.sender.clone(),
            start: PART as u64,
            asked: asked.clone(),
        });
        assert_eq!(collect(parallel_read_stream(read)).await, OBJECT);
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert_eq!(origin.counts.ranged.load(Ordering::SeqCst), 0);

        let asked = Arc::new(AtomicUsize::new(0));
        let mut read = origin.read(&limiter(2)).await;
        read.max_part_resumes = 3;
        read.sender = Arc::new(UnusableAt {
            inner: read.sender.clone(),
            start: 2 * PART as u64,
            asked: asked.clone(),
        });
        let mut stream = parallel_read_stream(read);
        let outcome = async {
            let mut bytes = Vec::new();
            while let Some(item) = timeout(GUARD, stream.next()).await.unwrap() {
                match item {
                    Ok(chunk) => bytes.extend_from_slice(&chunk),
                    Err(error) => return (bytes, Some(error)),
                }
            }
            (bytes, None)
        };
        let (bytes, error) = tokio::select! {
            outcome = outcome => outcome,
            () = async { loop { origin.request().await.finish(); } } => unreachable!(),
        };
        assert!(bytes.len() <= 2 * PART && OBJECT.starts_with(&bytes));
        let error = error.expect("the unusable committed part fails the read");
        assert_eq!(error.code(), ErrorCode::Transient);
        assert_eq!(error.message(), "credentials changed");
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    /// A part whose body stops sending, on a connection that stays open,
    /// resumes once the idle budget passes, whatever the sender's client
    /// does about read timeouts. Its slot goes to the resumed request.
    #[tokio::test]
    async fn a_part_whose_body_stalls_resumes_after_the_idle_budget() {
        let mut origin = Origin::new(ranged).await;
        let limiter = limiter(2);
        let mut read = origin.read(&limiter).await;
        read.sender = Arc::new(ShortIdle(read.sender.clone(), Duration::from_millis(300)));
        let stream = parallel_read_stream(read);
        let parts = async {
            let mut stalled = None;
            for index in 0..=PART_REQUESTS {
                let part = origin.request().await;
                if index == 1 {
                    stalled = Some(part);
                } else {
                    part.finish();
                }
            }
            stalled.expect("the second part stalls")
        };
        let (object, stalled) = tokio::join!(collect(stream), parts);
        assert_eq!(object, OBJECT);
        assert_eq!(
            origin.counts.ranged.load(Ordering::SeqCst),
            PART_REQUESTS + 1,
            "the stalled part is fetched again"
        );
        drop(stalled);
    }

    #[tokio::test]
    async fn a_stalled_caller_releases_permits_without_spawning_more_parts() {
        let mut origin = Origin::new(ranged).await;
        let limiter = limiter(2);
        let mut paused = parallel_read_stream(origin.split_read(&limiter).await);
        let window = stalled_window(&mut origin, &mut paused, 2).await;
        for part in window {
            part.finish();
        }

        let other = parallel_read_stream(origin.split_read(&limiter).await);
        let (object, ()) = tokio::join!(collect(other), origin.finish_requests(PART_REQUESTS));
        assert_eq!(object, OBJECT);
        assert_eq!(
            origin.counts.ranged.load(Ordering::SeqCst),
            PART_REQUESTS + 2
        );
        let (suffix, ()) = tokio::join!(collect(paused), origin.finish_requests(PART_REQUESTS - 2));
        assert_eq!(suffix, &OBJECT[PART..]);
    }

    #[tokio::test]
    async fn a_failed_probe_preempts_a_stalled_or_broken_prefix() {
        let origin = Origin::new(|_| StatusCode::PRECONDITION_FAILED).await;
        let stalled: ReadStream = Box::pin(stream::pending());
        let broken: ReadStream = Box::pin(stream::iter([Err(Error::new(
            ErrorCode::Transient,
            "original body broke",
        ))]));
        for first in [stalled, broken] {
            let mut read = origin.read(&limiter(2)).await;
            read.first = first;
            let mut stream = parallel_read_stream(read);
            let err = timeout(GUARD, stream.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::ObjectModified);
            assert!(stream.next().await.is_none());
        }
        assert_eq!(origin.counts.ranged.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_later_decline_aborts_an_earlier_stalled_part() {
        let mut origin = Origin::new(|start| {
            if start == 2 * PART {
                StatusCode::OK
            } else {
                ranged(start)
            }
        })
        .await;
        let mut stream = parallel_read_stream(origin.split_read(&limiter(2)).await);
        prefix(&mut stream).await;
        let err = timeout(GUARD, stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Transient);
        assert!(
            err.message().contains("was not answered with that range"),
            "{err}"
        );
        assert!(stream.next().await.is_none());
        origin.wait_active(0).await;
        assert!(origin.request().await.write.is_closed());
    }

    #[tokio::test]
    async fn early_eof_reports_the_declared_length() {
        let origin = Origin::new(|_| StatusCode::OK).await;
        for end in [2, 7] {
            let mut read = origin.read(&limiter(2)).await;
            read.first = Box::pin(stream::iter([Ok(Bytes::from_static(&OBJECT[..end]))]));
            let mut stream = parallel_read_stream(read);
            let err = stream
                .by_ref()
                .try_for_each(|_| async { Ok(()) })
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::Transient);
            assert!(err.message().contains(&OBJECT.len().to_string()));
            assert!(stream.next().await.is_none());
        }
    }
}
