// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The producer against a scripted transport, on a paused clock. These run
//! the shipped timers: the clock moves only when every task is waiting, and
//! then to the nearest timer, so each test sees the producer's own schedule.

use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use futures::channel::mpsc::{UnboundedReceiver, UnboundedSender, unbounded};

use ovstorage_plugin::subscription::WatchCoalescer;

use super::*;
use crate::errors::map_status;
use crate::watch::transport::Opened;
use crate::watch::{
    CURSOR_GIVE_UP, DOWN_LAPSE_AFTER, Fence, PERSIST_CONFIRM_AFTER, PRODUCER_QUEUE, ProducerStream,
    TokenSignal, token_signal, upstream,
};

/// A piece of a replay large enough to count as the replay advancing.
const ADVANCE: usize = REPLAY_MIN_ADVANCE as usize + 4 * 1024;

const PING: &str = ": ping\n\n";
const RESET: &str = "event: reset\ndata: {\"reason\":\"cursor_too_old\"}\n\n";
/// A `changes` frame the plugin cannot read.
const GARBAGE: &str = "event: changes\ndata: nope\n\n";
const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);

fn ready(cursor: &str) -> String {
    format!("event: ready\ndata: {{\"cursor\":\"{cursor}\"}}\n\n")
}

fn reconnect(cursor: &str) -> String {
    format!("event: reconnect\ndata: {{\"cursor\":\"{cursor}\"}}\n\n")
}

/// A `changes` frame adding each of `paths`.
fn changes(cursor: &str, paths: &[&str]) -> String {
    let entries: Vec<String> = paths
        .iter()
        .map(|path| format!("{{\"path\":\"{path}\",\"op\":\"add\",\"size\":1}}"))
        .collect();
    format!(
        "event: changes\ndata: {{\"cursor\":\"{cursor}\",\"changes\":[{}]}}\n\n",
        entries.join(",")
    )
}

/// A `changes` frame adding `path` that is `bytes` long: JSON white space
/// fills it, the way a frame of many entries is long.
fn long_changes(cursor: &str, path: &str, bytes: usize) -> String {
    let short = changes(cursor, &[path]);
    let (body, end) = short.split_at(short.len() - "}\n\n".len());
    format!(
        "{body}{}{end}",
        " ".repeat(bytes.saturating_sub(short.len()))
    )
}

fn retry(after: Option<Duration>) -> OpenError {
    OpenError::Retry {
        error: transient("scripted transport failure"),
        after,
    }
}

fn not_served() -> OpenError {
    OpenError::Stuck {
        class: Stuck::NotServed,
        error: crate::watch::transport::not_served_error(),
    }
}

fn gone() -> OpenError {
    OpenError::Stuck {
        class: Stuck::Gone,
        error: map_status(404, None, false),
    }
}

enum Answer {
    Stream(UnboundedReceiver<Result<bytes::Bytes>>),
    Fail(OpenError),
    /// The open never resolves.
    Hang,
    Panic,
}

enum Lookup {
    Answer(std::result::Result<(), OpenError>),
    Hang,
}

/// One recorded events request.
#[derive(Clone, Debug)]
struct Opening {
    query: String,
    token: String,
    at: Instant,
}

/// Counts a future that was dropped before it resolved.
struct Abandoned(Arc<AtomicUsize>);

impl Drop for Abandoned {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// The writing end of one scripted stream. Dropping it ends the body.
struct Feed(UnboundedSender<Result<bytes::Bytes>>);

impl Feed {
    fn send(&self, chunk: &str) {
        self.0
            .unbounded_send(Ok(bytes::Bytes::copy_from_slice(chunk.as_bytes())))
            .expect("the stream is still read");
    }

    /// End the body with a read error, as a reset connection does.
    fn abort(self) {
        let _ = self.0.unbounded_send(Err(transient("connection reset")));
    }

    fn close(self) {}
}

type AnswerSource = Box<dyn Fn() -> Answer + Send>;
type LookupSource = Box<dyn Fn() -> Lookup + Send>;
type Condition = Box<dyn Fn() -> bool + Send>;

/// A transport that answers each open from a script. An open the script
/// does not cover panics, which ends the producer and fails the test.
struct Hub {
    root: Url,
    token: Mutex<String>,
    answers: Mutex<VecDeque<Answer>>,
    answer_fallback: Mutex<Option<AnswerSource>>,
    lookups: Mutex<VecDeque<Lookup>>,
    lookup_fallback: Mutex<Option<LookupSource>>,
    opens: Mutex<Vec<Opening>>,
    lookup_count: AtomicUsize,
    abandoned: Arc<AtomicUsize>,
    /// A token to install the first time the producer asks whether one is
    /// current while the condition holds.
    replacement: Mutex<Option<(Condition, String)>>,
}

impl Hub {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            root: address::parse("hf://buckets/acme/demo/").unwrap(),
            token: Mutex::new("old".into()),
            answers: Mutex::default(),
            answer_fallback: Mutex::default(),
            lookups: Mutex::default(),
            lookup_fallback: Mutex::default(),
            opens: Mutex::default(),
            lookup_count: AtomicUsize::new(0),
            abandoned: Arc::default(),
            replacement: Mutex::default(),
        })
    }

    fn push(&self, answer: Answer) {
        self.answers.lock().push_back(answer);
    }

    fn fail(&self, error: OpenError) {
        self.push(Answer::Fail(error));
    }

    /// Script the next open as a stream and return its writing end.
    fn stream(&self) -> Feed {
        let (tx, rx) = unbounded();
        self.push(Answer::Stream(rx));
        Feed(tx)
    }

    /// Script the next open as a stream that has already sent `chunk`.
    fn stream_sending(&self, chunk: &str) -> Feed {
        let feed = self.stream();
        feed.send(chunk);
        feed
    }

    fn set_token(&self, token: &str) {
        *self.token.lock() = token.into();
    }

    /// Install `token` the way a writer on another thread does: between
    /// two of the producer's steps, as soon as `when` holds. The producer
    /// finds it at the next comparison it makes; no signal is raised.
    fn replace_token_when(&self, when: impl Fn() -> bool + Send + 'static, token: &str) {
        *self.replacement.lock() = Some((Box::new(when), token.into()));
    }

    fn opens(&self) -> Vec<Opening> {
        self.opens.lock().clone()
    }

    fn open_count(&self) -> usize {
        self.opens.lock().len()
    }

    fn queries(&self) -> Vec<String> {
        self.opens().into_iter().map(|open| open.query).collect()
    }

    fn abandoned(&self) -> usize {
        self.abandoned.load(Ordering::SeqCst)
    }

    fn mark(&self) -> BearerMark {
        BearerMark::new(Some(SecretBytes(self.token.lock().as_bytes().to_vec())))
    }
}

#[async_trait]
impl EventsTransport for Hub {
    async fn bucket_answers(&self) -> std::result::Result<(), OpenError> {
        self.lookup_count.fetch_add(1, Ordering::SeqCst);
        let lookup = self.lookups.lock().pop_front().or_else(|| {
            self.lookup_fallback
                .lock()
                .as_ref()
                .map(|fallback| fallback())
        });
        match lookup.expect("an unscripted bucket lookup") {
            Lookup::Answer(answer) => answer,
            Lookup::Hang => {
                let _abandoned = Abandoned(self.abandoned.clone());
                std::future::pending().await
            }
        }
    }

    async fn open(&self, resume: &Resume) -> std::result::Result<Opened, OpenError> {
        self.opens.lock().push(Opening {
            query: match resume {
                Resume::Live => "live".into(),
                Resume::Cursor(cursor) => format!("cursor={cursor}"),
            },
            token: self.token.lock().clone(),
            at: Instant::now(),
        });
        let answer = self.answers.lock().pop_front().or_else(|| {
            self.answer_fallback
                .lock()
                .as_ref()
                .map(|fallback| fallback())
        });
        match answer.expect("an unscripted open") {
            Answer::Stream(body) => Ok(Opened {
                body: body.boxed(),
                bearer: self.mark(),
            }),
            Answer::Fail(error) => Err(error),
            Answer::Hang => {
                let _abandoned = Abandoned(self.abandoned.clone());
                std::future::pending().await
            }
            Answer::Panic => panic!("the scripted open panics"),
        }
    }

    fn bearer_is_current(&self, mark: &BearerMark) -> bool {
        let mut replacement = self.replacement.lock();
        if replacement.as_ref().is_some_and(|(when, _)| when())
            && let Some((_, token)) = replacement.take()
        {
            self.set_token(&token);
        }
        *mark == self.mark()
    }

    fn address_root(&self) -> &Url {
        &self.root
    }
}

/// Let every task run until it waits, without moving the clock.
async fn settle() {
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
}

/// Keep `feed` alive for `total` the way the Hub does: a ping every thirty
/// seconds.
async fn quiet(feed: &Feed, total: Duration) {
    let step = Duration::from_secs(30);
    let mut left = total;
    while left >= step {
        tokio::time::sleep(step).await;
        feed.send(PING);
        settle().await;
        left -= step;
    }
    tokio::time::sleep(left).await;
}

fn name(item: Item) -> String {
    let name = label(&item);
    if let Ok((_, ack)) = item {
        ack().expect("the ack is a no-op");
    }
    name
}

fn label(item: &Item) -> String {
    match item {
        Ok((BackendChangeEvent::Object { address, .. }, _)) => address
            .as_str()
            .strip_prefix("hf://buckets/acme/demo/")
            .expect("under the root")
            .to_string(),
        Ok((BackendChangeEvent::Lapsed { since }, _)) => {
            assert_eq!(*since, None);
            "Lapsed".into()
        }
        Err(error) => format!("Err({:?})", error.code()),
    }
}

/// A running producer and the consumer's end of its channel.
struct Watch {
    hub: Arc<Hub>,
    rx: tokio::sync::mpsc::Receiver<Queued>,
    /// The producer's end of the queue, to count what is in it.
    queue: tokio::sync::mpsc::WeakSender<Queued>,
    cancel: CancellationToken,
    signal: TokenSignal,
    withheld: Arc<Withheld>,
    task: tokio::task::JoinHandle<()>,
    started: Instant,
}

impl Watch {
    /// Establish against `hub`, whose first scripted answer must reach
    /// `ready`, and spawn the producer.
    async fn start(hub: &Arc<Hub>) -> Self {
        let cancel = CancellationToken::new();
        let persistence: Arc<Mutex<Persistence>> = Arc::default();
        let session = establish(hub.clone(), persistence.clone(), &cancel)
            .await
            .expect("the first open reaches ready");
        Self::follow(hub, session, cancel, token_signal(), persistence).await
    }

    async fn follow(
        hub: &Arc<Hub>,
        session: Session<Hub>,
        cancel: CancellationToken,
        signal: TokenSignal,
        persistence: Arc<Mutex<Persistence>>,
    ) -> Self {
        let started = Instant::now();
        let (tx, rx) = tokio::sync::mpsc::channel(PRODUCER_QUEUE);
        let queue = tx.downgrade();
        let withheld = Arc::new(Withheld::default());
        let task = tokio::spawn(run(
            session,
            tx,
            cancel.clone(),
            signal.subscribe(),
            persistence,
            withheld.clone(),
        ));
        settle().await;
        Self {
            hub: hub.clone(),
            rx,
            queue,
            cancel,
            signal,
            withheld,
            task,
            started,
        }
    }

    /// The next item, waiting for it as long as the producer runs.
    async fn next(&mut self) -> String {
        name(self.rx.recv().await.expect("the producer stopped").item)
    }

    /// Everything delivered so far, once every task has come to rest.
    async fn delivered(&mut self) -> Vec<String> {
        settle().await;
        let mut items = Vec::new();
        while let Ok(queued) = self.rx.try_recv() {
            items.push(name(queued.item));
        }
        items
    }

    /// Everything the producer queues until it comes to rest, as queued.
    async fn drain(&mut self) -> Vec<Queued> {
        let mut items = Vec::new();
        loop {
            settle().await;
            let before = items.len();
            while let Ok(queued) = self.rx.try_recv() {
                items.push(queued);
            }
            if items.len() == before {
                return items;
            }
        }
    }

    /// What the fan-out thread hands the watches of `queued`: each item is
    /// judged by the fence, off the runtime as that thread is.
    fn fan_out(&self, queued: Vec<Queued>) -> Vec<String> {
        let fence = Fence::new(self.hub.clone(), &self.signal, self.withheld.clone());
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    queued
                        .into_iter()
                        .filter_map(|queued| fence.admit(queued))
                        .map(|(item, _handing_on)| name(item))
                        .collect()
                })
                .join()
                .expect("the fence does not panic")
        })
    }

    fn rotate(&self, token: &str) {
        self.hub.set_token(token);
        self.signal.notify();
    }

    /// Wait until the hub has seen `count` opens.
    async fn opens(&self, count: usize) -> Vec<Opening> {
        while self.hub.open_count() < count {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        settle().await;
        self.hub.opens()
    }
}

/// How many items are in the queue behind `queue`.
fn queued(queue: &tokio::sync::mpsc::WeakSender<Queued>) -> usize {
    queue
        .upgrade()
        .map_or(0, |tx| tx.max_capacity() - tx.capacity())
}

/// Each queued item as its name and the token it was read under.
fn stamps(queued: &[Queued]) -> Vec<(String, &'static str)> {
    let mark = |token: &str| BearerMark::new(Some(SecretBytes(token.as_bytes().to_vec())));
    queued
        .iter()
        .map(|queued| {
            let token = match queued.read_under.as_deref() {
                None => "none",
                Some(read_under) if *read_under == mark("old") => "old",
                Some(read_under) if *read_under == mark("new") => "new",
                Some(_) => "another",
            };
            (label(&queued.item), token)
        })
        .collect()
}

fn assert_delay(actual: Duration, base: Duration) {
    assert!(
        actual >= base && actual <= base.mul_f64(1.25),
        "a delay of {actual:?} is outside [{base:?}, {:?}]",
        base.mul_f64(1.25)
    );
}

#[tokio::test(start_paused = true)]
async fn establish_times_out_when_no_head_comes() {
    let hub = Hub::new();
    hub.push(Answer::Hang);
    let start = Instant::now();
    let refused = establish(hub.clone(), Arc::default(), &CancellationToken::new())
        .await
        .err()
        .expect("no head, no session");
    assert_eq!(refused.error.code(), ErrorCode::Transient);
    assert_eq!(refused.hold, None);
    assert_eq!(start.elapsed(), EVENTS_HEAD_TIMEOUT);
    assert_eq!(hub.abandoned(), 1, "the request was dropped");
}

#[tokio::test(start_paused = true)]
async fn establish_times_out_when_ready_never_comes() {
    let hub = Hub::new();
    let feed = hub.stream();
    feed.send(PING);
    feed.send(&changes("c9", &["old.txt"]));
    let start = Instant::now();
    let refused = establish(hub.clone(), Arc::default(), &CancellationToken::new())
        .await
        .err()
        .expect("no ready, no session");
    assert_eq!(refused.error.code(), ErrorCode::Transient);
    assert_eq!(start.elapsed(), EVENTS_READY_TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn a_first_open_reports_what_ended_it() {
    let persistence: Arc<Mutex<Persistence>> = Arc::default();
    let cancel = CancellationToken::new();
    let open = |hub: &Arc<Hub>| {
        let (hub, persistence, cancel) = (hub.clone(), persistence.clone(), cancel.clone());
        async move {
            establish(hub, persistence, &cancel)
                .await
                .err()
                .expect("the open fails")
        }
    };
    // A `503` names its delay and asks for further opens to be held.
    let hub = Hub::new();
    hub.fail(OpenError::Retry {
        error: map_status(503, None, false),
        after: Some(Duration::from_secs(100)),
    });
    let refused = open(&hub).await;
    assert_eq!(refused.error.code(), ErrorCode::ResourceExhausted);
    assert!(refused.error.message().contains("retry in 100 s"));
    assert_eq!(refused.hold, Some(Duration::from_secs(100)));
    // Without a `Retry-After` the default hold applies.
    hub.fail(OpenError::Retry {
        error: map_status(429, None, false),
        after: None,
    });
    assert_eq!(open(&hub).await.hold, Some(RETRY_AFTER_DEFAULT));
    // So does it when the `Retry-After` works out to no wait at all.
    hub.fail(OpenError::Retry {
        error: map_status(503, None, false),
        after: Some(Duration::ZERO),
    });
    let refused = open(&hub).await;
    assert_eq!(refused.hold, Some(RETRY_AFTER_DEFAULT));
    assert!(refused.error.message().contains("retry in 10 s"));
    // A transport failure is `Transient` and holds nothing.
    hub.fail(retry(None));
    let refused = open(&hub).await;
    assert_eq!(refused.error.code(), ErrorCode::Transient);
    assert_eq!(refused.hold, None);
    // A `reset` in place of `ready`, and a stream that ends before it.
    hub.stream_sending(RESET).close();
    assert_eq!(open(&hub).await.error.code(), ErrorCode::Transient);
    hub.stream_sending(PING).close();
    assert_eq!(open(&hub).await.error.code(), ErrorCode::Transient);
    // A token replaced while the request was in flight is tried again.
    hub.fail(OpenError::StaleBearer);
    let _feed = hub.stream_sending(&ready("c0"));
    assert!(
        establish(hub.clone(), persistence.clone(), &cancel)
            .await
            .is_ok()
    );
    // A cancel while the head is awaited drops the request.
    hub.push(Answer::Hang);
    let waiting = tokio::spawn(open(&hub));
    settle().await;
    cancel.cancel();
    assert_eq!(waiting.await.unwrap().error.code(), ErrorCode::Cancelled);
    assert_eq!(hub.abandoned(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_silent_stream_is_dropped_after_the_idle_timeout_and_resumed() {
    let hub = Hub::new();
    let _silent = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    let resumed = hub.stream_sending(&ready("c0"));
    tokio::time::sleep(EVENTS_IDLE_TIMEOUT + SECOND).await;
    let opens = watch.opens(2).await;
    assert_eq!(hub.queries(), ["live", "cursor=c0"]);
    assert_eq!(opens[1].at - opens[0].at, EVENTS_IDLE_TIMEOUT);
    resumed.send(&changes("c1", &["s.txt"]));
    assert_eq!(watch.delivered().await, ["s.txt"], "no Lapsed, no error");
}

#[tokio::test(start_paused = true)]
async fn a_chunk_read_after_the_idle_deadline_ends_the_session_and_is_discarded() {
    let hub = Hub::new();
    let stalled = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    // The chunk is in the socket, and the task does not run for eighty
    // seconds: its read completes after the idle deadline.
    stalled.send(&changes("c1", &["late.txt"]));
    let _resumed = hub.stream_sending(&format!("{}{}", changes("c1", &["late.txt"]), ready("c1")));
    tokio::time::advance(EVENTS_IDLE_TIMEOUT + Duration::from_secs(5)).await;
    assert_eq!(
        watch.delivered().await,
        ["late.txt"],
        "delivered once, from the replay"
    );
    // The discarded chunk's cursor was not adopted.
    assert_eq!(hub.queries(), ["live", "cursor=c0"]);
}

#[tokio::test(start_paused = true)]
async fn pings_keep_a_quiet_stream_open() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    quiet(&feed, MINUTE * 5).await;
    assert_eq!(hub.open_count(), 1);
    feed.send(&changes("c1", &["a.txt"]));
    assert_eq!(watch.delivered().await, ["a.txt"]);
}

#[tokio::test(start_paused = true)]
async fn a_twenty_minute_recycle_on_a_quiet_bucket_lapses_once_after_the_new_ready() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    quiet(&feed, MINUTE * 20).await;
    assert_eq!(watch.delivered().await, Vec::<String>::new());
    let next = hub.stream();
    feed.send(&reconnect("c0"));
    feed.close();
    settle().await;
    // The cursor is past its window by the producer's clock, so it is not
    // sent: one request, without a resume point, and at once.
    let opens = hub.opens();
    assert_eq!(hub.queries(), ["live", "live"]);
    assert_eq!(opens[1].at - watch.started, MINUTE * 20);
    assert_eq!(
        watch.delivered().await,
        Vec::<String>::new(),
        "nothing is reported before the new stream is ready"
    );
    next.send(&ready("c1"));
    assert_eq!(watch.delivered().await, ["Lapsed"]);
    next.send(&changes("c2", &["s.txt"]));
    assert_eq!(watch.delivered().await, ["s.txt"]);
}

#[tokio::test(start_paused = true)]
async fn a_rotation_past_the_cursor_window_lapses_once() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    quiet(&feed, CURSOR_GIVE_UP + MINUTE).await;
    let next = hub.stream_sending(&ready("c1"));
    watch.rotate("new");
    assert_eq!(watch.delivered().await, ["Lapsed"]);
    let opens = hub.opens();
    assert_eq!(hub.queries(), ["live", "live"]);
    assert_eq!(opens[1].token, "new");
    next.send(&changes("c2", &["s.txt"]));
    assert_eq!(watch.delivered().await, ["s.txt"]);
}

#[tokio::test(start_paused = true)]
async fn a_cut_at_fourteen_minutes_on_a_quiet_bucket_resumes_by_cursor_without_a_lapse() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    quiet(&feed, MINUTE * 14).await;
    let resumed = hub.stream_sending(&ready("c0"));
    feed.abort();
    settle().await;
    let opens = hub.opens();
    assert_eq!(hub.queries(), ["live", "cursor=c0"]);
    assert_eq!(opens[1].at - watch.started, MINUTE * 14, "reopened at once");
    resumed.send(&changes("c1", &["s.txt"]));
    assert_eq!(watch.delivered().await, ["s.txt"]);
}

#[tokio::test(start_paused = true)]
async fn a_recycle_after_a_recent_change_resumes_by_cursor_without_a_lapse() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    quiet(&feed, MINUTE * 19).await;
    feed.send(&changes("c1", &["a.txt"]));
    quiet(&feed, MINUTE).await;
    let resumed = hub.stream_sending(&ready("c1"));
    feed.send(&reconnect("c1"));
    feed.close();
    settle().await;
    assert_eq!(hub.queries(), ["live", "cursor=c1"]);
    resumed.send(&changes("c2", &["s.txt"]));
    assert_eq!(watch.delivered().await, ["a.txt", "s.txt"]);
}

#[tokio::test(start_paused = true)]
async fn a_change_after_a_quiet_recycle_arrives_once() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    quiet(&feed, MINUTE * 20).await;
    let next = hub.stream_sending(&ready("c1"));
    feed.send(&reconnect("c0"));
    feed.close();
    settle().await;
    next.send(&changes("c2", &["x.txt"]));
    assert_eq!(watch.delivered().await, ["Lapsed", "x.txt"]);
    assert_eq!(hub.open_count(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_stream_quiet_for_nineteen_minutes_is_left_open_and_still_delivers() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    quiet(&feed, MINUTE * 19).await;
    feed.send(&changes("c1", &["a.txt"]));
    assert_eq!(watch.delivered().await, ["a.txt"]);
    assert_eq!(hub.open_count(), 1, "a healthy stream is never closed");
}

#[tokio::test(start_paused = true)]
async fn a_frame_that_shares_a_chunk_with_ready_is_handed_from_establish_to_run() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&format!(
        "{}{}{}",
        changes("c8", &["before.txt"]),
        ready("c0"),
        changes("c1", &["a.txt"])
    ));
    let mut watch = Watch::start(&hub).await;
    assert_eq!(
        watch.delivered().await,
        ["a.txt"],
        "the frame before ready predates the watch; the one after it is delivered once"
    );
    hub.push(Answer::Hang);
    feed.close();
    watch.opens(2).await;
    assert_eq!(hub.queries(), ["live", "cursor=c1"]);
}

#[tokio::test(start_paused = true)]
async fn reconnect_delays_double_to_the_cap_and_reset_after_a_healthy_session() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    for _ in 0..7 {
        hub.fail(retry(None));
    }
    let healthy = hub.stream_sending(&ready("c0"));
    feed.close();
    let opens = watch.opens(9).await;
    let bases = [1, 2, 4, 8, 16, 32, 60, 60];
    for (index, base) in bases.into_iter().enumerate() {
        assert_delay(
            opens[index + 1].at - opens[index].at,
            Duration::from_secs(base),
        );
    }
    // A session that lives thirty seconds past ready is healthy: its end
    // is followed by a reopen at once, and the delay starts over.
    tokio::time::sleep(HEALTHY_SESSION + SECOND).await;
    hub.fail(retry(None));
    hub.push(Answer::Hang);
    let closed_at = Instant::now();
    healthy.close();
    let opens = watch.opens(11).await;
    assert_eq!(opens[9].at, closed_at);
    assert_delay(opens[10].at - opens[9].at, SECOND);
    assert_eq!(
        watch.delivered().await,
        ["Lapsed"],
        "the outage notice, and nothing else: every reopen was by cursor"
    );
    assert!(hub.queries()[1..].iter().all(|query| query == "cursor=c0"));
}

#[tokio::test(start_paused = true)]
async fn a_ladder_step_is_taken_without_a_delay() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    // A `reset` to the cursor.
    hub.stream_sending(RESET).close();
    let second = hub.stream_sending(&ready("c1"));
    feed.close();
    let opens = watch.opens(3).await;
    assert_eq!(opens[2].at, opens[1].at);
    assert_eq!(watch.delivered().await, ["Lapsed"]);
    // A `400` to the cursor.
    hub.fail(OpenError::ResumeRefused(transient("refused")));
    let third = hub.stream_sending(&ready("c2"));
    second.close();
    let opens = watch.opens(5).await;
    assert_eq!(opens[4].at, opens[3].at);
    assert_eq!(watch.delivered().await, ["Lapsed"]);
    // A `ready` that does not confirm the cursor.
    let unrelated = hub.stream_sending(&ready("c9"));
    let _fourth = hub.stream_sending(&ready("c3"));
    third.close();
    let opens = watch.opens(7).await;
    assert_eq!(opens[6].at, opens[5].at);
    assert_eq!(watch.delivered().await, ["Lapsed"]);
    assert!(
        unrelated.0.is_closed(),
        "the unconfirmed stream was dropped"
    );
    assert_eq!(
        hub.queries(),
        [
            "live",
            "cursor=c0",
            "live",
            "cursor=c1",
            "live",
            "cursor=c2",
            "live"
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn a_retry_after_longer_than_the_reconnect_delay_is_waited_in_its_place() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    hub.fail(retry(Some(Duration::from_secs(7))));
    // A delay past the cap is waited for the cap only.
    hub.fail(retry(Some(Duration::from_secs(86_400))));
    let resumed = hub.stream_sending(&ready("c0"));
    feed.close();
    let opens = watch.opens(4).await;
    assert_eq!(opens[2].at - opens[1].at, Duration::from_secs(7));
    assert_eq!(opens[3].at - opens[2].at, RETRY_AFTER_CAP);
    resumed.send(&changes("c1", &["s.txt"]));
    assert_eq!(
        watch.delivered().await,
        ["Lapsed", "s.txt"],
        "the wait passed a minute, so the outage was reported; the resume was exact"
    );
}

/// A `Retry-After` of zero, which is also what an HTTP date already past
/// works out to, does not shorten the reconnect delay: the reopens stay on
/// the doubling delay for as long as the Hub answers so.
#[tokio::test(start_paused = true)]
async fn a_zero_retry_after_on_a_reopen_waits_the_reconnect_delay() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    for _ in 0..4 {
        hub.fail(retry(Some(Duration::ZERO)));
    }
    let resumed = hub.stream_sending(&ready("c0"));
    feed.close();
    let opens = watch.opens(6).await;
    for (index, base) in [1, 2, 4, 8, 16].into_iter().enumerate() {
        assert_delay(
            opens[index + 1].at - opens[index].at,
            Duration::from_secs(base),
        );
    }
    resumed.send(&changes("c1", &["s.txt"]));
    assert_eq!(watch.delivered().await, ["s.txt"]);
    assert!(hub.queries()[1..].iter().all(|query| query == "cursor=c0"));
}

/// A replay split into `parts` chunks.
fn in_parts(replay: &str, parts: usize) -> Vec<&str> {
    let step = replay.len().div_ceil(parts);
    (0..parts)
        .map(|part| &replay[(part * step).min(replay.len())..((part + 1) * step).min(replay.len())])
        .collect()
}

/// The Hub answers a cursor with the whole replay before `ready`. While
/// enough of it keeps arriving in each ready timeout the session is kept,
/// however long past the ready timeout the replay takes.
#[tokio::test(start_paused = true)]
async fn a_replay_that_keeps_arriving_outlasts_the_ready_timeout() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    let resumed = hub.stream();
    feed.close();
    let opens = watch.opens(2).await;
    let replay = format!(
        "{}{}",
        long_changes("c1", "r.txt", ADVANCE * 4),
        ready("c1")
    );
    let step = Duration::from_secs(15);
    assert!(step < EVENTS_READY_TIMEOUT && step * 3 > EVENTS_READY_TIMEOUT * 2);
    let parts = in_parts(&replay, 4);
    resumed.send(parts[0]);
    for part in &parts[1..] {
        tokio::time::sleep(step).await;
        resumed.send(part);
        settle().await;
    }
    assert!(opens[1].at.elapsed() > EVENTS_READY_TIMEOUT * 2);
    assert_eq!(
        watch.delivered().await,
        ["r.txt"],
        "the replay was delivered whole, without a Lapsed"
    );
    resumed.send(&changes("c2", &["s.txt"]));
    assert_eq!(watch.delivered().await, ["s.txt"]);
    assert_eq!(hub.queries(), ["live", "cursor=c0"], "one resume");
}

/// A replay that stops arriving is dropped once the ready timeout has
/// passed since it last advanced, and the same cursor is sent again.
#[tokio::test(start_paused = true)]
async fn a_replay_that_stalls_is_dropped_and_the_cursor_is_sent_again() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    let stalled = hub.stream();
    let resumed = hub.stream_sending(&format!("{}{}", changes("c1", &["r.txt"]), ready("c1")));
    feed.close();
    watch.opens(2).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    let replay = long_changes("c1", "r.txt", ADVANCE * 2);
    stalled.send(in_parts(&replay, 2)[0]);
    let sent_at = Instant::now();
    let opens = watch.opens(3).await;
    // The wait is measured from the last advance, and the reopen follows
    // the reconnect delay.
    assert_delay(
        opens[2].at - sent_at - EVENTS_READY_TIMEOUT,
        Duration::from_secs(2),
    );
    assert!(stalled.0.is_closed(), "the stalled stream was dropped");
    assert_eq!(hub.queries(), ["live", "cursor=c0", "cursor=c0"]);
    assert_eq!(watch.delivered().await, ["r.txt"]);
    drop(resumed);
}

/// A replay that is still arriving is kept however long it takes: here one
/// frame of some megabytes and its `ready` come a piece every fifteen
/// seconds for more than ten minutes. The watch is told `Lapsed` once, when
/// no stream has been live for a minute, and then receives the replay
/// whole; the slow replay itself costs no `Lapsed` and no second request.
#[tokio::test(start_paused = true)]
async fn a_replay_still_arriving_after_ten_minutes_is_kept_and_delivered_whole() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    let resumed = hub.stream();
    feed.close();
    let opens = watch.opens(2).await;
    let replay = format!(
        "{}{}",
        long_changes("c1", "r.txt", ADVANCE * 44),
        ready("c1")
    );
    let step = Duration::from_secs(15);
    assert!(step < EVENTS_READY_TIMEOUT);
    for piece in replay.as_bytes().chunks(ADVANCE) {
        tokio::time::sleep(step).await;
        resumed.send(std::str::from_utf8(piece).expect("the replay is ASCII"));
        settle().await;
    }
    assert!(opens[1].at.elapsed() > MINUTE * 10);
    assert_eq!(
        watch.delivered().await,
        ["Lapsed", "r.txt"],
        "the outage notice at a minute, then the replay"
    );
    resumed.send(&changes("c2", &["s.txt"]));
    assert_eq!(watch.delivered().await, ["s.txt"]);
    assert_eq!(hub.queries(), ["live", "cursor=c0"], "one resume");
}

/// A replay that comes a few bytes at a time is not arriving: the session
/// is dropped once the ready timeout has passed since its head, as one that
/// sent nothing is, and the same cursor is sent again. Nothing holds a
/// cursor session short of `ready` by sending it a byte now and then.
#[tokio::test(start_paused = true)]
async fn a_replay_that_trickles_is_dropped_like_one_that_stalled() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    let trickle = hub.stream();
    let _resumed = hub.stream_sending(&format!("{}{}", changes("c1", &["r.txt"]), ready("c1")));
    feed.close();
    let opens = watch.opens(2).await;
    let replay = changes("c1", &["r.txt"]);
    for piece in replay.as_bytes().chunks(2).take(3) {
        tokio::time::sleep(Duration::from_secs(15)).await;
        // The stream may have been dropped by now.
        let _ = trickle
            .0
            .unbounded_send(Ok(bytes::Bytes::copy_from_slice(piece)));
        settle().await;
    }
    let reopened = watch.opens(3).await;
    assert!(trickle.0.is_closed(), "the trickling stream was dropped");
    assert_delay(
        reopened[2].at - opens[1].at - EVENTS_READY_TIMEOUT,
        Duration::from_secs(2),
    );
    assert_eq!(hub.queries(), ["live", "cursor=c0", "cursor=c0"]);
    assert_eq!(watch.delivered().await, ["r.txt"], "no Lapsed");
}

/// Bytes that complete no `changes` frame hold a cursor session short of
/// `ready` only for as many of them as the largest frame has: here events
/// the plugin ignores keep coming, each long enough to count as an advance.
/// Once they amount to the frame limit they no longer start the wait over,
/// and the session is dropped a ready timeout later.
#[tokio::test(start_paused = true)]
async fn events_that_are_no_replay_hold_a_cursor_session_for_one_frame_limit_of_bytes() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    let noise = hub.stream();
    let _live = hub.stream_sending(&ready("c9"));
    feed.close();
    let opens = watch.opens(2).await;
    let event = format!("event: other\ndata: {}\n\n", "x".repeat(ADVANCE));
    let step = Duration::from_secs(15);
    let mut sent = 0;
    while !noise.0.is_closed() {
        assert!(sent < 4 * MAX_FRAME_BYTES, "the session is still held");
        noise.send(&event);
        sent += event.len();
        tokio::time::sleep(step).await;
        settle().await;
    }
    // The last event that started the wait over is the one that took the
    // count to the limit; one or two more were sent before the drop.
    assert!(
        sent >= MAX_FRAME_BYTES && sent <= MAX_FRAME_BYTES + 3 * event.len(),
        "{sent} bytes were sent before the session was dropped"
    );
    // The cursor has aged out by now, so the next stream is opened without
    // one and reports `Lapsed` after the outage notice.
    let reopened = watch.opens(3).await;
    assert!(reopened[2].at - opens[1].at > CURSOR_GIVE_UP);
    assert_eq!(hub.queries(), ["live", "cursor=c0", "live"]);
    assert_eq!(watch.delivered().await, ["Lapsed", "Lapsed"]);
}

/// A keep-alive comment is not part of the replay. A cursor session that
/// sends only those is dropped once the ready timeout has passed since its
/// head, and the same cursor is sent again.
#[tokio::test(start_paused = true)]
async fn keep_alive_comments_do_not_hold_a_replay_that_is_not_arriving() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    let stalled = hub.stream();
    let _resumed = hub.stream_sending(&format!("{}{}", changes("c1", &["r.txt"]), ready("c1")));
    feed.close();
    let opens = watch.opens(2).await;
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_secs(15)).await;
        // The stream may have been dropped by now.
        let _ = stalled
            .0
            .unbounded_send(Ok(bytes::Bytes::from_static(PING.as_bytes())));
        settle().await;
    }
    let reopened = watch.opens(3).await;
    assert!(stalled.0.is_closed(), "the stalled stream was dropped");
    // The wait is measured from the head, and the reopen follows the
    // reconnect delay.
    assert_delay(
        reopened[2].at - opens[1].at - EVENTS_READY_TIMEOUT,
        Duration::from_secs(2),
    );
    assert_eq!(hub.queries(), ["live", "cursor=c0", "cursor=c0"]);
    assert_eq!(watch.delivered().await, ["r.txt"], "no Lapsed");
}

/// A stream opened without a cursor owes nothing before `ready`, so its
/// wait is measured from the response head whatever arrives meanwhile.
#[tokio::test(start_paused = true)]
async fn a_reopen_without_a_cursor_must_reach_ready_within_the_ready_timeout_of_its_head() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let watch = Watch::start(&hub).await;
    hub.stream_sending(RESET).close();
    let slow = hub.stream();
    hub.push(Answer::Hang);
    feed.close();
    let opens = watch.opens(3).await;
    assert_eq!(hub.queries(), ["live", "cursor=c0", "live"]);
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_secs(8)).await;
        let _ = slow
            .0
            .unbounded_send(Ok(bytes::Bytes::from_static(PING.as_bytes())));
        settle().await;
    }
    let opens_after = watch.opens(4).await;
    assert!(slow.0.is_closed(), "the stream was dropped");
    assert_delay(
        opens_after[3].at - opens[2].at - EVENTS_READY_TIMEOUT,
        Duration::from_secs(2),
    );
}

#[tokio::test(start_paused = true)]
async fn a_rotated_token_discards_the_frame_in_hand_and_reopens() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    let _resumed = hub.stream_sending(&format!("{}{}", changes("c1", &["a.txt"]), ready("c1")));
    // The frame arrives and the token is replaced before the task runs.
    feed.send(&changes("c1", &["a.txt"]));
    watch.rotate("new");
    assert_eq!(
        watch.delivered().await,
        ["a.txt"],
        "once, read under the new token"
    );
    let opens = hub.opens();
    assert_eq!(hub.queries(), ["live", "cursor=c0"]);
    assert_eq!(opens[1].token, "new");
    assert_eq!(opens[1].at, watch.started, "reopened at once");
    assert!(feed.0.is_closed(), "the old stream was closed");
}

#[tokio::test(start_paused = true)]
async fn a_rotation_while_the_first_open_waits_for_ready_reopens_under_the_new_token() {
    let hub = Hub::new();
    let feed = hub.stream();
    let cancel = CancellationToken::new();
    let persistence: Arc<Mutex<Persistence>> = Arc::default();
    let signal = token_signal();
    let opening = tokio::spawn({
        let (hub, persistence, cancel) = (hub.clone(), persistence.clone(), cancel.clone());
        async move { establish(hub, persistence, &cancel).await }
    });
    settle().await;
    // The head has arrived under the old token. The token is replaced, and
    // the signal raised, before `ready` and before the producer subscribes.
    hub.set_token("new");
    signal.notify();
    feed.send(&format!("{}{}", ready("c0"), changes("c1", &["a.txt"])));
    let session = opening.await.unwrap().expect("ready arrived");
    let _resumed = hub.stream_sending(&format!("{}{}", changes("c1", &["a.txt"]), ready("c1")));
    let mut watch = Watch::follow(&hub, session, cancel, signal, persistence).await;
    assert_eq!(
        watch.delivered().await,
        ["a.txt"],
        "the frame read under the old token is discarded and replayed once"
    );
    let opens = hub.opens();
    assert_eq!(hub.queries(), ["live", "cursor=c0"]);
    assert_eq!(opens[1].token, "new");
    assert!(feed.0.is_closed());
}

#[tokio::test(start_paused = true)]
async fn a_rotation_seen_only_on_a_wake_reopens_at_the_next_chunk() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    let _resumed = hub.stream_sending(&format!("{}{}", changes("c1", &["a.txt"]), ready("c1")));
    // No signal: the comparison made on every chunk is the backstop.
    hub.set_token("new");
    settle().await;
    assert_eq!(hub.open_count(), 1);
    feed.send(&changes("c1", &["a.txt"]));
    assert_eq!(watch.delivered().await, ["a.txt"]);
    assert_eq!(hub.queries(), ["live", "cursor=c0"]);
    assert_eq!(hub.opens()[1].token, "new");
}

#[tokio::test(start_paused = true)]
async fn a_token_signal_with_an_unchanged_token_does_not_reopen() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    watch.rotate("old");
    settle().await;
    feed.send(&changes("c1", &["a.txt"]));
    assert_eq!(watch.delivered().await, ["a.txt"]);
    assert_eq!(hub.open_count(), 1);
}

/// A resume replays more changes than the queue holds, and the token is
/// replaced while the producer waits for room. The hand-over stops there:
/// nothing further is queued, the stream is reopened at once under the new
/// token, and the changes queued under the old one are withheld at the
/// fan-out. The cursor had already moved past what was dropped, so the
/// watch is told `Lapsed`, once, when the new stream is live.
#[tokio::test(start_paused = true)]
async fn a_token_replaced_while_a_replay_has_filled_the_queue_stops_the_hand_over_and_lapses() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    let replaying = hub.stream();
    feed.close();
    watch.opens(2).await;
    let paths: Vec<String> = (0..PRODUCER_QUEUE * 2)
        .map(|index| format!("r{index}.txt"))
        .collect();
    let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
    replaying.send(&changes("c1", &paths));
    settle().await;
    assert_eq!(
        queued(&watch.queue),
        PRODUCER_QUEUE,
        "the queue is full and the producer waits for room"
    );

    let fresh = hub.stream_sending(&ready("c1"));
    let replaced_at = Instant::now();
    watch.rotate("new");
    settle().await;
    let opens = hub.opens();
    assert_eq!(hub.queries(), ["live", "cursor=c0", "cursor=c1"]);
    assert_eq!(opens[2].token, "new");
    assert_eq!(opens[2].at, replaced_at, "reopened at once");
    assert!(replaying.0.is_closed(), "the old stream was closed");

    let queue = watch.drain().await;
    let stamped = stamps(&queue);
    assert_eq!(stamped.len(), PRODUCER_QUEUE + 1);
    for (index, item) in stamped[..PRODUCER_QUEUE].iter().enumerate() {
        assert_eq!(*item, (format!("r{index}.txt"), "old"));
    }
    assert_eq!(
        stamped[PRODUCER_QUEUE],
        ("Lapsed".to_string(), "none"),
        "the second half of the replay was dropped, and the Lapsed follows ready"
    );
    assert_eq!(Instant::now(), replaced_at, "nothing was waited for");

    // The fan-out thread withholds every change the old stream queued,
    // and the one Lapsed covers them: the producer adds no other.
    assert_eq!(watch.fan_out(queue), ["Lapsed"]);
    assert_eq!(watch.withheld.last(), PRODUCER_QUEUE as u64);
    fresh.send(&changes("c2", &["s.txt"]));
    let queue = watch.drain().await;
    assert_eq!(watch.fan_out(queue), ["s.txt"], "no second Lapsed");
}

/// A change is in the queue when the token is replaced. The producer
/// dropped nothing, so its resume is exact; the fan-out thread withholds
/// the queued change and says so, and the producer covers it with one
/// `Lapsed` from the stream that is live under the new token.
#[tokio::test(start_paused = true)]
async fn a_change_withheld_at_the_fan_out_is_covered_by_one_lapsed_from_the_new_stream() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    feed.send(&changes("c1", &["a.txt"]));
    settle().await;
    let fresh = hub.stream_sending(&ready("c1"));
    watch.rotate("new");
    let queue = watch.drain().await;
    assert_eq!(stamps(&queue), [("a.txt".to_string(), "old")]);
    assert_eq!(hub.queries(), ["live", "cursor=c1"]);
    assert_eq!(watch.fan_out(queue), Vec::<String>::new(), "withheld");
    let queue = watch.drain().await;
    assert_eq!(watch.fan_out(queue), ["Lapsed"]);
    fresh.send(&changes("c2", &["s.txt"]));
    let queue = watch.drain().await;
    assert_eq!(watch.fan_out(queue), ["s.txt"], "one Lapsed");
}

/// The first `count` events of a watch, taken on a blocking thread.
async fn take(mut stream: BackendChangeStream, count: usize) -> (Vec<String>, BackendChangeStream) {
    tokio::task::spawn_blocking(move || {
        let events = stream
            .by_ref()
            .take(count)
            .map(|event| label(&event.map(|event| (event, Box::new(|| Ok(())) as AckHandle))))
            .collect();
        (events, stream)
    })
    .await
    .expect("the watch is read")
}

/// The whole path from the stream to two watches, through the SDK's
/// coalescer and its fan-out thread. Changes read under the old token are
/// in the producer's queue when the token is replaced, and a second watch
/// is opened after that. Neither watch receives one of them: both receive
/// the `Lapsed` that covers them and then what the new stream sends.
#[tokio::test(start_paused = true)]
async fn a_watch_opened_after_the_token_was_replaced_receives_nothing_read_under_the_old_one() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let signal = token_signal();
    let coalescer = WatchCoalescer::new();
    let open = || {
        coalescer.subscribe(
            "events".to_string(),
            address::parse("hf://buckets/acme/demo/d/").unwrap(),
            WatchDirectoryOptions {
                recursive: true,
                ..WatchDirectoryOptions::default()
            },
            SECOND,
            None,
            upstream(hub.clone(), signal.clone(), Arc::default(), Arc::default()),
        )
    };
    let first = open().await.expect("the first watch opens the stream");

    // The fan-out thread is held at its comparison, where the token's
    // writer holds it, so the changes stay on the plugin's side of it.
    let held = signal.handing_on.clone().lock_owned().await;
    let paths: Vec<String> = (0..PRODUCER_QUEUE * 2)
        .map(|index| format!("d/old{index}.txt"))
        .collect();
    let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
    feed.send(&changes("c1", &paths));
    settle().await;

    let fresh = hub.stream_sending(&ready("c1"));
    fresh.send(&changes("c2", &["d/new.txt"]));
    hub.set_token("new");
    signal.notify();
    let second = open().await.expect("the second watch joins the stream");
    drop(held);

    let (first_events, _first) = take(first, 2).await;
    let (second_events, _second) = take(second, 2).await;
    assert_eq!(first_events, ["Lapsed", "d/new.txt"]);
    assert_eq!(second_events, ["Lapsed", "d/new.txt"]);
    let opens = hub.opens();
    assert_eq!(
        hub.queries(),
        ["live", "cursor=c1"],
        "the join sent nothing"
    );
    assert_eq!(opens[1].token, "new");
    assert!(feed.0.is_closed(), "the old stream was closed");
}

/// Two frames arrive in one chunk and the token is replaced when the first
/// has been queued. The second is never given to the follower, so the
/// cursor stays at the first and the resume under the new token replays
/// the second exactly: no `Lapsed`.
#[tokio::test(start_paused = true)]
async fn a_token_replaced_between_two_frames_of_one_chunk_drops_the_second_and_replays_it() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    let _resumed = hub.stream_sending(&format!("{}{}", changes("c2", &["b.txt"]), ready("c2")));
    let queue = watch.queue.clone();
    hub.replace_token_when(move || queued(&queue) == 1, "new");
    feed.send(&format!(
        "{}{}",
        changes("c1", &["a.txt"]),
        changes("c2", &["b.txt"])
    ));
    assert_eq!(
        stamps(&watch.drain().await),
        [("a.txt".to_string(), "old"), ("b.txt".to_string(), "new")],
        "the second frame is delivered once, read under the new token"
    );
    let opens = hub.opens();
    assert_eq!(hub.queries(), ["live", "cursor=c1"]);
    assert_eq!(opens[1].token, "new");
    assert_eq!(opens[1].at, watch.started, "reopened at once");
    assert!(feed.0.is_closed(), "the old stream was closed");
}

#[tokio::test(start_paused = true)]
async fn a_401_under_a_token_that_has_since_changed_is_retried() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    hub.fail(OpenError::StaleBearer);
    let resumed = hub.stream_sending(&ready("c0"));
    feed.close();
    let opens = watch.opens(3).await;
    assert_eq!(opens[2].at, opens[1].at, "retried at once");
    resumed.send(&changes("c1", &["s.txt"]));
    assert_eq!(watch.delivered().await, ["s.txt"]);
}

#[tokio::test(start_paused = true)]
async fn a_401_under_the_current_token_ends_the_stream() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    hub.fail(OpenError::Terminal(map_status(401, None, false)));
    feed.close();
    assert_eq!(watch.next().await, "Err(AuthRequired)");
    assert!(watch.rx.recv().await.is_none(), "one error, then the end");
    watch.task.await.unwrap();
    assert_eq!(hub.open_count(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_not_served_answer_after_ready_is_retried_and_lapses_at_a_minute() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    // Attempts at about 1, 3, 7, 15 and 31 seconds fail; the next, past a
    // minute, is served.
    for _ in 0..5 {
        hub.fail(not_served());
    }
    let resumed = hub.stream_sending(&ready("c0"));
    feed.close();
    assert_eq!(watch.next().await, "Lapsed");
    assert_eq!(watch.started.elapsed(), DOWN_LAPSE_AFTER);
    watch.opens(7).await;
    resumed.send(&changes("c1", &["s.txt"]));
    assert_eq!(
        watch.delivered().await,
        ["s.txt"],
        "a recovery by cursor sends no second Lapsed"
    );
    assert!(hub.queries()[1..].iter().all(|query| query == "cursor=c0"));
}

#[tokio::test(start_paused = true)]
async fn a_not_served_answer_that_persists_five_minutes_ends_the_stream_unsupported() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    *hub.answer_fallback.lock() = Some(Box::new(|| Answer::Fail(not_served())));
    feed.close();
    assert_eq!(watch.next().await, "Lapsed");
    let error = watch
        .rx
        .recv()
        .await
        .expect("the terminal error")
        .item
        .err()
        .expect("an error");
    assert_eq!(error.code(), ErrorCode::Unsupported);
    assert_eq!(
        error.next_action(),
        Some("list the bucket on the cadence you need")
    );
    let opens = hub.opens();
    assert!(opens.len() > 5, "at least five answers: {}", opens.len());
    assert!(opens.last().unwrap().at - opens[1].at >= PERSIST_CONFIRM_AFTER);
    assert!(watch.rx.recv().await.is_none());
    watch.task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_missing_bucket_that_persists_five_minutes_ends_the_stream_not_found() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    *hub.answer_fallback.lock() = Some(Box::new(|| Answer::Fail(OpenError::RouteMissing)));
    *hub.lookup_fallback.lock() = Some(Box::new(|| Lookup::Answer(Err(gone()))));
    feed.close();
    assert_eq!(watch.next().await, "Lapsed");
    assert_eq!(watch.next().await, "Err(NotFound)");
    let opens = hub.opens();
    assert!(opens.last().unwrap().at - opens[1].at >= PERSIST_CONFIRM_AFTER);
    assert_eq!(
        hub.lookup_count.load(Ordering::SeqCst),
        opens.len() - 1,
        "one bucket lookup after each events 404"
    );
    assert!(watch.rx.recv().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn five_unreadable_sessions_inside_twenty_seconds_do_not_end_the_stream() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    // Four more sessions that each reach ready and then send a frame that
    // cannot be read, then one that stays.
    for index in 1..=4 {
        hub.stream_sending(&format!("{}{GARBAGE}", ready(&format!("c{index}"))))
            .close();
    }
    let stays = hub.stream_sending(&ready("c5"));
    feed.send(GARBAGE);
    for session in 2..=6 {
        assert_eq!(
            watch.next().await,
            "Lapsed",
            "each reopen after an unreadable frame reports Lapsed once it is live"
        );
        if session == 5 {
            // The fifth session sent its unreadable frame with its `ready`:
            // the reconnect delays before it are one, two, four and eight
            // seconds, each lengthened by up to a quarter.
            assert_delay(watch.started.elapsed(), Duration::from_secs(15));
        }
    }
    stays.send(&changes("c6", &["s.txt"]));
    assert_eq!(watch.delivered().await, ["s.txt"]);
    assert!(
        hub.queries().iter().all(|query| query == "live"),
        "an unreadable session is never resumed by cursor"
    );
    assert!(!watch.task.is_finished());
}

#[tokio::test(start_paused = true)]
async fn unreadable_sessions_that_persist_five_minutes_end_the_stream_internal() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    *hub.answer_fallback.lock() = Some(Box::new(|| {
        let (tx, rx) = unbounded();
        Feed(tx).send(&format!("{}{GARBAGE}", ready("c1")));
        Answer::Stream(rx)
    }));
    feed.send(GARBAGE);
    let mut lapses = 0;
    let last = loop {
        match watch.next().await.as_str() {
            "Lapsed" => lapses += 1,
            other => break other.to_string(),
        }
    };
    assert_eq!(last, "Err(Internal)");
    assert!(lapses >= 4, "the stream kept reopening: {lapses}");
    assert!(watch.started.elapsed() >= PERSIST_CONFIRM_AFTER);
    assert!(watch.rx.recv().await.is_none());
}

#[tokio::test(start_paused = true)]
async fn an_open_that_meets_a_confirmed_class_answers_its_terminal_code() {
    let hub = Hub::new();
    let persistence: Arc<Mutex<Persistence>> = Arc::default();
    let cancel = CancellationToken::new();
    // Four opens over five minutes meet a route that is not served.
    for _ in 0..4 {
        hub.fail(not_served());
        let refused = establish(hub.clone(), persistence.clone(), &cancel)
            .await
            .err()
            .expect("not served");
        assert_eq!(refused.error.code(), ErrorCode::Transient);
        tokio::time::sleep(Duration::from_secs(75)).await;
    }
    // The fifth, five minutes after the first, confirms the class.
    hub.fail(not_served());
    let refused = establish(hub.clone(), persistence.clone(), &cancel)
        .await
        .err()
        .expect("not served");
    assert_eq!(refused.error.code(), ErrorCode::Unsupported);
    // The request is still sent each time, and a later open answers the
    // terminal code at once.
    tokio::time::sleep(MINUTE * 90).await;
    hub.fail(not_served());
    let refused = establish(hub.clone(), persistence.clone(), &cancel)
        .await
        .err()
        .expect("not served");
    assert_eq!(refused.error.code(), ErrorCode::Unsupported);
    assert_eq!(hub.open_count(), 6);

    // A missing bucket is `NotFound` at the first open already.
    hub.fail(OpenError::RouteMissing);
    hub.lookups.lock().push_back(Lookup::Answer(Err(gone())));
    let refused = establish(hub.clone(), Arc::default(), &cancel)
        .await
        .err()
        .expect("missing");
    assert_eq!(refused.error.code(), ErrorCode::NotFound);
    // An events `404` on a bucket that answers is the unserved route.
    hub.fail(OpenError::RouteMissing);
    hub.lookups.lock().push_back(Lookup::Answer(Ok(())));
    let refused = establish(hub.clone(), Arc::default(), &cancel)
        .await
        .err()
        .expect("not served");
    assert_eq!(refused.error.code(), ErrorCode::Transient);
}

#[tokio::test(start_paused = true)]
async fn a_panic_in_the_run_loop_reaches_the_subscriber_as_an_error() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let watch = Watch::start(&hub).await;
    hub.push(Answer::Panic);
    feed.close();
    let Watch {
        rx, cancel, task, ..
    } = watch;
    assert!(task.await.unwrap_err().is_panic());
    // The fan-out thread reads the channel through `ProducerStream`.
    let fence = Fence::new(hub.clone(), &token_signal(), Arc::default());
    let mut stream = ProducerStream::new(rx, cancel, fence);
    let (first, second) = std::thread::spawn(move || (stream.next(), stream.next()))
        .join()
        .unwrap();
    let error = first.expect("an item").err().expect("an error");
    assert_eq!(error.code(), ErrorCode::Internal);
    assert!(second.is_none());
}

#[tokio::test(start_paused = true)]
async fn cancel_ends_the_task_while_it_sleeps_between_attempts() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    feed.close();
    settle().await;
    assert_eq!(hub.open_count(), 1, "the reconnect delay is being waited");
    let before = Instant::now();
    watch.cancel.cancel();
    settle().await;
    assert!(watch.task.is_finished());
    assert!(
        watch.rx.recv().await.is_none(),
        "no error is sent on cancel"
    );
    assert_eq!(Instant::now(), before, "nothing was waited for");
    assert_eq!(hub.open_count(), 1);
}

#[tokio::test(start_paused = true)]
async fn cancel_ends_the_task_while_a_reopen_awaits_its_head() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    hub.push(Answer::Hang);
    feed.close();
    watch.opens(2).await;
    assert_eq!(hub.abandoned(), 0);
    let before = Instant::now();
    watch.cancel.cancel();
    settle().await;
    assert!(watch.task.is_finished());
    assert_eq!(hub.abandoned(), 1, "the request in flight was dropped");
    assert!(watch.rx.recv().await.is_none());
    assert_eq!(Instant::now(), before);
}

#[tokio::test(start_paused = true)]
async fn cancel_ends_the_task_while_a_reopen_awaits_ready() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    let waiting = hub.stream();
    feed.close();
    watch.opens(2).await;
    let before = Instant::now();
    watch.cancel.cancel();
    settle().await;
    assert!(watch.task.is_finished());
    assert!(waiting.0.is_closed(), "the response was dropped");
    assert!(watch.rx.recv().await.is_none());
    assert_eq!(Instant::now(), before);
}

#[tokio::test(start_paused = true)]
async fn cancel_ends_the_task_while_the_bucket_lookup_is_pending() {
    let hub = Hub::new();
    let feed = hub.stream_sending(&ready("c0"));
    let mut watch = Watch::start(&hub).await;
    hub.fail(OpenError::RouteMissing);
    hub.lookups.lock().push_back(Lookup::Hang);
    feed.close();
    watch.opens(2).await;
    assert_eq!(hub.lookup_count.load(Ordering::SeqCst), 1);
    let before = Instant::now();
    watch.cancel.cancel();
    settle().await;
    assert!(watch.task.is_finished());
    assert_eq!(hub.abandoned(), 1, "the lookup in flight was dropped");
    assert!(watch.rx.recv().await.is_none());
    assert_eq!(Instant::now(), before);
}
