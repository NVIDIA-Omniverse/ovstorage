// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The async driver of one connection's events stream. [`establish`] opens
//! the first stream and waits for its `ready`; [`run`] then follows it for
//! as long as a watch is open, reopening it whenever it ends.
//!
//! Every timer of the stream lives here, because the events request carries
//! no deadline of its own: the wait for a response head, the wait for
//! `ready` (measured from the head, or on a cursor request from the last
//! advance of the replay, because the Hub sends the whole replay before
//! `ready`), and the idle gap between two reads. Every await `run` makes
//! races the cancel token, so the task, its request and its socket all end
//! when the last watch closes; nothing waits for a ping, a head or a lookup.
//!
//! A change is handed on only while the connection's token is the one the
//! change was read under. The token is compared before each frame is given
//! to the follower, before each event is queued, and while an event waits
//! for room in the queue; a change is queued with the token it was read
//! under, so the fan-out thread can make the comparison once more. When the
//! token has changed, the rest of the old stream is dropped and the stream
//! is reopened under the new one. A frame the follower never saw is brought
//! back by the resume, which starts before it. A change that was dropped
//! after the cursor had moved past it is covered by one `Lapsed` once the
//! new stream is live.
//!
//! A failure the stream can recover from is absorbed here and never reaches
//! the watches as an error, because one upstream error ends every watch on
//! the connection.

use std::collections::VecDeque;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use futures::StreamExt;
use futures::stream::BoxStream;
use ovstorage_plugin::subscription::AckHandle;
use ovstorage_plugin::*;
use parking_lot::Mutex;
use tokio::time::Instant;

use super::feed::{FeedEvent, decode};
use super::follower::{End, Flow, Follower, LapseClass, Plan, Resume};
use super::persist::{Persistence, Stuck};
use super::sse::{SseFrame, SseParser};
use super::transport::{BearerMark, EventsTransport, OpenError, classify_route_missing};
use super::{
    EVENTS_HEAD_TIMEOUT, EVENTS_IDLE_TIMEOUT, EVENTS_READY_TIMEOUT, HEALTHY_SESSION,
    MAX_FRAME_BYTES, RECONNECT_DELAY_MAX, RECONNECT_DELAY_MIN, REPLAY_MIN_ADVANCE, RETRY_AFTER_CAP,
    RETRY_AFTER_DEFAULT, WATCH_LOG_TARGET, held_error,
};

pub(crate) type Item = Result<(BackendChangeEvent, AckHandle)>;

/// One item on its way from the producer to the fan-out thread.
pub(crate) struct Queued {
    pub(crate) item: Item,
    /// The token a change was read under. `None` for a `Lapsed` and for the
    /// terminal error, which carry nothing the Hub sent.
    pub(crate) read_under: Option<Arc<BearerMark>>,
    /// The item's place in the queue, counted from one.
    pub(crate) seq: u64,
}

/// What the fan-out thread tells the producer about the changes it
/// withheld because the connection's token was no longer the one they were
/// read under.
#[derive(Default)]
pub(crate) struct Withheld {
    /// The place in the queue of the last change withheld; zero for none.
    last: AtomicU64,
    wake: tokio::sync::Notify,
}

impl Withheld {
    pub(crate) fn note(&self, seq: u64) {
        self.last.fetch_max(seq, Ordering::SeqCst);
        self.wake.notify_one();
    }

    pub(crate) fn last(&self) -> u64 {
        self.last.load(Ordering::SeqCst)
    }
}

/// Whether every event given to [`Producer::emit`] was queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sent {
    All,
    /// The connection's token was replaced: the changes not yet queued were
    /// dropped.
    Cut,
}

/// How many times a first open is repeated at once because the
/// connection's token changed while its request was in flight.
const STALE_BEARER_RETRIES: usize = 2;

/// Why a first open failed. `hold` is set when the Hub asked to come back
/// later: further first opens are refused locally for that long.
#[derive(Debug)]
pub(crate) struct Refused {
    pub(crate) error: Error,
    pub(crate) hold: Option<Duration>,
}

impl From<Error> for Refused {
    fn from(error: Error) -> Self {
        Self { error, hold: None }
    }
}

/// One open response body and what reading it needs.
struct Body {
    chunks: BoxStream<'static, Result<bytes::Bytes>>,
    parser: SseParser,
    /// When the previous read completed; the response head counts.
    last_read: Instant,
    /// The token the stream was opened under.
    bearer: Arc<BearerMark>,
}

/// A stream that has reached `ready`, handed from [`establish`] to [`run`].
pub(crate) struct Session<T> {
    transport: Arc<T>,
    follower: Follower,
    body: Body,
    ready_at: Instant,
    /// Frames parsed from the chunk that carried `ready`, after it.
    pending: VecDeque<SseFrame>,
}

fn transient(message: &'static str) -> Error {
    Error::new(ErrorCode::Transient, message)
}

fn cancelled() -> Error {
    Error::new(
        ErrorCode::Cancelled,
        "watch_directory cancelled while the bucket's change feed was opening",
    )
}

/// The terminal error of a class the persistence rule confirmed. A missing
/// bucket keeps the error its answer mapped to.
fn confirmed_error(class: Stuck, carried: Error) -> Error {
    match class {
        Stuck::NotServed => Error::new(
            ErrorCode::Unsupported,
            "the Hub does not answer this bucket's change-feed route as a feed",
        )
        .with_next_action("list the bucket on the cadence you need"),
        Stuck::Gone => carried,
        Stuck::Unreadable => Error::new(
            ErrorCode::Internal,
            "the Hub's change feed for this bucket could not be read",
        ),
    }
}

/// Why a stream did not reach `ready`.
enum NotReady {
    Failed(Error),
    Unreadable,
}

fn unreadable_at_open() -> Error {
    transient("the bucket's change feed sent a frame that could not be read")
}

/// Run `future` unless `cancel` fires first.
async fn unless_cancelled<F: Future>(
    cancel: &CancellationToken,
    future: F,
) -> std::result::Result<F::Output, Refused> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(cancelled().into()),
        output = future => Ok(output),
    }
}

/// What a first open answers for `failure`. An answer that is retried like
/// an outage is counted, and answers its terminal code once confirmed.
fn refusal_at_open(failure: OpenError, persistence: &Mutex<Persistence>) -> Refused {
    match failure {
        OpenError::Terminal(error) | OpenError::ResumeRefused(error) => error.into(),
        OpenError::Stuck { class, error } => {
            if persistence.lock().note(class, Instant::now()) {
                confirmed_error(class, error).into()
            } else {
                error.into()
            }
        }
        OpenError::Retry { error, after } if error.code() == ErrorCode::ResourceExhausted => {
            // A delay of zero holds nothing, so it is taken as none named.
            let hold = after
                .filter(|after| !after.is_zero())
                .unwrap_or(RETRY_AFTER_DEFAULT)
                .min(RETRY_AFTER_CAP);
            Refused {
                error: held_error(hold),
                hold: Some(hold),
            }
        }
        OpenError::Retry { error, .. } => {
            Error::new(ErrorCode::Transient, error.message().to_string()).into()
        }
        OpenError::StaleBearer => {
            transient("the connection's token changed while the bucket's change feed was opening")
                .into()
        }
        OpenError::RouteMissing => super::transport::not_served_error().into(),
    }
}

/// Open the connection's first stream, without a resume point, and wait for
/// its `ready`. The watch starts there: a `changes` frame that precedes
/// `ready` predates it and is dropped.
pub(crate) async fn establish<T: EventsTransport>(
    transport: Arc<T>,
    persistence: Arc<Mutex<Persistence>>,
    cancel: &CancellationToken,
) -> std::result::Result<Session<T>, Refused> {
    let mut stale = 0;
    let opened = loop {
        let attempt = unless_cancelled(
            cancel,
            tokio::time::timeout(EVENTS_HEAD_TIMEOUT, transport.open(&Resume::Live)),
        )
        .await?;
        let failure = match attempt {
            Err(_) => {
                return Err(transient(
                    "the Hub sent no response head for the bucket's change feed in time",
                )
                .into());
            }
            Ok(Ok(opened)) => break opened,
            Ok(Err(OpenError::RouteMissing)) => {
                classify_route_missing(unless_cancelled(cancel, transport.bucket_answers()).await?)
            }
            Ok(Err(other)) => other,
        };
        match failure {
            OpenError::StaleBearer if stale < STALE_BEARER_RETRIES => stale += 1,
            other => return Err(refusal_at_open(other, &persistence)),
        }
    };

    let head_at = Instant::now();
    let mut follower = Follower::new();
    follower.opened(&Resume::Live, head_at);
    let mut body = Body {
        chunks: opened.body,
        parser: SseParser::new(MAX_FRAME_BYTES),
        last_read: head_at,
        bearer: Arc::new(opened.bearer),
    };
    let mut pending = VecDeque::new();
    let root = transport.address_root().clone();
    let until_ready = async {
        // Nothing is delivered before `ready` on a stream opened without a
        // resume point.
        let mut dropped = Vec::new();
        loop {
            let chunk = match body.chunks.next().await {
                Some(Ok(chunk)) => chunk,
                None | Some(Err(_)) => {
                    return Err(NotReady::Failed(transient(
                        "the bucket's change feed ended before it was ready",
                    )));
                }
            };
            body.last_read = Instant::now();
            if body.parser.push(&chunk, &mut pending).is_err() {
                return Err(NotReady::Unreadable);
            }
            while let Some(frame) = pending.pop_front() {
                let Ok(event) = decode(&frame) else {
                    return Err(NotReady::Unreadable);
                };
                let flow = follower.on_event(
                    event,
                    &root,
                    body.last_read,
                    SystemTime::now(),
                    &mut dropped,
                );
                match flow {
                    Flow::Continue => {}
                    Flow::Ready => return Ok(()),
                    Flow::Ended(End::Reset) => {
                        return Err(NotReady::Failed(transient(
                            "the Hub reset the bucket's change feed before it was ready",
                        )));
                    }
                    Flow::Ended(_) => {
                        return Err(NotReady::Failed(transient(
                            "the bucket's change feed ended before it was ready",
                        )));
                    }
                }
            }
        }
    };
    let waited = unless_cancelled(
        cancel,
        tokio::time::timeout(EVENTS_READY_TIMEOUT, until_ready),
    )
    .await?;
    match waited {
        Ok(Ok(())) => {}
        Ok(Err(NotReady::Failed(error))) => return Err(error.into()),
        Ok(Err(NotReady::Unreadable)) => {
            return Err(refusal_at_open(
                OpenError::Stuck {
                    class: Stuck::Unreadable,
                    error: unreadable_at_open(),
                },
                &persistence,
            ));
        }
        Err(_) => {
            return Err(transient("the bucket's change feed did not become ready in time").into());
        }
    }
    Ok(Session {
        transport,
        follower,
        ready_at: body.last_read,
        body,
        pending,
    })
}

/// Follow `session` until `cancel` fires or the stream ends for good. The
/// task ends in exactly two ways: on cancel, or after sending one terminal
/// error.
pub(crate) async fn run<T: EventsTransport>(
    session: Session<T>,
    tx: tokio::sync::mpsc::Sender<Queued>,
    cancel: CancellationToken,
    rotation: tokio::sync::watch::Receiver<u64>,
    persistence: Arc<Mutex<Persistence>>,
    withheld: Arc<Withheld>,
) {
    let Session {
        transport,
        follower,
        body,
        ready_at,
        pending,
    } = session;
    let mut producer = Producer {
        transport,
        follower,
        tx,
        cancel,
        rotation,
        rotation_open: true,
        persistence,
        backoff: Backoff::default(),
        withheld,
        seq: 0,
        lapse_seq: 0,
    };
    let first = Live {
        body,
        resumed: false,
        head_at: ready_at,
        advanced_at: ready_at,
        uncredited: 0,
        credited: 0,
        ready_at: Some(ready_at),
        frames: pending,
        healthy_noted: false,
    };
    if let Exit::Terminal(error) = producer.drive(first).await {
        tokio::select! {
            biased;
            _ = producer.cancel.cancelled() => {}
            _ = producer.tx.send(Queued {
                item: Err(error),
                read_under: None,
                seq: producer.seq + 1,
            }) => {}
        }
    }
}

/// Why the producer stopped.
enum Exit {
    Cancelled,
    Terminal(Error),
}

/// One session from its response head to its end.
struct Live {
    body: Body,
    /// The request named a cursor, so a replay may precede `ready`.
    resumed: bool,
    head_at: Instant,
    /// When the replay last advanced: at the head, at each `changes` frame
    /// completed, and each time [`REPLAY_MIN_ADVANCE`] further bytes of
    /// events had been read.
    advanced_at: Instant,
    /// The bytes of events read since the replay last advanced.
    uncredited: u64,
    /// The bytes of events that have advanced the replay since the last
    /// `changes` frame completed.
    credited: u64,
    ready_at: Option<Instant>,
    /// Frames parsed and not yet handed to the follower.
    frames: VecDeque<SseFrame>,
    /// The session has been counted as healthy.
    healthy_noted: bool,
}

impl Live {
    /// When the wait for `ready` ends; `None` once it has come. A stream
    /// opened without a cursor owes nothing before `ready` and has the
    /// ready timeout from its head. A cursor request is answered with the
    /// replay first, so its wait starts over each time the replay advances:
    /// see [`Self::changes_completed`] and [`Self::events_read`].
    fn ready_by(&self) -> Option<Instant> {
        if self.ready_at.is_some() {
            return None;
        }
        Some(if self.resumed {
            self.advanced_at + EVENTS_READY_TIMEOUT
        } else {
            self.head_at + EVENTS_READY_TIMEOUT
        })
    }

    /// A `changes` frame was completed: it is delivered and moves the cursor
    /// forward, so the replay has advanced, however many such frames it
    /// takes.
    fn changes_completed(&mut self, now: Instant) {
        self.advanced_at = now;
        self.uncredited = 0;
        self.credited = 0;
    }

    /// A read brought `read` bytes of events; a keep-alive comment brings
    /// none. The replay has advanced once [`REPLAY_MIN_ADVANCE`] of them
    /// have come since it last did, so a replay that arrives more slowly
    /// than that in each ready timeout is taken as stalled. Bytes advance
    /// it only until [`MAX_FRAME_BYTES`] of them have: a `changes` frame is
    /// no longer than that, so past it the bytes are not completing one.
    /// The wait without a completed `changes` frame is therefore bounded,
    /// at one ready timeout for each [`REPLAY_MIN_ADVANCE`] of a frame of
    /// the largest size.
    fn events_read(&mut self, read: u64, now: Instant) {
        self.uncredited += read;
        if self.uncredited >= REPLAY_MIN_ADVANCE && self.credited < MAX_FRAME_BYTES as u64 {
            self.credited += self.uncredited;
            self.uncredited = 0;
            self.advanced_at = now;
        }
    }

    /// Whether the session lived long enough past `ready` for the next
    /// reopen to be taken at once.
    fn healthy(&self, now: Instant) -> bool {
        self.ready_at
            .is_some_and(|ready_at| now.duration_since(ready_at) >= HEALTHY_SESSION)
    }
}

/// The delay between reopen attempts after a session that was not healthy:
/// doubling from the minimum to the maximum, each lengthened by up to a
/// quarter so that watchers cut together do not return together.
struct Backoff {
    next: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            next: RECONNECT_DELAY_MIN,
        }
    }
}

impl Backoff {
    fn next(&mut self) -> Duration {
        let base = self.next;
        self.next = (base * 2).min(RECONNECT_DELAY_MAX);
        let draw = std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish()
            % 1024;
        base + base.mul_f64(0.25 * draw as f64 / 1024.0)
    }

    fn reset(&mut self) {
        self.next = RECONNECT_DELAY_MIN;
    }
}

async fn sleep_until_some(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

struct Producer<T> {
    transport: Arc<T>,
    follower: Follower,
    tx: tokio::sync::mpsc::Sender<Queued>,
    cancel: CancellationToken,
    rotation: tokio::sync::watch::Receiver<u64>,
    /// The token signal's sender is still alive.
    rotation_open: bool,
    persistence: Arc<Mutex<Persistence>>,
    backoff: Backoff,
    withheld: Arc<Withheld>,
    /// The place in the queue of the last item sent.
    seq: u64,
    /// The place in the queue of the last `Lapsed` sent.
    lapse_seq: u64,
}

impl<T: EventsTransport> Producer<T> {
    async fn drive(&mut self, first: Live) -> Exit {
        // A token installed while the first open was waiting for `ready`
        // raised the signal before this task subscribed to it, so the
        // comparison is made here, before anything read under the old token
        // is handed on.
        self.rotation.borrow_and_update();
        let mut live = Some(first);
        let mut delay = Duration::ZERO;
        if let Some(first) = &live
            && !self.transport.bearer_is_current(&first.body.bearer)
        {
            self.follower.on_end(End::Rotated, Instant::now());
            live = None;
        }
        loop {
            let session = match live.take() {
                Some(session) => session,
                None => match self.reopen(delay).await {
                    Ok(session) => session,
                    Err(exit) => return exit,
                },
            };
            delay = match self.pump(session).await {
                Ok(delay) => delay,
                Err(exit) => return exit,
            };
        }
    }

    /// Hand `events` to the fan-out, in order. `read_under` is the token of
    /// the stream the changes among them were read from.
    ///
    /// A change is queued only while that token is still the connection's.
    /// The comparison is made before the wait for room and again whenever
    /// the token signal moves during it, so a token installed while the
    /// queue is full stops the hand-over there. From the first change that
    /// fails it, every later change of `events` is dropped and the answer
    /// is [`Sent::Cut`]. A `Lapsed` carries nothing the Hub sent and is
    /// queued whatever the token.
    async fn emit(
        &mut self,
        events: &mut Vec<BackendChangeEvent>,
        read_under: Option<&Arc<BearerMark>>,
    ) -> std::result::Result<Sent, Exit> {
        let mut sent = Sent::All;
        for event in events.drain(..) {
            let read_under = match &event {
                BackendChangeEvent::Object { .. } => read_under.cloned(),
                BackendChangeEvent::Lapsed { .. } => None,
            };
            if read_under.is_some() && sent == Sent::Cut {
                continue;
            }
            let permit = loop {
                if let Some(mark) = &read_under
                    && !self.transport.bearer_is_current(mark)
                {
                    break None;
                }
                tokio::select! {
                    biased;
                    _ = self.cancel.cancelled() => return Err(Exit::Cancelled),
                    changed = self.rotation.changed(),
                        if read_under.is_some() && self.rotation_open =>
                    {
                        if changed.is_err() {
                            self.rotation_open = false;
                        }
                    }
                    permit = self.tx.reserve() => match permit {
                        Ok(permit) => break Some(permit),
                        // The fan-out is gone, which only follows a cancel.
                        Err(_) => return Err(Exit::Cancelled),
                    },
                }
            };
            let Some(permit) = permit else {
                sent = Sent::Cut;
                continue;
            };
            self.seq += 1;
            if read_under.is_none() {
                self.lapse_seq = self.seq;
            }
            permit.send(Queued {
                item: Ok((event, Box::new(|| Ok(())))),
                read_under,
                seq: self.seq,
            });
        }
        Ok(sent)
    }

    /// Report the changes the fan-out thread withheld. They were queued
    /// before the token changed, so the cursor is past them and no resume
    /// brings them back: one `Lapsed` covers them, unless one was queued
    /// behind them already.
    async fn cover_withheld(&mut self) -> std::result::Result<(), Exit> {
        if self.withheld.last() <= self.lapse_seq {
            return Ok(());
        }
        let mut events = Vec::new();
        self.follower
            .lapse_when_live(LapseClass::TokenReplaced, &mut events);
        self.emit(&mut events, None).await?;
        Ok(())
    }

    /// Await `future` while the stream is down: cancel ends it, and the
    /// follower's deadlines (the outage notice) are served meanwhile.
    async fn attend<F: Future>(&mut self, future: F) -> std::result::Result<F::Output, Exit> {
        tokio::pin!(future);
        let mut events = Vec::new();
        loop {
            let deadline = self.follower.deadline();
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return Err(Exit::Cancelled),
                _ = sleep_until_some(deadline), if deadline.is_some() => {
                    self.follower.on_deadline(Instant::now(), &mut events);
                    self.emit(&mut events, None).await?;
                }
                output = &mut future => return Ok(output),
            }
        }
    }

    /// Open the next stream, by the follower's plan, retrying until a
    /// response head arrives under the connection's current token.
    async fn reopen(&mut self, mut delay: Duration) -> std::result::Result<Live, Exit> {
        loop {
            if !delay.is_zero() {
                self.attend(tokio::time::sleep(delay)).await?;
            }
            let resume = match self.follower.plan(Instant::now()) {
                Plan::Cursor(cursor) => Resume::Cursor(cursor),
                Plan::Live { .. } => Resume::Live,
            };
            let transport = self.transport.clone();
            let request = resume.clone();
            let attempt = self
                .attend(async move {
                    tokio::time::timeout(EVENTS_HEAD_TIMEOUT, transport.open(&request)).await
                })
                .await?;
            let failure = match attempt {
                Ok(Ok(opened)) => {
                    let now = Instant::now();
                    self.follower.opened(&resume, now);
                    if !self.transport.bearer_is_current(&opened.bearer) {
                        // The token changed while the request was in flight:
                        // no frame of this stream is used.
                        self.follower.on_end(End::Rotated, now);
                        delay = Duration::ZERO;
                        continue;
                    }
                    return Ok(Live {
                        body: Body {
                            chunks: opened.body,
                            parser: SseParser::new(MAX_FRAME_BYTES),
                            last_read: now,
                            bearer: Arc::new(opened.bearer),
                        },
                        resumed: matches!(resume, Resume::Cursor(_)),
                        head_at: now,
                        advanced_at: now,
                        uncredited: 0,
                        credited: 0,
                        ready_at: None,
                        frames: VecDeque::new(),
                        healthy_noted: false,
                    });
                }
                Err(_) => {
                    delay = self.backoff.next();
                    continue;
                }
                Ok(Err(OpenError::RouteMissing)) => {
                    let transport = self.transport.clone();
                    let lookup = self
                        .attend(async move { transport.bucket_answers().await })
                        .await?;
                    classify_route_missing(lookup)
                }
                Ok(Err(other)) => other,
            };
            let now = Instant::now();
            delay = match failure {
                OpenError::Terminal(error) => return Err(Exit::Terminal(error)),
                // The request carried a token that has since been replaced.
                OpenError::StaleBearer => Duration::ZERO,
                OpenError::ResumeRefused(_) => {
                    self.follower.on_end(End::ResumeRefused, now);
                    Duration::ZERO
                }
                // The delay the Hub named is waited when it is the longer
                // one. It never shortens the reconnect delay: a `Retry-After`
                // of zero, or an HTTP date this host's clock has already
                // passed, would otherwise send the next request at once, and
                // the one after it, for as long as the Hub answered so.
                OpenError::Retry {
                    after: Some(after), ..
                } => after.min(RETRY_AFTER_CAP).max(self.backoff.next()),
                OpenError::Retry { after: None, .. } | OpenError::RouteMissing => {
                    self.backoff.next()
                }
                OpenError::Stuck { class, error } => {
                    if self.persistence.lock().note(class, now) {
                        return Err(Exit::Terminal(confirmed_error(class, error)));
                    }
                    self.backoff.next()
                }
            };
        }
    }

    /// Read `live` until it ends. Returns the delay before the next reopen.
    async fn pump(&mut self, mut live: Live) -> std::result::Result<Duration, Exit> {
        let root = self.transport.address_root().clone();
        let mut events = Vec::new();
        let end = 'session: loop {
            while let Some(frame) = live.frames.pop_front() {
                // Several frames can come from one chunk. One that is still
                // here when the token changes was never given to the
                // follower, so the cursor is before it and the resume under
                // the new token brings it back.
                if !self.transport.bearer_is_current(&live.body.bearer) {
                    break 'session End::Rotated;
                }
                let now = Instant::now();
                let event = match decode(&frame) {
                    Ok(event) => event,
                    Err(unreadable) => {
                        tracing::debug!(
                            target: WATCH_LOG_TARGET,
                            plugin = "huggingface",
                            reason = %unreadable.0,
                            "huggingface: the bucket's change feed sent a frame that could \
                             not be read",
                        );
                        break 'session End::Unreadable;
                    }
                };
                if matches!(event, FeedEvent::Changes { .. }) {
                    live.changes_completed(now);
                }
                let flow =
                    self.follower
                        .on_event(event, &root, now, SystemTime::now(), &mut events);
                if self.emit(&mut events, Some(&live.body.bearer)).await? == Sent::Cut {
                    // The follower took this frame's cursor before its
                    // changes were queued, so the resume starts after the
                    // ones that were dropped.
                    self.follower.owe_lapse(LapseClass::TokenReplaced);
                    break 'session End::Rotated;
                }
                match flow {
                    Flow::Continue => {}
                    Flow::Ready => live.ready_at = Some(now),
                    Flow::Ended(end) => break 'session end,
                }
            }
            // The session is known to be under the connection's token
            // before anything is reported on its behalf.
            if !self.transport.bearer_is_current(&live.body.bearer) {
                break 'session End::Rotated;
            }
            self.cover_withheld().await?;
            let idle_at = live.body.last_read + EVENTS_IDLE_TIMEOUT;
            let ready_by = live.ready_by();
            let healthy_at = match live.ready_at {
                Some(ready_at) if !live.healthy_noted => Some(ready_at + HEALTHY_SESSION),
                _ => None,
            };
            let deadline = self.follower.deadline();
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => return Err(Exit::Cancelled),
                changed = self.rotation.changed(), if self.rotation_open => {
                    if changed.is_err() {
                        self.rotation_open = false;
                    }
                    if !self.transport.bearer_is_current(&live.body.bearer) {
                        break 'session End::Rotated;
                    }
                }
                _ = self.withheld.wake.notified() => {}
                _ = sleep_until_some(deadline), if deadline.is_some() => {
                    self.follower.on_deadline(Instant::now(), &mut events);
                    self.emit(&mut events, None).await?;
                }
                _ = sleep_until_some(healthy_at), if healthy_at.is_some() => {
                    live.healthy_noted = true;
                    self.persistence.lock().healthy();
                    self.backoff.reset();
                }
                _ = sleep_until_some(ready_by), if ready_by.is_some() => {
                    // A replay that stalled, or that arrives too slowly to
                    // count as arriving, is asked for again from the cursor
                    // of the last frame it completed.
                    break 'session End::Closed;
                }
                read = tokio::time::timeout_at(idle_at, live.body.chunks.next()) => {
                    let chunk = match read {
                        Err(_) => break 'session End::Idle,
                        Ok(None) | Ok(Some(Err(_))) => break 'session End::Closed,
                        Ok(Some(Ok(chunk))) => chunk,
                    };
                    let now = Instant::now();
                    // The idle timeout is strict. A read that completes after
                    // the deadline yields bytes that waited in the socket
                    // while this task did not run; they are discarded
                    // unparsed, and the reopen replays or covers them.
                    if now.duration_since(live.body.last_read) > EVENTS_IDLE_TIMEOUT {
                        break 'session End::Idle;
                    }
                    live.body.last_read = now;
                    // The backstop of the token signal: a chunk read under a
                    // token that is no longer the connection's is discarded.
                    if !self.transport.bearer_is_current(&live.body.bearer) {
                        break 'session End::Rotated;
                    }
                    let counted = live.body.parser.event_bytes();
                    let pushed = live.body.parser.push(&chunk, &mut live.frames);
                    live.events_read(live.body.parser.event_bytes() - counted, now);
                    if pushed.is_err() {
                        tracing::debug!(
                            target: WATCH_LOG_TARGET,
                            plugin = "huggingface",
                            limit = MAX_FRAME_BYTES,
                            "huggingface: the bucket's change feed sent a frame past the \
                             size limit",
                        );
                        break 'session End::Unreadable;
                    }
                }
            }
        };

        let now = Instant::now();
        let healthy = live.healthy(now);
        drop(live);
        tracing::debug!(
            target: WATCH_LOG_TARGET,
            plugin = "huggingface",
            end = ?end,
            healthy,
            "huggingface: the bucket's change stream ended",
        );
        let at_once = self.follower.on_end(end, now);
        if end == End::Unreadable && self.persistence.lock().note(Stuck::Unreadable, now) {
            return Err(Exit::Terminal(confirmed_error(
                Stuck::Unreadable,
                unreadable_at_open(),
            )));
        }
        if healthy {
            self.backoff.reset();
        }
        Ok(if at_once || healthy {
            Duration::ZERO
        } else {
            self.backoff.next()
        })
    }
}

#[cfg(test)]
mod tests;
