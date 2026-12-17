// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `watch_directory` on a Storage Bucket, over the Hub's change feed: one
//! `text/event-stream` response per bucket that reports every `add`,
//! `update` and `delete`.
//!
//! One [`BucketWatch`] belongs to one connection. Every watch on the
//! connection shares one events stream through the SDK's `WatchCoalescer`,
//! which filters each watch to its own prefix and depth; the feed is a
//! broadcast, so sharing it holds one long-lived connection and one request
//! budget per bucket instead of one per watch. The first watch opens the
//! stream and returns once the Hub has sent `ready`; a background task then
//! follows the stream, reopens it whenever it ends, and reports `Lapsed`
//! when it cannot show that nothing was missed.
//!
//! The stream is authorized when it is opened, so every change read from it
//! is marked with the token it was read under and is handed on only while
//! that token is still the connection's. The producer makes the comparison
//! before each frame and each event and while it waits for room in its
//! queue; [`ProducerStream`] makes it again as the last step before the
//! SDK's fan-out, and [`TokenChanged::raise`] waits for the one event that
//! step may have in hand. Once `raise` has returned, and so once
//! `update_connection_credentials` has, no change read under another token
//! is put on any watch's queue.

use std::sync::Arc;
use std::time::Duration;

use ovstorage_plugin::subscription::{AckingStream, UpstreamFactory, WatchCoalescer};
use ovstorage_plugin::*;
use parking_lot::{Mutex, RwLock};
use tokio::time::Instant;

use crate::config::HfConnectionConfig;
use crate::promotion::RefusalEpoch;

pub(crate) mod feed;
pub(crate) mod follower;
pub(crate) mod persist;
pub(crate) mod producer;
pub(crate) mod sse;
pub(crate) mod transport;

use persist::Persistence;
use producer::{Item, Queued, Withheld};
use transport::{BearerMark, EventsTransport, HubEvents};

/// The log target of everything the watch reports.
pub(crate) const WATCH_LOG_TARGET: &str = "ovstorage.huggingface.watch";

/// A stream that delivers no byte for this long is dead. The Hub sends a
/// comment line every 30 seconds.
pub(crate) const EVENTS_IDLE_TIMEOUT: Duration = Duration::from_secs(75);
/// How long an events request may wait for its response head.
pub(crate) const EVENTS_HEAD_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a stream may take from its response head to `ready`. A stream
/// opened by cursor is given this long again each time its replay advances,
/// because the Hub sends the replay before `ready`.
pub(crate) const EVENTS_READY_TIMEOUT: Duration = Duration::from_secs(20);
/// How many bytes of events a replay must bring for its wait to start over
/// short of a completed `changes` frame.
pub(crate) const REPLAY_MIN_ADVANCE: u64 = 64 * 1024;
/// How long after a cursor was first received it is still sent back. The Hub
/// refuses a cursor 900 seconds after the second it encodes, which for a
/// cursor received live is a few seconds before its arrival.
pub(crate) const CURSOR_GIVE_UP: Duration = Duration::from_secs(16 * 60);
/// A session that lived this long past `ready` is healthy: the next reopen
/// is taken at once and the reconnect delay starts over.
pub(crate) const HEALTHY_SESSION: Duration = Duration::from_secs(30);
/// The reconnect delay after a session that was not healthy: it starts
/// here and doubles to the maximum, each lengthened by up to a quarter.
pub(crate) const RECONNECT_DELAY_MIN: Duration = Duration::from_secs(1);
pub(crate) const RECONNECT_DELAY_MAX: Duration = Duration::from_secs(60);
/// The longest a `Retry-After` is honoured for.
pub(crate) const RETRY_AFTER_CAP: Duration = Duration::from_secs(120);
/// How long first opens are held after a `503` or `429` that named no
/// delay, or a delay of zero.
pub(crate) const RETRY_AFTER_DEFAULT: Duration = Duration::from_secs(10);
/// How long the stream may be down before the watches are told `Lapsed`.
pub(crate) const DOWN_LAPSE_AFTER: Duration = Duration::from_secs(60);
/// An answer that is retried like an outage becomes terminal once at least
/// this many have come over at least this long.
pub(crate) const PERSIST_CONFIRM_AFTER: Duration = Duration::from_secs(5 * 60);
pub(crate) const PERSIST_CONFIRM_ANSWERS: u32 = 5;
/// Two such answers further apart than this start a new count.
pub(crate) const PERSIST_FORGET_AFTER: Duration = Duration::from_secs(30 * 60);
/// After a `Lapsed` for a change of an unknown kind, further ones are held
/// this long and reported together.
pub(crate) const UNKNOWN_LAPSE_HOLD: Duration = Duration::from_secs(20);
/// The largest frame the parser accepts. A replay is one frame however long
/// the gap it covers.
pub(crate) const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;
/// The depth of the channel between the producer task and the fan-out
/// thread; the coalescer's own per-watch depth.
pub(crate) const PRODUCER_QUEUE: usize = 256;

/// The coalescing key. One connection is one bucket and the coalescer is
/// per connection, so every watch shares the one stream.
const EVENTS_KEY: &str = "events";

/// What the writer of the connection's live-token cell and the connection's
/// watch share.
pub(crate) struct TokenChanged {
    /// Moves each time a token is installed. The producer compares the
    /// token its stream was opened under with the cell when it does.
    generation: tokio::sync::watch::Sender<u64>,
    /// Held by the fan-out thread from the comparison that lets an event
    /// through until that event is on the watches' queues.
    handing_on: Arc<tokio::sync::Mutex<()>>,
}

pub(crate) type TokenSignal = Arc<TokenChanged>;

pub(crate) fn token_signal() -> TokenSignal {
    Arc::new(TokenChanged {
        generation: tokio::sync::watch::channel(0).0,
        handing_on: Arc::default(),
    })
}

impl TokenChanged {
    pub(crate) fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.generation.subscribe()
    }

    /// Ask the producer to compare its stream's token with the cell.
    pub(crate) fn notify(&self) {
        self.generation
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    /// Called by the cell's writer once the cell holds the token. The
    /// producer is asked to compare first, so the request stands even when
    /// the caller stops waiting. The call then returns once no event read
    /// under another token is on its way to a watch: the one event the
    /// fan-out thread may have let through before the cell changed has
    /// reached the queues of the watches open at that moment, and every
    /// later one is compared with the new token.
    pub(crate) async fn raise(&self) {
        self.notify();
        drop(self.handing_on.lock().await);
    }
}

/// The last comparison an event passes before the SDK's fan-out.
pub(crate) struct Fence {
    /// Whether the connection's token is still the one an event was read
    /// under.
    is_current: Box<dyn Fn(&BearerMark) -> bool + Send + Sync>,
    handing_on: Arc<tokio::sync::Mutex<()>>,
    withheld: Arc<Withheld>,
}

impl Fence {
    pub(crate) fn new<T: EventsTransport>(
        transport: Arc<T>,
        token_changed: &TokenChanged,
        withheld: Arc<Withheld>,
    ) -> Self {
        Self {
            is_current: Box::new(move |mark| transport.bearer_is_current(mark)),
            handing_on: token_changed.handing_on.clone(),
            withheld,
        }
    }

    /// Judge one queued item on the fan-out thread. An event read under a
    /// token that is no longer the connection's is withheld, and the
    /// producer is told which. Any other comes back with the guard to hold
    /// until it is on the watches' queues; an item that carries nothing the
    /// Hub sent needs none.
    ///
    /// The comparison is made under the lock the token's writer takes after
    /// it has written the cell. Either the writer finds the lock held and
    /// waits for the event to be handed on, or the comparison reads the new
    /// token.
    pub(crate) fn admit(
        &self,
        queued: Queued,
    ) -> Option<(Item, Option<tokio::sync::OwnedMutexGuard<()>>)> {
        let Some(read_under) = &queued.read_under else {
            return Some((queued.item, None));
        };
        let guard = self.handing_on.clone().blocking_lock_owned();
        if (self.is_current)(read_under) {
            Some((queued.item, Some(guard)))
        } else {
            drop(guard);
            self.withheld.note(queued.seq);
            None
        }
    }
}

/// Refuses first opens until an instant the Hub named with a `503` or a
/// `429`, so a caller that retries at once costs the Hub nothing.
#[derive(Debug, Default)]
pub(crate) struct OpenGate {
    not_before: Mutex<Option<Instant>>,
}

impl OpenGate {
    /// `Ok` when no hold is pending at `now`; otherwise `ResourceExhausted`
    /// naming the remaining whole seconds, rounded up.
    pub(crate) fn check(&self, now: Instant) -> Result<()> {
        let mut not_before = self.not_before.lock();
        match *not_before {
            Some(until) if now < until => Err(held_error(until - now)),
            _ => {
                *not_before = None;
                Ok(())
            }
        }
    }

    /// Hold first opens for `delay` from `now`, at most [`RETRY_AFTER_CAP`].
    pub(crate) fn hold(&self, delay: Duration, now: Instant) {
        *self.not_before.lock() = Some(now + delay.min(RETRY_AFTER_CAP));
    }
}

/// The answer of a first open the Hub asked to come back later, and of
/// every first open made before that time.
pub(crate) fn held_error(remaining: Duration) -> Error {
    let seconds = remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0);
    Error::new(
        ErrorCode::ResourceExhausted,
        format!(
            "the Hub is not serving this bucket's change feed for the moment; \
             retry in {seconds} s"
        ),
    )
}

/// The factory the coalescer opens the connection's one stream with. It
/// runs on the coalescer's own task, for the first watch only, outside any
/// operation's promotion sink.
pub(crate) fn upstream<T: EventsTransport>(
    transport: Arc<T>,
    token_changed: TokenSignal,
    gate: Arc<OpenGate>,
    persistence: Arc<Mutex<Persistence>>,
) -> UpstreamFactory {
    Arc::new(
        move |upstream_cancel: CancellationToken, _cadence: Duration| {
            let transport = transport.clone();
            let token_changed = token_changed.clone();
            let gate = gate.clone();
            let persistence = persistence.clone();
            Box::pin(async move {
                let session = match producer::establish(
                    transport.clone(),
                    persistence.clone(),
                    &upstream_cancel,
                )
                .await
                {
                    Ok(session) => session,
                    Err(refused) => {
                        if let Some(hold) = refused.hold {
                            gate.hold(hold, Instant::now());
                        }
                        return Err(refused.error);
                    }
                };
                let (tx, rx) = tokio::sync::mpsc::channel(PRODUCER_QUEUE);
                let withheld = Arc::new(Withheld::default());
                tokio::spawn(producer::run(
                    session,
                    tx,
                    upstream_cancel.clone(),
                    token_changed.subscribe(),
                    persistence,
                    withheld.clone(),
                ));
                let fence = Fence::new(transport, &token_changed, withheld);
                Ok(Box::new(ProducerStream::new(rx, upstream_cancel, fence)) as AckingStream)
            })
        },
    )
}

/// The per-connection owner of the bucket's events stream.
pub(crate) struct BucketWatch {
    coalescer: Arc<WatchCoalescer>,
    transport: Arc<HubEvents>,
    token_changed: TokenSignal,
    gate: Arc<OpenGate>,
    persistence: Arc<Mutex<Persistence>>,
}

impl BucketWatch {
    pub(crate) fn new(
        config: HfConnectionConfig,
        direct: reqwest::Client,
        live_token: Arc<RwLock<Option<SecretBytes>>>,
        refusals: RefusalEpoch,
        token_changed: TokenSignal,
    ) -> Arc<Self> {
        Arc::new(Self {
            coalescer: WatchCoalescer::new(),
            transport: Arc::new(HubEvents::new(config, direct, live_token, refusals)),
            token_changed,
            gate: Arc::default(),
            persistence: Arc::default(),
        })
    }

    /// Attach one watch of `prefix`. The first watch opens the stream and
    /// returns once it is `ready`; a later one attaches to the live fan-out
    /// and sends nothing.
    pub(crate) async fn subscribe(
        &self,
        prefix: Url,
        options: WatchDirectoryOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendChangeStream> {
        self.gate.check(Instant::now())?;
        let upstream = upstream(
            self.transport.clone(),
            self.token_changed.clone(),
            self.gate.clone(),
            self.persistence.clone(),
        );
        // The feed is pushed, so the cadence is a constant the factory does
        // not read.
        self.coalescer
            .subscribe(
                EVENTS_KEY.to_string(),
                prefix,
                options,
                Duration::from_secs(1),
                cancel,
                upstream,
            )
            .await
    }

    /// End every watch on the connection and refuse further ones.
    pub(crate) fn shutdown(&self) {
        self.coalescer.cancel_all();
    }
}

/// The fan-out thread's end of the producer's channel. Each event passes
/// the [`Fence`] here, the last point the plugin holds it. When the
/// producer stops without a terminal error and without being cancelled, the
/// stream reports one `Internal` error: the coalescer reads an upstream that
/// simply ends as a clean end, which would close every watch silently.
pub(crate) struct ProducerStream {
    rx: tokio::sync::mpsc::Receiver<Queued>,
    cancel: CancellationToken,
    finished: bool,
    fence: Fence,
    /// Held while the event `next` returned last is put on the watches'
    /// queues, which the fan-out has done by the time it asks for another
    /// or drops the stream.
    handing_on: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl ProducerStream {
    pub(crate) fn new(
        rx: tokio::sync::mpsc::Receiver<Queued>,
        cancel: CancellationToken,
        fence: Fence,
    ) -> Self {
        Self {
            rx,
            cancel,
            finished: false,
            fence,
            handing_on: None,
        }
    }
}

impl Iterator for ProducerStream {
    type Item = Item;

    fn next(&mut self) -> Option<Self::Item> {
        self.handing_on = None;
        if self.finished {
            return None;
        }
        loop {
            let Some(queued) = self.rx.blocking_recv() else {
                self.finished = true;
                return if self.cancel.is_cancelled() {
                    None
                } else {
                    Some(Err(Error::new(
                        ErrorCode::Internal,
                        "the bucket watch stopped unexpectedly",
                    )))
                };
            };
            let Some((item, guard)) = self.fence.admit(queued) else {
                continue;
            };
            self.handing_on = guard;
            self.finished = item.is_err();
            return Some(item);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn lapsed() -> Queued {
        Queued {
            item: Ok((
                BackendChangeEvent::Lapsed { since: None },
                Box::new(|| Ok(())),
            )),
            read_under: None,
            seq: 1,
        }
    }

    fn terminal(error: Error) -> Queued {
        Queued {
            item: Err(error),
            read_under: None,
            seq: 1,
        }
    }

    /// A change read under `token`, at place `seq` in the queue.
    fn change(path: &str, token: &Arc<BearerMark>, seq: u64) -> Queued {
        let address = address::parse(&format!("hf://buckets/acme/demo/{path}")).unwrap();
        Queued {
            item: Ok((
                BackendChangeEvent::Object {
                    address,
                    kind: ChangeKind::Deleted,
                    etag: None,
                    version: None,
                    size: None,
                    mtime: None,
                    at: std::time::SystemTime::UNIX_EPOCH,
                },
                Box::new(|| Ok(())),
            )),
            read_under: Some(token.clone()),
            seq,
        }
    }

    fn mark(token: &str) -> Arc<BearerMark> {
        Arc::new(BearerMark::new(Some(SecretBytes(
            token.as_bytes().to_vec(),
        ))))
    }

    /// The connection's token cell, as far as the fence reads it.
    #[derive(Clone)]
    struct Cell(Arc<Mutex<Arc<BearerMark>>>);

    impl Cell {
        fn holding(token: &str) -> Self {
            Self(Arc::new(Mutex::new(mark(token))))
        }

        fn install(&self, token: &str) {
            *self.0.lock() = mark(token);
        }

        fn fence(&self, signal: &TokenSignal, withheld: &Arc<Withheld>) -> Fence {
            let cell = self.clone();
            Fence {
                is_current: Box::new(move |read_under| **cell.0.lock() == *read_under),
                handing_on: signal.handing_on.clone(),
                withheld: withheld.clone(),
            }
        }
    }

    fn channel() -> (
        tokio::sync::mpsc::Sender<Queued>,
        ProducerStream,
        CancellationToken,
    ) {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let cancel = CancellationToken::new();
        let fence = Cell::holding("old").fence(&token_signal(), &Arc::default());
        (tx, ProducerStream::new(rx, cancel.clone(), fence), cancel)
    }

    fn path_of(item: Option<Item>) -> String {
        match item.expect("an item").expect("an event").0 {
            BackendChangeEvent::Object { address, .. } => address
                .as_str()
                .strip_prefix("hf://buckets/acme/demo/")
                .unwrap()
                .to_string(),
            BackendChangeEvent::Lapsed { .. } => "Lapsed".into(),
        }
    }

    /// The fan-out thread's end withholds a change that was queued under a
    /// token the connection no longer holds, tells the producer the place of
    /// the last one, and lets through a `Lapsed` and a change read under the
    /// token now installed.
    #[test]
    fn a_change_queued_under_a_replaced_token_is_withheld_at_the_fan_out() {
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let cell = Cell::holding("old");
        let withheld: Arc<Withheld> = Arc::default();
        let fence = cell.fence(&token_signal(), &withheld);
        let mut stream = ProducerStream::new(rx, CancellationToken::new(), fence);
        let (old, new) = (mark("old"), mark("new"));
        tx.blocking_send(change("d/first.txt", &old, 1)).unwrap();
        assert_eq!(path_of(stream.next()), "d/first.txt");

        tx.blocking_send(change("d/second.txt", &old, 2)).unwrap();
        tx.blocking_send(change("d/third.txt", &old, 3)).unwrap();
        cell.install("new");
        tx.blocking_send(Queued { seq: 4, ..lapsed() }).unwrap();
        tx.blocking_send(change("d/fourth.txt", &new, 5)).unwrap();
        assert_eq!(path_of(stream.next()), "Lapsed");
        assert_eq!(path_of(stream.next()), "d/fourth.txt");
        assert_eq!(withheld.last(), 3, "the producer is told what was withheld");
    }

    /// The token's writer is held until the change the fan-out thread let
    /// through under the previous token is on the watches' queues, which the
    /// fan-out has done when it asks for the next item.
    #[tokio::test]
    async fn raising_the_token_signal_waits_for_the_change_being_handed_on() {
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let cell = Cell::holding("old");
        let signal = token_signal();
        let fence = cell.fence(&signal, &Arc::default());
        let cancel = CancellationToken::new();
        let stream = ProducerStream::new(rx, cancel.clone(), fence);
        let old = mark("old");
        tx.send(change("d/first.txt", &old, 1)).await.unwrap();
        tx.send(change("d/second.txt", &old, 2)).await.unwrap();
        let (first, mut stream) = tokio::task::spawn_blocking(move || {
            let mut stream = stream;
            (path_of(stream.next()), stream)
        })
        .await
        .unwrap();
        assert_eq!(first, "d/first.txt", "let through under the old token");

        cell.install("new");
        let changes = signal.subscribe();
        let mut raised = std::pin::pin!(signal.raise());
        assert!(
            futures::poll!(raised.as_mut()).is_pending(),
            "the first change is still being handed on"
        );
        assert!(
            changes.has_changed().unwrap(),
            "the producer was asked to compare before the wait"
        );
        // The fan-out asks for the next item: the first is on the queues.
        let fan_out = tokio::task::spawn_blocking(move || {
            let second = stream.next();
            (second.is_none(), stream)
        });
        raised.await;
        cancel.cancel();
        drop(tx);
        let (ended, _stream) = fan_out.await.unwrap();
        assert!(
            ended,
            "the second change, compared after the install, was withheld"
        );
    }

    /// `HfDriver::activate` is the writer of the token cell, and a credential
    /// update returns when it does. With a change the fan-out thread let
    /// through under the previous token still in hand, `activate` has
    /// written the cell and asked the producer to compare, and does not
    /// return; it returns once the fan-out has put that change on the
    /// watches' queues and asks for the next, which it is then refused.
    /// The driver and the transport share the connection's cell, as they do
    /// on a connection.
    #[tokio::test]
    async fn activate_returns_only_when_the_change_in_hand_has_been_handed_on() {
        use ovstorage_plugin::connection::ConnectionAuthDriver;

        let cell = Arc::new(RwLock::new(Some(SecretBytes(b"hf_old".to_vec()))));
        let signal = token_signal();
        let config = bucket_config("http://127.0.0.1:9".into());
        let http = crate::build_http_client(true, None).unwrap();
        let transport = Arc::new(HubEvents::new(
            config.clone(),
            http.clone(),
            cell.clone(),
            RefusalEpoch::default(),
        ));
        let driver = crate::driver::HfDriver::new(config, http, cell.clone())
            .with_token_signal(signal.clone());
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let cancel = CancellationToken::new();
        let fence = Fence::new(transport, &signal, Arc::default());
        let stream = ProducerStream::new(rx, cancel.clone(), fence);
        let old = mark("hf_old");
        tx.send(change("d/first.txt", &old, 1)).await.unwrap();
        tx.send(change("d/second.txt", &old, 2)).await.unwrap();
        let (first, mut stream) = tokio::task::spawn_blocking(move || {
            let mut stream = stream;
            (path_of(stream.next()), stream)
        })
        .await
        .unwrap();
        assert_eq!(first, "d/first.txt", "let through under the old token");

        let mut bundle = SecretBundle::default();
        bundle.fields.insert(
            "token".into(),
            SecretValue::Bytes(SecretBytes(b"hf_new".to_vec())),
        );
        let changes = signal.subscribe();
        let mut activated = std::pin::pin!(driver.activate(&bundle, 0));
        assert!(
            futures::poll!(activated.as_mut()).is_pending(),
            "the first change is still being handed on"
        );
        assert_eq!(
            cell.read().as_ref().unwrap().as_bytes(),
            b"hf_new",
            "the cell holds the new token while activate waits"
        );
        assert!(
            changes.has_changed().unwrap(),
            "the producer was asked to compare before the wait"
        );
        // The fan-out asks for the next item: the first is on the queues.
        let fan_out = tokio::task::spawn_blocking(move || {
            let second = stream.next();
            (second.is_none(), stream)
        });
        assert!(activated.await.unwrap(), "the token was installed");
        cancel.cancel();
        drop(tx);
        let (ended, _stream) = fan_out.await.unwrap();
        assert!(
            ended,
            "the second change, compared after the install, was withheld"
        );
    }

    #[test]
    fn a_sender_dropped_without_cancel_surfaces_one_internal_error() {
        let (tx, mut stream, _cancel) = channel();
        tx.blocking_send(lapsed()).unwrap();
        drop(tx);
        assert!(matches!(
            stream.next(),
            Some(Ok((BackendChangeEvent::Lapsed { since: None }, _)))
        ));
        let error = stream.next().unwrap().err().unwrap();
        assert_eq!(error.code(), ErrorCode::Internal);
        assert!(error.message().contains("stopped unexpectedly"));
        assert!(stream.next().is_none(), "one error, then the end");
        assert!(stream.next().is_none());
    }

    #[test]
    fn a_sender_dropped_after_cancel_ends_cleanly() {
        let (tx, mut stream, cancel) = channel();
        cancel.cancel();
        drop(tx);
        assert!(stream.next().is_none());
        assert!(stream.next().is_none());
    }

    #[test]
    fn a_terminal_error_sent_before_the_drop_is_the_only_error() {
        let (tx, mut stream, _cancel) = channel();
        tx.blocking_send(terminal(Error::new(ErrorCode::AuthRequired, "refused")))
            .unwrap();
        drop(tx);
        let error = stream.next().unwrap().err().unwrap();
        assert_eq!(error.code(), ErrorCode::AuthRequired);
        assert!(stream.next().is_none());
    }

    /// A watch over a bucket whose endpoint is `listener`.
    fn watch_at(listener: &ovstorage_plugin_test::PollingListener) -> Arc<BucketWatch> {
        watch_to(format!("http://{}", listener.local_addr().unwrap()))
    }

    /// The configuration of a bucket connection whose endpoint is
    /// `endpoint`.
    fn bucket_config(endpoint: String) -> HfConnectionConfig {
        let mut config = HashMap::new();
        config.insert("repo_id".into(), ConfigValue::String("acme/demo".into()));
        config.insert("repo_type".into(), ConfigValue::String("bucket".into()));
        config.insert("endpoint".into(), ConfigValue::String(endpoint));
        crate::__test_only_parse_config(&config).unwrap()
    }

    /// A watch over a bucket whose endpoint is `endpoint`.
    fn watch_to(endpoint: String) -> Arc<BucketWatch> {
        BucketWatch::new(
            bucket_config(endpoint),
            crate::build_http_client(true, None).unwrap(),
            Arc::new(RwLock::new(Some(SecretBytes(b"hf_tok".to_vec())))),
            RefusalEpoch::default(),
            token_signal(),
        )
    }

    // The clock is paused: the gate reads it twice, and the message names
    // the time between the two readings in whole seconds.
    #[tokio::test(start_paused = true)]
    async fn an_open_before_the_not_before_instant_sends_nothing_and_names_the_delay() {
        let listener = ovstorage_plugin_test::PollingListener::bind_loopback().unwrap();
        let watch = watch_at(&listener);
        watch
            .gate
            .hold(Duration::from_millis(99_200), Instant::now());
        let prefix = address::parse("hf://buckets/acme/demo/d/").unwrap();
        let error = watch
            .subscribe(prefix, WatchDirectoryOptions::default(), None)
            .await
            .err()
            .expect("the open is held");
        assert_eq!(error.code(), ErrorCode::ResourceExhausted);
        assert!(
            error.message().contains("retry in 100 s"),
            "the remaining delay is named in whole seconds, rounded up: {}",
            error.message()
        );
        assert!(listener.try_accept().unwrap().is_none(), "nothing was sent");
    }

    /// The events request of a first watch is sent from the coalescer's
    /// task, so the Hub accepting it is credited to no operation, not even
    /// the one whose call opened the watch. The same request sent on the
    /// caller's task is credited, which is what the first half shows.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_accepted_events_request_is_credited_to_no_operation() {
        use crate::promotion::{OperationEvidence, with_operation_evidence};
        use crate::watch::follower::Resume;
        use crate::watch::transport::EventsTransport;
        use ovstorage_plugin_test::{Responder, Route, ScriptedResponse};

        let served = ScriptedResponse {
            status: 200,
            headers: vec![("content-type".into(), "text/event-stream".into())],
            body: b"event: ready\ndata: {\"cursor\":\"c0\"}\n\n".to_vec(),
        };
        let responder = Responder::start(vec![Route::new(
            "GET",
            "/api/buckets/acme/demo/events",
            served,
        )])
        .unwrap();
        let watch = watch_to(responder.base_url().trim_end_matches('/').to_string());

        let on_this_task = Arc::new(OperationEvidence::default());
        let opened =
            with_operation_evidence(on_this_task.clone(), watch.transport.open(&Resume::Live))
                .await;
        assert!(opened.is_ok(), "the Hub serves the stream");
        assert!(
            on_this_task.saw_acceptance(),
            "an events request sent inside an operation is evidence for it"
        );
        drop(opened);

        let evidence = Arc::new(OperationEvidence::default());
        let prefix = address::parse("hf://buckets/acme/demo/d/").unwrap();
        let stream = with_operation_evidence(
            evidence.clone(),
            watch.subscribe(prefix, WatchDirectoryOptions::default(), None),
        )
        .await
        .expect("the watch opens");
        let requests = responder.captures();
        assert_eq!(requests.len(), 2, "the watch sent its own events request");
        assert_eq!(requests[1].header("authorization"), Some("Bearer hf_tok"));
        assert!(
            !evidence.saw_acceptance(),
            "the watch's request was accepted and credited to no operation"
        );
        drop(stream);
        watch.shutdown();
    }

    #[test]
    fn the_not_before_gate_releases_when_the_delay_has_passed() {
        let gate = OpenGate::default();
        let start = Instant::now();
        assert!(gate.check(start).is_ok(), "nothing is held at first");
        gate.hold(Duration::from_secs(10), start);
        let error = gate.check(start + Duration::from_secs(4)).unwrap_err();
        assert_eq!(error.code(), ErrorCode::ResourceExhausted);
        assert!(
            error.message().contains("retry in 6 s"),
            "{}",
            error.message()
        );
        assert!(gate.check(start + Duration::from_secs(10)).is_ok());
        // The hold is forgotten once it has passed.
        assert!(gate.check(start + Duration::from_secs(5)).is_ok());
    }

    #[test]
    fn a_retry_after_past_the_cap_holds_opens_for_the_cap_only() {
        let gate = OpenGate::default();
        let start = Instant::now();
        gate.hold(Duration::from_secs(86_400), start);
        let error = gate.check(start).unwrap_err();
        assert!(
            error.message().contains("retry in 120 s"),
            "{}",
            error.message()
        );
        assert!(gate.check(start + RETRY_AFTER_CAP).is_ok());
    }
}
