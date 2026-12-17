// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use futures::{Stream, StreamExt};
use parking_lot::{Condvar, Mutex};

use crate::{ChangeEvent, Error, ErrorCode, Result};

type PullIterator = Box<dyn Iterator<Item = Result<ChangeEvent>> + Send>;

struct PullState {
    iter: Option<PullIterator>,
    event: Option<Result<ChangeEvent>>,
    waker: Option<Waker>,
    scheduled: bool,
    finished: bool,
    closed: bool,
}

struct PullBridge {
    state: Mutex<PullState>,
    ready: Condvar,
}

impl PullBridge {
    fn run(&self, mut iter: PullIterator) {
        loop {
            {
                let mut state = self.state.lock();
                while !state.scheduled && !state.closed {
                    self.ready.wait(&mut state);
                }
                if state.closed {
                    break;
                }
            }

            // An arbitrary blocking next() needs its own producer thread so it
            // cannot hold up other subscriptions. Consumer polling requests one
            // event at a time; a slow consumer does not build a backlog.
            let event = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| iter.next()))
                .ok()
                .flatten();
            let (waker, finished) = {
                let mut state = self.state.lock();
                state.scheduled = false;
                if state.closed {
                    (None, true)
                } else {
                    state.finished = event.is_none();
                    state.event = event;
                    (state.waker.take(), state.finished)
                }
            };
            if finished {
                // Destruction is producer code too. Contain a destructor panic
                // before waking an EOF waiter, including receiver-drop races.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(iter)));
                if let Some(waker) = waker {
                    waker.wake();
                }
                return;
            }
            if let Some(waker) = waker {
                waker.wake();
            }
        }
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(iter)));
    }
}

struct PullStream {
    bridge: Arc<PullBridge>,
}

impl PullStream {
    fn poll_next_with_spawn(
        &self,
        cx: &mut Context<'_>,
        spawn: impl FnOnce(Arc<PullBridge>) -> std::io::Result<()>,
    ) -> Poll<Option<Result<ChangeEvent>>> {
        let mut state = self.bridge.state.lock();
        if let Some(event) = state.event.take() {
            return Poll::Ready(Some(event));
        }
        if state.finished {
            return Poll::Ready(None);
        }
        state.waker = Some(cx.waker().clone());
        if !state.scheduled {
            state.scheduled = true;
            if state.iter.is_some() {
                // Start lazily: converting a Pull stream without polling it
                // neither starts a thread nor calls into the producer.
                if let Err(error) = spawn(Arc::clone(&self.bridge)) {
                    state.scheduled = false;
                    state.finished = true;
                    state.waker = None;
                    let iter = state.iter.take();
                    drop(state);
                    // Producer destruction must not run under the state mutex,
                    // including when thread creation fails before run() starts.
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(iter)));
                    return Poll::Ready(Some(Err(Error::new(
                        ErrorCode::Internal,
                        format!("failed to spawn change stream bridge: {error}"),
                    ))));
                }
            } else {
                self.bridge.ready.notify_one();
            }
        }
        Poll::Pending
    }
}

impl Stream for PullStream {
    type Item = Result<ChangeEvent>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.poll_next_with_spawn(cx, |bridge| {
            std::thread::Builder::new()
                .name("ovs-change-bridge".into())
                .spawn(move || {
                    crate::host_signals::block_host_signals_on_this_thread();
                    // Keep ownership in the state until spawning succeeds, so
                    // failure leaves cleanup outside the state mutex.
                    let iter = bridge.state.lock().iter.take();
                    if let Some(iter) = iter {
                        bridge.run(iter);
                    }
                })
                .map(|_| ())
        })
    }
}

impl Drop for PullStream {
    fn drop(&mut self) {
        let iter = {
            let mut state = self.bridge.state.lock();
            state.closed = true;
            state.waker = None;
            self.bridge.ready.notify_one();
            state.iter.take()
        };
        // Active producers retain their iterator until next() returns. Dropping
        // their receiver never waits for that call, and idle producers wake to
        // release their iterator. An unpolled stream owns its iterator here.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(iter)));
    }
}

pub(crate) fn into_stream(
    iter: PullIterator,
) -> futures::stream::BoxStream<'static, Result<ChangeEvent>> {
    PullStream {
        bridge: Arc::new(PullBridge {
            state: Mutex::new(PullState {
                iter: Some(iter),
                event: None,
                waker: None,
                scheduled: false,
                finished: false,
                closed: false,
            }),
            ready: Condvar::new(),
        }),
    }
    .boxed()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;
    use crate::ChangeStream;

    #[derive(Default)]
    struct Gate {
        released: Mutex<bool>,
        changed: Condvar,
    }

    impl Gate {
        fn wait(&self) {
            let mut released = self.released.lock();
            while !*released {
                self.changed.wait(&mut released);
            }
        }

        fn release(&self) {
            *self.released.lock() = true;
            self.changed.notify_all();
        }
    }

    struct ReleaseOnDrop(Arc<Gate>);

    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.release();
        }
    }

    struct Gated {
        gate: Arc<Gate>,
        entered: mpsc::Sender<std::thread::ThreadId>,
        dropped: mpsc::Sender<()>,
    }

    impl Iterator for Gated {
        type Item = Result<ChangeEvent>;

        fn next(&mut self) -> Option<Self::Item> {
            self.entered.send(std::thread::current().id()).unwrap();
            self.gate.wait();
            Some(Ok(ChangeEvent::Opened))
        }
    }

    impl Drop for Gated {
        fn drop(&mut self) {
            let _ = self.dropped.send(());
        }
    }

    #[test]
    fn failed_spawn_reports_one_error_and_drops_iterator_outside_state_lock() {
        use std::sync::Weak;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct CheckedDrop {
            bridge: Weak<PullBridge>,
            dropped: Arc<AtomicUsize>,
            unlocked: Arc<AtomicBool>,
            panic_on_drop: bool,
        }

        impl Iterator for CheckedDrop {
            type Item = Result<ChangeEvent>;

            fn next(&mut self) -> Option<Self::Item> {
                panic!("failed spawning must not poll the producer");
            }
        }

        impl Drop for CheckedDrop {
            fn drop(&mut self) {
                self.dropped.fetch_add(1, Ordering::SeqCst);
                self.unlocked.store(
                    self.bridge.upgrade().unwrap().state.try_lock().is_some(),
                    Ordering::SeqCst,
                );
                if self.panic_on_drop {
                    panic!("pull producer destructor panic");
                }
            }
        }

        for panic_on_drop in [false, true] {
            let dropped = Arc::new(AtomicUsize::new(0));
            let unlocked = Arc::new(AtomicBool::new(false));
            let bridge = Arc::new(PullBridge {
                state: Mutex::new(PullState {
                    iter: None,
                    event: None,
                    waker: None,
                    scheduled: false,
                    finished: false,
                    closed: false,
                }),
                ready: Condvar::new(),
            });
            bridge.state.lock().iter = Some(Box::new(CheckedDrop {
                bridge: Arc::downgrade(&bridge),
                dropped: Arc::clone(&dropped),
                unlocked: Arc::clone(&unlocked),
                panic_on_drop,
            }));
            let stream = PullStream { bridge };
            let mut cx = Context::from_waker(futures::task::noop_waker_ref());
            let result = stream.poll_next_with_spawn(&mut cx, |_| {
                Err(std::io::Error::other("injected thread creation failure"))
            });
            let Poll::Ready(Some(Err(error))) = result else {
                panic!("spawn failure must yield a stream error");
            };
            assert_eq!(error.code(), ErrorCode::Internal);
            assert!(
                error
                    .to_string()
                    .contains("injected thread creation failure")
            );
            assert_eq!(dropped.load(Ordering::SeqCst), 1);
            assert!(unlocked.load(Ordering::SeqCst));
            assert!(stream.bridge.state.lock().waker.is_none());
            assert_eq!(
                stream.poll_next_with_spawn(&mut cx, |_| panic!("must not retry spawning")),
                Poll::Ready(None)
            );
            drop(stream);
            assert_eq!(dropped.load(Ordering::SeqCst), 1);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn the_bridge_thread_blocks_host_signals() {
        use crate::host_signals::blocks_host_signals;
        assert!(!blocks_host_signals());
        let (observed, observations) = mpsc::channel();
        let mut stream = ChangeStream::from_iter(std::iter::from_fn(move || {
            observed.send(blocks_host_signals()).unwrap();
            None
        }))
        .into_stream();
        assert!(stream.next().await.is_none());
        assert!(observations.recv_timeout(Duration::from_secs(5)).unwrap());
    }

    #[tokio::test]
    async fn more_than_32_blocked_pulls_do_not_starve_another_subscription() {
        const SUBSCRIPTIONS: usize = 64;
        let gate = Arc::new(Gate::default());
        let release = ReleaseOnDrop(Arc::clone(&gate));
        let (entered, entries) = mpsc::channel();
        let (dropped, drops) = mpsc::channel();
        let mut streams: Vec<_> = (0..SUBSCRIPTIONS)
            .map(|_| {
                ChangeStream::from_iter(Gated {
                    gate: Arc::clone(&gate),
                    entered: entered.clone(),
                    dropped: dropped.clone(),
                })
                .into_stream()
            })
            .collect();
        let mut cx = Context::from_waker(futures::task::noop_waker_ref());
        for stream in &mut streams {
            assert!(stream.as_mut().poll_next(&mut cx).is_pending());
        }
        let workers: HashSet<_> = (0..SUBSCRIPTIONS)
            .map(|_| entries.recv_timeout(Duration::from_secs(5)).unwrap())
            .collect();
        assert_eq!(workers.len(), SUBSCRIPTIONS);

        let mut ready =
            ChangeStream::from_iter(std::iter::once(Ok(ChangeEvent::Opened))).into_stream();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), ready.next())
                .await
                .expect("a new pull must progress while other producers remain blocked"),
            Some(Ok(ChangeEvent::Opened))
        );
        assert!(!*gate.released.lock());

        // Receiver destruction completes before any blocked next() is released.
        drop(streams);
        assert!(matches!(drops.try_recv(), Err(mpsc::TryRecvError::Empty)));
        drop(release);
        for _ in 0..SUBSCRIPTIONS {
            drops.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        assert!(matches!(entries.try_recv(), Err(mpsc::TryRecvError::Empty)));
        assert!(matches!(drops.try_recv(), Err(mpsc::TryRecvError::Empty)));
    }

    #[test]
    fn dropping_unpolled_stream_drops_iterator_without_calling_next() {
        let (entered, entries) = mpsc::channel();
        let (dropped, drops) = mpsc::channel();
        let stream = ChangeStream::from_iter(Gated {
            gate: Arc::new(Gate::default()),
            entered,
            dropped,
        })
        .into_stream();
        drop(stream);
        drops.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(
            entries.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
    }

    #[tokio::test]
    async fn idle_consumers_do_not_prefetch_more_events() {
        struct Counted {
            calls: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl Iterator for Counted {
            type Item = Result<ChangeEvent>;

            fn next(&mut self) -> Option<Self::Item> {
                self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Some(Ok(ChangeEvent::Opened))
            }
        }

        let mut idle = Vec::new();
        for _ in 0..8 {
            let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let mut stream = ChangeStream::from_iter(Counted {
                calls: Arc::clone(&calls),
            })
            .into_stream();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(5), stream.next())
                    .await
                    .unwrap(),
                Some(Ok(ChangeEvent::Opened))
            );
            idle.push((stream, calls));
        }
        let mut stream =
            ChangeStream::from_iter(std::iter::once(Ok(ChangeEvent::Lapsed { since: None })))
                .into_stream();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), stream.next())
                .await
                .unwrap(),
            Some(Ok(ChangeEvent::Lapsed { since: None }))
        );
        for (_, calls) in idle {
            assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn panicking_pulls_end_without_affecting_other_subscriptions() {
        for _ in 0..4 {
            let mut stream =
                ChangeStream::from_iter(std::iter::from_fn(|| panic!("pull producer panic")))
                    .into_stream();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(5), stream.next())
                    .await
                    .unwrap(),
                None
            );
        }
        let mut stream =
            ChangeStream::from_iter(std::iter::once(Ok(ChangeEvent::Opened))).into_stream();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), stream.next())
                .await
                .unwrap(),
            Some(Ok(ChangeEvent::Opened))
        );
    }

    #[test]
    fn panicking_iterator_drops_are_contained_after_eof_and_receiver_close() {
        struct PanickingDrop {
            gate: Arc<Gate>,
            entered: mpsc::Sender<()>,
            returns_event: bool,
        }

        impl Iterator for PanickingDrop {
            type Item = Result<ChangeEvent>;

            fn next(&mut self) -> Option<Self::Item> {
                self.entered.send(()).unwrap();
                self.gate.wait();
                self.returns_event.then_some(Ok(ChangeEvent::Opened))
            }
        }

        impl Drop for PanickingDrop {
            fn drop(&mut self) {
                panic!("pull producer destructor panic");
            }
        }

        for closed in [false, true] {
            let gate = Arc::new(Gate::default());
            let release = ReleaseOnDrop(Arc::clone(&gate));
            let (entered, entries) = mpsc::channel();
            let bridge = Arc::new(PullBridge {
                state: Mutex::new(PullState {
                    iter: None,
                    event: None,
                    waker: None,
                    scheduled: true,
                    finished: false,
                    closed: false,
                }),
                ready: Condvar::new(),
            });
            let producer = Arc::clone(&bridge);
            let (completed, completions) = mpsc::channel();
            let worker = std::thread::spawn(move || {
                producer.run(Box::new(PanickingDrop {
                    gate,
                    entered,
                    returns_event: closed,
                }));
                completed.send(()).unwrap();
            });
            entries.recv_timeout(Duration::from_secs(5)).unwrap();
            // Model receiver drop while next() owns the iterator.
            bridge.state.lock().closed = closed;
            drop(release);
            completions
                .recv_timeout(Duration::from_secs(5))
                .expect("producer cleanup must contain the iterator destructor panic");
            worker.join().unwrap();
            assert!(bridge.state.lock().event.is_none());
        }
    }
}
