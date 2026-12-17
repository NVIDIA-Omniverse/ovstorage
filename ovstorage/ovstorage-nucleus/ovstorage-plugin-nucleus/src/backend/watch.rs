// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Sync `Iterator` adapter over the async `subscribe_list` pump.
//!
//! A dedicated OS thread owns the tokio runtime so a single-thread test
//! runtime blocked on `Iterator::next` cannot deadlock the producer.
//! Call cancellation, dropping the iterator, or reading an error frame ends
//! the pump and releases its transport subscription.

use std::time::SystemTime;

use ovstorage_plugin::{
    BackendChangeEvent, CancellationToken, ChangeKind, Error, ErrorCode, Result, Url, address,
};

use crate::ops::{WatchHandle, subscribe_list_status_to_result};

use super::convert::relative_key_for;

enum PumpItem {
    Frame(Vec<u8>),
    Lost,
}

pub(super) struct WatchIter {
    rx: std::sync::mpsc::Receiver<PumpItem>,
    stop: CancellationToken,
    finished: bool,
    prefix_path: String,
    recursive: bool,
    include_metadata_changes: bool,
    prefix_address: Url,
    _pump: Option<std::thread::JoinHandle<()>>,
}

impl WatchIter {
    pub(super) fn new(
        handle: WatchHandle,
        prefix_address: Url,
        prefix_path: String,
        recursive: bool,
        include_metadata_changes: bool,
        cancel: Option<CancellationToken>,
    ) -> Self {
        let stop = cancel.map(|c| c.child_token()).unwrap_or_default();
        let pump_stop = stop.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let pump = std::thread::Builder::new()
            .name("ovs-nuc-watch".into())
            .spawn(move || {
                ovstorage_plugin::runtime_thread::mark_runtime_thread();
                let WatchHandle {
                    mut subscription,
                    first_event,
                } = handle;
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(_) => return,
                };
                runtime.block_on(async move {
                    if let Some(event) = first_event {
                        let _ = tx.send(PumpItem::Frame(event));
                    }
                    loop {
                        let response = tokio::select! {
                            biased;
                            _ = pump_stop.cancelled() => break,
                            response = subscription.recv_raw() => response,
                        };
                        let Ok(raw) = response else {
                            let _ = tx.send(PumpItem::Lost);
                            break;
                        };
                        if tx.send(PumpItem::Frame(raw.json)).is_err() {
                            break;
                        }
                    }
                    drop(subscription);
                });
            })
            .ok();
        Self {
            rx,
            stop,
            finished: false,
            prefix_path,
            recursive,
            include_metadata_changes,
            prefix_address,
            _pump: pump,
        }
    }

    #[cfg(test)]
    fn pump_is_finished(&self) -> bool {
        self._pump.as_ref().expect("watch pump").is_finished()
    }

    #[cfg(test)]
    fn take_pump(&mut self) -> std::thread::JoinHandle<()> {
        self._pump.take().expect("watch pump")
    }
}

impl Drop for WatchIter {
    fn drop(&mut self) {
        // Drop may run on a caller's runtime thread. Wake the pump and let it
        // release the subscription on its own thread without blocking the caller.
        self.stop.cancel();
    }
}

impl Iterator for WatchIter {
    type Item = Result<BackendChangeEvent>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished || self.stop.is_cancelled() {
            self.finished = true;
            return None;
        }
        loop {
            let raw = match self.rx.recv() {
                _ if self.stop.is_cancelled() => {
                    self.finished = true;
                    return None;
                }
                Ok(PumpItem::Frame(raw)) => raw,
                Ok(PumpItem::Lost) | Err(_) => {
                    self.finished = true;
                    return Some(Ok(BackendChangeEvent::Lapsed { since: None }));
                }
            };
            let response: nucleus_client::types::SubscribeListResponse =
                match serde_json::from_slice(&raw) {
                    Ok(resp) => resp,
                    Err(err) => {
                        self.finished = true;
                        self.stop.cancel();
                        return Some(Err(Error::new(
                            ErrorCode::Internal,
                            format!("invalid Nucleus subscribe_list frame: {err}"),
                        )));
                    }
                };
            if let Err(err) = subscribe_list_status_to_result(response.status) {
                self.finished = true;
                self.stop.cancel();
                return Some(Err(err));
            }
            let Some(entry) = response.entry else {
                continue;
            };
            let Some(kind) = subscribe_event_to_change_kind(response.event) else {
                continue;
            };
            if !self.include_metadata_changes && kind == ChangeKind::MetadataChanged {
                continue;
            }
            let Some(entry_path) = entry.path.clone() else {
                continue;
            };
            let Some(relative_key) = relative_key_for(&self.prefix_path, &entry_path) else {
                continue;
            };
            if !self.recursive && relative_key.contains('/') {
                continue;
            }
            let Ok(address) = address::join_relative(&self.prefix_address, &relative_key) else {
                // One unaddressable path must not end the stream: every later
                // event for every other path would be lost with it. Skip this
                // one and keep watching.
                tracing::warn!(
                    target: "ovstorage.nucleus.watch",
                    plugin = "nucleus",
                    key = %relative_key,
                    "nucleus: path is not addressable as a URI path; change event omitted",
                );
                continue;
            };
            // An empty etag names nothing; it is reported as no etag, as on
            // every other answer this plugin converts.
            let etag = entry.etag.clone().filter(|etag| !etag.is_empty());
            let size = entry.size;
            let mtime = entry
                .modified_timestamp
                .map(|secs| SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(secs));
            let at = mtime.unwrap_or_else(SystemTime::now);
            // Omni1's `subscribe_list` carries `etag`, `modified_timestamp`, and `size`
            // on the entry payload; it has no generation/version token, so `version`
            // stays `None` for Nucleus.
            return Some(Ok(BackendChangeEvent::Object {
                address,
                kind,
                etag,
                version: None,
                size,
                mtime,
                at,
            }));
        }
    }
}

fn subscribe_event_to_change_kind(
    event: Option<nucleus_client::types::PathEvent>,
) -> Option<ChangeKind> {
    use nucleus_client::types::PathEvent;
    match event? {
        PathEvent::Create | PathEvent::Full => Some(ChangeKind::Created),
        PathEvent::Delta | PathEvent::Rename | PathEvent::Copy | PathEvent::VersionReplaced => {
            Some(ChangeKind::Modified)
        }
        PathEvent::Delete => Some(ChangeKind::Deleted),
        PathEvent::ChangeAcl
        | PathEvent::Options
        | PathEvent::Locked
        | PathEvent::Unlocked
        | PathEvent::CheckpointsChanged => Some(ChangeKind::MetadataChanged),
    }
}

#[cfg(test)]
mod tests {
    use std::thread;
    use std::time::Duration;

    use nucleus_transport::{RawResponse, Subscription};
    use tokio::sync::{mpsc, oneshot};
    use tokio::time::timeout;

    use super::*;

    const WAIT: Duration = Duration::from_secs(3);
    const SUBSCRIPTION_ID: u64 = 42;

    fn watch(
        cancel: Option<CancellationToken>,
        first_event: Option<Vec<u8>>,
    ) -> (
        WatchIter,
        mpsc::Sender<anyhow::Result<RawResponse>>,
        mpsc::UnboundedReceiver<u64>,
    ) {
        let (frames, rx) = mpsc::channel(4);
        let (stop_tx, stops) = mpsc::unbounded_channel();
        let subscription = Subscription::new(rx, SUBSCRIPTION_ID, stop_tx, Default::default());
        let iter = WatchIter::new(
            WatchHandle {
                subscription,
                first_event,
            },
            Url::parse("omniverse://srv.invalid/docs/").unwrap(),
            "/docs/".into(),
            true,
            true,
            cancel,
        );
        (iter, frames, stops)
    }

    fn on_thread<T: Send + 'static>(
        f: impl FnOnce() -> T + Send + 'static,
    ) -> oneshot::Receiver<T> {
        let (tx, rx) = oneshot::channel();
        thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx
    }

    async fn assert_stopped(mut stops: mpsc::UnboundedReceiver<u64>, pump: thread::JoinHandle<()>) {
        assert_eq!(
            timeout(WAIT, stops.recv())
                .await
                .expect("subscription stop"),
            Some(SUBSCRIPTION_ID)
        );
        timeout(WAIT, on_thread(move || pump.join().unwrap()))
            .await
            .expect("pump exit")
            .unwrap();
    }

    #[tokio::test]
    async fn call_cancellation_wakes_blocked_next_and_stops_subscription() {
        let cancel = CancellationToken::new();
        let (mut iter, _frames, stops) = watch(Some(cancel.clone()), None);
        let (started, ready) = oneshot::channel();
        let mut reader = on_thread(move || {
            started.send(()).unwrap();
            let event = iter.next();
            (event, iter)
        });
        timeout(WAIT, ready).await.unwrap().unwrap();
        assert!(
            timeout(Duration::from_millis(30), &mut reader)
                .await
                .is_err()
        );
        cancel.cancel();
        let (event, mut iter) = timeout(WAIT, reader).await.expect("blocked next").unwrap();
        assert!(event.is_none());
        assert_stopped(stops, iter.take_pump()).await;
    }

    #[tokio::test]
    async fn cancellation_discards_a_buffered_first_event() {
        let cancel = CancellationToken::new();
        let first = br#"{"status":"OK","event":"create","entry":{"path":"/docs/first"}}"#;
        let (mut iter, frames, stops) = watch(Some(cancel.clone()), Some(first.to_vec()));
        drop(frames);
        // The pump has queued the first entry and the transport loss before cancellation.
        assert_stopped(stops, iter.take_pump()).await;
        cancel.cancel();
        assert!(iter.next().is_none());
    }

    #[tokio::test]
    async fn dropping_idle_iterator_stops_subscription() {
        let (mut iter, _frames, stops) = watch(None, None);
        assert!(!iter.pump_is_finished());
        let pump = iter.take_pump();
        timeout(WAIT, on_thread(move || drop(iter)))
            .await
            .unwrap()
            .unwrap();
        assert_stopped(stops, pump).await;
    }

    #[tokio::test]
    async fn denied_frame_ends_open_subscription() {
        let (mut iter, frames, stops) = watch(None, None);
        frames
            .try_send(Ok(RawResponse {
                json: br#"{"status":"DENIED"}"#.to_vec(),
                blob: None,
            }))
            .unwrap();

        let reader = on_thread(move || {
            assert_eq!(
                iter.next().unwrap().unwrap_err().code(),
                ErrorCode::PermissionDenied
            );
            assert!(iter.next().is_none());
            iter
        });
        let mut iter = timeout(WAIT, reader)
            .await
            .expect("terminal frame")
            .unwrap();
        assert_stopped(stops, iter.take_pump()).await;
    }

    #[tokio::test]
    async fn first_event_precedes_queued_subscription_frame() {
        let first = br#"{"status":"OK","event":"create","entry":{"path":"/docs/first"}}"#;
        let (mut iter, frames, _stops) = watch(None, Some(first.to_vec()));
        frames
            .try_send(Ok(RawResponse {
                json: br#"{"status":"OK","event":"delete","entry":{"path":"/docs/second"}}"#
                    .to_vec(),
                blob: None,
            }))
            .unwrap();

        let reader = on_thread(move || {
            for (expected_path, expected_kind) in [
                ("/docs/first", ChangeKind::Created),
                ("/docs/second", ChangeKind::Deleted),
            ] {
                let BackendChangeEvent::Object { address, kind, .. } =
                    iter.next().unwrap().unwrap()
                else {
                    panic!("expected an object event");
                };
                assert_eq!(address.path(), expected_path);
                assert_eq!(kind, expected_kind);
            }
        });
        timeout(WAIT, reader)
            .await
            .expect("ordered events")
            .unwrap();
    }
}
