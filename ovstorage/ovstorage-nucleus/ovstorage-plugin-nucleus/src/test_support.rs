// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! In-process mock Nucleus transport used by SPI translation tests.
//!
//! Tests enqueue canned responses or hold an answer open to send frames on
//! demand. The first entry matching the request's
//! `(interface, method)` plus an optional content-predicate is consumed.
//! Pure same-method enqueues preserve FIFO order. Predicate-keyed entries
//! survive concurrent dispatch when multiple racing requests arrive in
//! non-deterministic order. [`MockTransport::requests`] records only RPCs.
//! Subscription stops are recorded separately by subscription ID.
//!
//! FOR TESTS ONLY. The module is `#[doc(hidden)] pub` so external
//! integration tests — the conformance suite in particular — can drive
//! real data-op round-trips against canned omni1 frames via
//! [`crate::__test_only_backend_with_mock`]; it carries no stability
//! promise.

use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use nucleus_transport::{RawResponse, Subscription, Transport, TransportDescriptor};
use tokio::sync::mpsc;

#[derive(Clone, Debug)]
pub struct RecordedRequest {
    pub interface: String,
    pub method: String,
    pub params: serde_json::Value,
    #[allow(dead_code)]
    pub blob: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct CannedResponse {
    pub interface: String,
    pub method: String,
    pub frames: Vec<RawFrame>,
}

#[derive(Clone, Debug)]
pub struct RawFrame {
    pub json: Vec<u8>,
    pub blob: Option<Vec<u8>>,
}

impl RawFrame {
    pub fn from_json<S: serde::Serialize>(value: &S) -> Self {
        Self {
            json: serde_json::to_vec(value).expect("test json serialize"),
            blob: None,
        }
    }

    pub fn from_json_with_blob<S: serde::Serialize>(value: &S, blob: Vec<u8>) -> Self {
        Self {
            json: serde_json::to_vec(value).expect("test json serialize"),
            blob: Some(blob),
        }
    }

    /// The `Latest` frame that closes every successful `read_asset_version`
    /// answer. The server sends it with no etag, no size and no content; an
    /// error answer is a single error frame without one.
    pub fn read_latest() -> Self {
        Self::from_json(&serde_json::json!({"status": "LATEST"}))
    }

    /// The server's first frame on an established `subscribe_list` subscription.
    pub fn subscribe_latest() -> Self {
        Self::from_json(&serde_json::json!({"status": "LATEST"}))
    }
}

impl From<RawFrame> for RawResponse {
    fn from(frame: RawFrame) -> Self {
        Self {
            json: frame.json,
            blob: frame.blob,
        }
    }
}

/// The sending side of a scripted subscription. Between sends the answer stays open.
pub struct HeldAnswer {
    tx: mpsc::Sender<Result<RawResponse>>,
    finished: Arc<AtomicBool>,
    id: Arc<AtomicU64>,
}

impl HeldAnswer {
    /// Returns zero until the transport matches this answer to a request.
    pub fn subscription_id(&self) -> u64 {
        self.id.load(Ordering::Relaxed)
    }

    pub async fn send(&self, frame: RawFrame) {
        self.tx
            .send(Ok(frame.into()))
            .await
            .expect("held answer receiver dropped");
    }

    /// Marks the answer finished before the subscriber can observe the frame.
    pub fn send_final(self, frame: RawFrame) {
        self.finished.store(true, Ordering::Relaxed);
        self.tx
            .try_send(Ok(frame.into()))
            .expect("held answer needs room for its final frame");
    }

    /// Closes the channel without a final mark.
    pub fn close(self) {
        drop(self.tx);
    }
}

type ParamsPredicate = Arc<dyn Fn(&serde_json::Value) -> bool + Send + Sync>;
type FramesFor = Arc<dyn Fn(&serde_json::Value) -> Vec<RawFrame> + Send + Sync>;
type HeldReceiver = (
    mpsc::Receiver<Result<RawResponse>>,
    Arc<AtomicBool>,
    Arc<AtomicU64>,
);

struct CannedEntry {
    response: CannedResponse,
    /// `None` means "match any params" (legacy FIFO entry); `Some` means
    /// the entry only matches when the predicate accepts the request's
    /// params. Walked front-to-back; first matching entry is consumed.
    predicate: Option<ParamsPredicate>,
    /// When set, the frames answering the matched request, computed from its
    /// params in place of `response.frames`.
    frames_for: Option<FramesFor>,
    held: Option<HeldReceiver>,
}

/// Whether the server skips an asset's newest history entry, whose etag is
/// `etag`, for a `read_asset_version` carrying `cursor`. A cursor naming the
/// entry skips through it, and a decimal cursor above every etag skips
/// everything; a lower or unknown cursor is ignored. An entry with no etag (an
/// entry under a mount) is never skipped: the server ignores the cursor there.
pub fn cursor_skips(etag: Option<&str>, cursor: Option<&str>) -> bool {
    let (Some(etag), Some(cursor)) = (etag, cursor) else {
        return false;
    };
    cursor == etag
        || matches!(
            (cursor.parse::<u64>(), etag.parse::<u64>()),
            (Ok(cursor), Ok(etag)) if cursor > etag
        )
}

pub struct MockTransport {
    inner: Arc<MockState>,
}

type Handler = Box<dyn FnMut(&RecordedRequest) -> Vec<RawFrame> + Send>;

struct MockState {
    handler: Mutex<Option<Handler>>,
    queue: Mutex<VecDeque<CannedEntry>>,
    requests: Mutex<Vec<RecordedRequest>>,
    next_id: AtomicU64,
    stop_tx: mpsc::UnboundedSender<u64>,
    stop_rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<u64>>,
}

impl Default for MockTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl MockTransport {
    pub fn new() -> Self {
        let (stop_tx, stop_rx) = mpsc::unbounded_channel();
        Self {
            inner: Arc::new(MockState {
                handler: Mutex::default(),
                queue: Mutex::default(),
                requests: Mutex::default(),
                next_id: AtomicU64::new(1),
                stop_tx,
                stop_rx: tokio::sync::Mutex::new(stop_rx),
            }),
        }
    }

    /// Serve requests from state when no one-shot answer was queued.
    pub fn on_request(
        &self,
        handler: impl FnMut(&RecordedRequest) -> Vec<RawFrame> + Send + 'static,
    ) {
        *self.inner.handler.lock().unwrap() = Some(Box::new(handler));
    }

    /// Enqueue a content-agnostic response. Matched by `(interface, method)`
    /// in FIFO order against any request.
    pub fn enqueue(&self, response: CannedResponse) {
        self.inner.queue.lock().unwrap().push_back(CannedEntry {
            response,
            predicate: None,
            frames_for: None,
            held: None,
        });
    }

    /// Enqueue a subscription whose frames and lifetime are controlled by the caller.
    pub fn enqueue_held(&self, interface: &str, method: &str) -> HeldAnswer {
        let (tx, rx) = mpsc::channel(256);
        let finished = Arc::new(AtomicBool::new(false));
        let id = Arc::new(AtomicU64::new(0));
        self.inner.queue.lock().unwrap().push_back(CannedEntry {
            response: CannedResponse {
                interface: interface.into(),
                method: method.into(),
                frames: Vec::new(),
            },
            predicate: None,
            frames_for: None,
            held: Some((rx, Arc::clone(&finished), Arc::clone(&id))),
        });
        HeldAnswer { tx, finished, id }
    }

    /// Enqueue a response gated on a custom predicate over the request's
    /// `params` JSON. Useful when concurrent requests may arrive in any
    /// order and need pairing by content.
    #[allow(dead_code)]
    pub fn enqueue_filtered<F>(&self, response: CannedResponse, predicate: F)
    where
        F: Fn(&serde_json::Value) -> bool + Send + Sync + 'static,
    {
        self.inner.queue.lock().unwrap().push_back(CannedEntry {
            response,
            predicate: Some(Arc::new(predicate)),
            frames_for: None,
            held: None,
        });
    }

    /// Enqueue the server's answer to one `read_asset_version` of an asset
    /// whose newest history entry is `content`: an `OK` frame with that
    /// entry's etag (decimal, as the server mints it), its size, and its inline
    /// content or LFT `uri_redirection`. An entry under a mount has no etag.
    ///
    /// The answer depends on the request the way the server's does, because
    /// the RPC's `etag` argument is a history cursor, not a precondition: a
    /// cursor naming the entry, or a decimal cursor above its etag, skips it
    /// and the answer is `Latest` alone. Otherwise the answer is `content`
    /// followed by `Latest`.
    pub fn enqueue_read_answer(&self, content: RawFrame) {
        let etag = serde_json::from_slice::<serde_json::Value>(&content.json)
            .expect("a read answer frame is JSON")
            .get("etag")
            .and_then(serde_json::Value::as_str)
            .filter(|etag| !etag.is_empty())
            .map(str::to_owned);
        let frames_for: FramesFor = Arc::new(move |params| {
            let cursor = params.get("etag").and_then(serde_json::Value::as_str);
            if cursor_skips(etag.as_deref(), cursor) {
                vec![RawFrame::read_latest()]
            } else {
                vec![content.clone(), RawFrame::read_latest()]
            }
        });
        self.inner.queue.lock().unwrap().push_back(CannedEntry {
            response: CannedResponse {
                interface: "Connection".into(),
                method: "read_asset_version".into(),
                frames: Vec::new(),
            },
            predicate: None,
            frames_for: Some(frames_for),
            held: None,
        });
    }

    /// Convenience: match on `params["path"]["path"] == path`. Equivalent
    /// to `enqueue_filtered` with that predicate.
    #[allow(dead_code)]
    pub fn enqueue_for_path(&self, response: CannedResponse, path: impl Into<String>) {
        let want = path.into();
        self.enqueue_filtered(response, move |params| {
            params
                .get("path")
                .and_then(|p| p.get("path"))
                .and_then(|p| p.as_str())
                .map(|s| s == want)
                .unwrap_or(false)
        });
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.inner.requests.lock().unwrap().clone()
    }

    /// Waits for and consumes the next subscription stop.
    pub async fn next_stop(&self) -> u64 {
        self.inner
            .stop_rx
            .lock()
            .await
            .recv()
            .await
            .expect("mock owns the stop sender")
    }

    /// Drains immediately available stops. A pending reader has priority.
    pub fn try_stops(&self) -> Vec<u64> {
        let Ok(mut rx) = self.inner.stop_rx.try_lock() else {
            return Vec::new();
        };
        let mut ids = Vec::new();
        while let Ok(id) = rx.try_recv() {
            ids.push(id);
        }
        ids
    }
}

/// `Arc` wrapper implementing [`Transport`] so the handle installed inside
/// `RuntimeOps` shares queue and request-recorder state with the test-side
/// inspector.
pub struct MockTransportHandle {
    inner: Arc<MockTransport>,
}

impl MockTransportHandle {
    pub fn new(inner: Arc<MockTransport>) -> Self {
        Self { inner }
    }
}

impl Transport for MockTransportHandle {
    fn descriptors() -> Vec<TransportDescriptor> {
        MockTransport::descriptors()
    }

    fn send(
        &self,
        interface: &str,
        method: &str,
        params: serde_json::Value,
        binary: Option<&[u8]>,
    ) -> impl Future<Output = Result<Subscription>> + Send {
        self.inner.send(interface, method, params, binary)
    }
}

impl Transport for MockTransport {
    fn descriptors() -> Vec<TransportDescriptor> {
        vec![TransportDescriptor {
            name: "mock",
            meta: &[],
        }]
    }

    fn send(
        &self,
        interface: &str,
        method: &str,
        params: serde_json::Value,
        binary: Option<&[u8]>,
    ) -> impl Future<Output = Result<Subscription>> + Send {
        let inner = Arc::clone(&self.inner);
        let interface = interface.to_string();
        let method = method.to_string();
        let binary = binary.map(<[u8]>::to_vec);
        async move {
            let request = RecordedRequest {
                interface: interface.clone(),
                method: method.clone(),
                params: params.clone(),
                blob: binary,
            };
            inner.requests.lock().unwrap().push(request.clone());
            let entry = {
                let mut queue = inner.queue.lock().unwrap();
                let matched_index = queue.iter().position(|entry| {
                    if entry.response.interface != interface || entry.response.method != method {
                        return false;
                    }
                    match &entry.predicate {
                        Some(pred) => pred(&params),
                        None => true,
                    }
                });
                match matched_index {
                    Some(i) => queue.remove(i).unwrap(),
                    None if let Some(handler) = inner.handler.lock().unwrap().as_mut() => {
                        CannedEntry {
                            response: CannedResponse {
                                interface: interface.clone(),
                                method: method.clone(),
                                frames: handler(&request),
                            },
                            predicate: None,
                            frames_for: None,
                            held: None,
                        }
                    }
                    None => {
                        anyhow::bail!(
                            "mock transport: no matching response for {}.{} (queue len={})",
                            interface,
                            method,
                            queue.len(),
                        );
                    }
                }
            };
            let id = inner.next_id.fetch_add(1, Ordering::Relaxed);
            let stop_tx = inner.stop_tx.clone();
            if let Some((rx, finished, held_id)) = entry.held {
                held_id.store(id, Ordering::Relaxed);
                return Ok(Subscription::new(rx, id, stop_tx, finished));
            }
            let frames = match entry.frames_for {
                Some(frames_for) => frames_for(&params),
                None => entry.response.frames,
            };
            // Channel must hold every queued frame so the mock never drops responses pre-consumption.
            let (tx, rx) = mpsc::channel(frames.len().max(1));
            for frame in frames {
                tx.send(Ok(frame.into())).await.ok();
            }
            drop(tx);
            let finished = Arc::new(AtomicBool::new(false));
            Ok(Subscription::new(rx, id, stop_tx, finished))
        }
    }
}

/// Connect a real Layer to a local omni1 transport instead of opening ConnLib.
pub async fn connected_layer(
    mock: Arc<MockTransport>,
    lft_origin: Option<&str>,
) -> ovstorage_plugin::LayerHandle {
    use crate::{
        backend::session::TEST_HANDSHAKE_OVERRIDE,
        handshake::{HandshakeOutput, NucleusSession},
    };
    use ovstorage_plugin::*;
    let lft = lft_origin.map(|url| {
        Arc::new(
            crate::net::lft_client(
                url.into(),
                0,
                "conn".into(),
                None,
                Some("tok".into()),
                None,
                None,
                5 * 1024 * 1024,
            )
            .unwrap()
            .with_cleartext_session(true),
        )
    });
    let layer = crate::NucleusLayerFactory::default()
        .create_backend("nucleus", &LayerConfig::new(), None)
        .await
        .unwrap();
    TEST_HANDSHAKE_OVERRIDE.with(|slot| {
        *slot.borrow_mut() = Some(Arc::new(move || {
            Ok(HandshakeOutput {
                ops: Arc::new(crate::ops::RuntimeOps::new(MockTransportHandle::new(
                    mock.clone(),
                ))),
                lft: lft.clone(),
                session: NucleusSession {
                    access_token: "test".into(),
                    refresh_token: None,
                    tokens_url: "wss://fixture.invalid/tokens".into(),
                    principal: "fixture".into(),
                },
            })
        }))
    });
    let mut credentials = SecretBundle::default();
    credentials.fields.insert(
        "api_token".into(),
        SecretValue::Bytes(SecretBytes(b"fixture".to_vec())),
    );
    let result = layer
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "nucleus".into(),
                connection: ConnectionRequest {
                    backend_kind: "nucleus".into(),
                    config: LayerConfig::from([
                        ("server".into(), ConfigValue::String("srv.invalid".into())),
                        (
                            "persistence_id".into(),
                            ConfigValue::String("identity-fixture".into()),
                        ),
                    ]),
                    credentials,
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await;
    TEST_HANDSHAKE_OVERRIDE.with(|slot| *slot.borrow_mut() = None);
    result.unwrap();
    layer
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::FutureExt;
    use nucleus_transport::TransportError;
    use serde_json::json;

    async fn subscribe(mock: &MockTransport) -> Subscription {
        mock.send("Connection", "subscribe_list", json!({}), None)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn held_nonfinal_error_stays_open_and_drop_records_stop() {
        let mock = MockTransport::new();
        let answer = mock.enqueue_held("Connection", "subscribe_list");
        assert_eq!(answer.subscription_id(), 0);
        let mut sub = subscribe(&mock).await;
        assert_ne!(sub.id(), 0);
        assert_eq!(answer.subscription_id(), sub.id());
        assert!(sub.recv_raw().now_or_never().is_none());

        answer.send(RawFrame::subscribe_latest()).await;
        answer
            .send(RawFrame::from_json(&json!({"status": "DENIED"})))
            .await;
        assert_eq!(
            sub.recv::<serde_json::Value>().await.unwrap().0,
            json!({"status": "LATEST"})
        );
        assert_eq!(
            sub.recv::<serde_json::Value>().await.unwrap().0,
            json!({"status": "DENIED"})
        );
        assert!(sub.recv_raw().now_or_never().is_none());
        assert!(mock.try_stops().is_empty());
        drop(sub);
        assert_eq!(
            mock.next_stop().now_or_never(),
            Some(answer.subscription_id())
        );
        assert!(mock.try_stops().is_empty());
        assert_eq!(mock.requests().len(), 1);
    }

    #[tokio::test]
    async fn final_error_closes_held_answer_and_suppresses_stop() {
        let mock = MockTransport::new();
        let answer = mock.enqueue_held("Connection", "subscribe_list");
        let mut sub = subscribe(&mock).await;
        answer.send_final(RawFrame::from_json(&json!({"status": "DENIED"})));
        assert_eq!(
            sub.recv::<serde_json::Value>().await.unwrap().0,
            json!({"status": "DENIED"})
        );
        assert!(matches!(
            sub.recv_raw().await,
            Err(TransportError::SubscriptionClosed)
        ));
        drop(sub);
        assert!(mock.try_stops().is_empty());
    }

    #[tokio::test]
    async fn close_without_final_and_canned_answer_record_distinct_stops() {
        let mock = MockTransport::default();
        let answer = mock.enqueue_held("Connection", "subscribe_list");
        mock.enqueue(CannedResponse {
            interface: "Connection".into(),
            method: "subscribe_list".into(),
            frames: vec![RawFrame::subscribe_latest()],
        });
        let mut held = subscribe(&mock).await;
        let canned = subscribe(&mock).await;
        let ids = [held.id(), canned.id()];
        assert_ne!(ids[0], ids[1]);
        answer.close();
        assert!(matches!(
            held.recv_raw().await,
            Err(TransportError::SubscriptionClosed)
        ));
        drop(held);
        drop(canned);
        assert_eq!(mock.try_stops(), ids);
        assert!(mock.try_stops().is_empty());
        assert_eq!(mock.requests().len(), 2);
    }
}
