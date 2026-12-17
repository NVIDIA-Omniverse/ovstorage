// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Body-selection tests for the broker gRPC write RPC. Sub-threshold bodies
//! coalesce into replayable bytes; over-threshold bodies propagate to the
//! backend chunk-by-chunk through the windowed bridge, which holds a client
//! back while the backend is not reading.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ovstorage::{
    BackendFactory, Body, BodyStream, CancellationToken, Layer, LayerConfig, LayerHandle,
    LayerKindDescriptor, LoadedLayerFactory, Request, WriteRequest, WriteResult,
};
use ovstorage_plugin::{Url, WriteOptions};
use ovstorage_plugin_test::streaming::{
    RecordingStreamLayerFactory, StreamingRecorder, assert_streaming_invariants, make_test_stream,
    recording_stream_connection_request,
};

use tokio::sync::Notify;

use super::*;

/// 32 chunks × 64 KiB = 2 MiB. The 16 chunks that fill the 1 MiB replayable
/// prefix reach the backend as one observation; every chunk after them streams
/// through as its own, 17 in total. Buffering the whole body would yield one
/// observation instead.
const STREAM_CHUNKS: usize = 32;
const STREAM_CHUNK_SIZE: usize = 64 * 1024;
const PREFIX_CHUNKS: usize = crate::write_body::WRITE_STREAM_THRESHOLD / STREAM_CHUNK_SIZE;
const EXPECTED_OBSERVATIONS: usize = STREAM_CHUNKS - PREFIX_CHUNKS + 1;

#[tokio::test(flavor = "multi_thread")]
async fn broker_grpc_write_propagates_body_stream_chunk_by_chunk() {
    let recorder = Arc::new(StreamingRecorder::new());

    let factory = Arc::new(RecordingStreamLayerFactory::new(recorder.clone()));
    let broker_stack = BrokerStackFixture::new()
        .extra_factory(LoadedLayerFactory::Backend(factory))
        .connection(recording_stream_connection_request("rec://root/"))
        .build_stack()
        .await;

    let broker = Arc::new(Broker::new(broker_stack));
    let server =
        spawn_broker_grpc_tcp_listener(broker.clone(), "127.0.0.1:0".parse().unwrap()).unwrap();
    let discovery_url = server.endpoint_url();

    let client = broker_client_stack(&discovery_url).await;

    let address = Url::parse("rec://root/object").unwrap();
    let stream = make_test_stream(STREAM_CHUNKS, STREAM_CHUNK_SIZE);
    ovstorage::ext::LayerExt::write(
        &*client,
        address,
        Body::Stream(stream),
        WriteOptions::default(),
        None,
    )
    .await
    .expect("client write Body::Stream through broker gRPC");

    // Skip the in-flight bound: the broker's 8 MiB window holds all of
    // this 2 MiB body, which is correct streaming behavior, not buffering.
    // Time-spread is the unambiguous buffering signal; the back-pressure
    // test below pins the window against a body far larger than it.
    assert_streaming_invariants(
        &recorder,
        EXPECTED_OBSERVATIONS,
        Duration::from_micros(100),
        None,
    );

    shutdown_test_server(server).await;
}

/// 4 chunks × 64 KiB = 256 KiB, below `WRITE_STREAM_THRESHOLD` (1 MiB).
const SMALL_WRITE_CHUNKS: usize = 4;
const SMALL_WRITE_CHUNK_SIZE: usize = 64 * 1024;

/// A write whose total stays below
/// `WRITE_STREAM_THRESHOLD` is coalesced at the gRPC seam into a single
/// replayable `Body::Bytes` — the backend observes ONE write, not one per source
/// chunk. That single-buffer dispatch is what lets the in-stack route-retry
/// wrapper replay a small write; the large-body test above proves multi-MiB
/// writes still stream frame-by-frame.
#[tokio::test(flavor = "multi_thread")]
async fn broker_grpc_small_write_coalesces_into_bytes() {
    let recorder = Arc::new(StreamingRecorder::new());
    let factory = Arc::new(RecordingStreamLayerFactory::new(recorder.clone()));
    let broker_stack = BrokerStackFixture::new()
        .extra_factory(LoadedLayerFactory::Backend(factory))
        .connection(recording_stream_connection_request("rec://root/"))
        .build_stack()
        .await;

    let broker = Arc::new(Broker::new(broker_stack));
    let server =
        spawn_broker_grpc_tcp_listener(broker.clone(), "127.0.0.1:0".parse().unwrap()).unwrap();
    let discovery_url = server.endpoint_url();

    let client = broker_client_stack(&discovery_url).await;

    let address = Url::parse("rec://root/small").unwrap();
    let stream = make_test_stream(SMALL_WRITE_CHUNKS, SMALL_WRITE_CHUNK_SIZE);
    ovstorage::ext::LayerExt::write(
        &*client,
        address,
        Body::Stream(stream),
        WriteOptions::default(),
        None,
    )
    .await
    .expect("small client write through broker gRPC");

    let observed = recorder.observations();
    assert_eq!(
        observed.len(),
        1,
        "a sub-threshold write must be coalesced into one Body::Bytes (retryable), \
         got {} observations",
        observed.len()
    );
    let total: usize = observed.iter().map(|c| c.size).sum();
    assert_eq!(
        total,
        SMALL_WRITE_CHUNKS * SMALL_WRITE_CHUNK_SIZE,
        "the coalesced body must carry every source byte"
    );

    shutdown_test_server(server).await;
}

/// A closed gate a backend waits on before reading its first body chunk.
#[derive(Default)]
struct ReadGate {
    entered: Notify,
    opened: Notify,
}

impl ReadGate {
    async fn wait(&self) {
        self.entered.notify_one();
        self.opened.notified().await;
    }
}

/// Opens its [`ReadGate`] when dropped, so a failed assertion releases the
/// backend instead of leaving the write parked behind the gate.
struct OpenOnDrop(Arc<ReadGate>);

impl Drop for OpenOnDrop {
    fn drop(&mut self) {
        self.0.opened.notify_one();
    }
}

/// The recording backend behind a [`ReadGate`]: its writes do not pull the
/// body until the gate opens, standing in for a plugin that reads slower than
/// the client sends.
struct GatedStreamLayerFactory {
    inner: RecordingStreamLayerFactory,
    gate: Arc<ReadGate>,
}

#[async_trait::async_trait]
impl BackendFactory for GatedStreamLayerFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        self.inner.descriptor()
    }

    async fn create_backend(
        &self,
        name: &str,
        config: &LayerConfig,
        cancel: Option<CancellationToken>,
    ) -> ovstorage::Result<LayerHandle> {
        let inner = self.inner.create_backend(name, config, cancel).await?;
        Ok(Arc::new(GatedStreamLayer {
            inner,
            gate: self.gate.clone(),
        }))
    }
}

struct GatedStreamLayer {
    inner: LayerHandle,
    gate: Arc<ReadGate>,
}

#[async_trait::async_trait]
impl Layer for GatedStreamLayer {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        self.inner.descriptor()
    }

    fn inner_layer(&self) -> Option<&LayerHandle> {
        Some(&self.inner)
    }

    fn owned_targets(&self) -> Vec<String> {
        self.inner.owned_targets()
    }

    async fn write(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> ovstorage::Result<WriteResult> {
        self.gate.wait().await;
        self.inner.write(request, cancel).await
    }

    async fn write_stream(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> ovstorage::Result<WriteResult> {
        self.gate.wait().await;
        self.inner.write_stream(request, cancel).await
    }
}

/// 32 × 4 MiB = 128 MiB, past the broker's former 64 MiB cumulative cap.
const PRESSURE_FRAME: usize = 4 * 1024 * 1024;
const PRESSURE_FRAMES: usize = 32;
const PRESSURE_TOTAL: usize = PRESSURE_FRAME * PRESSURE_FRAMES;
/// What the client may have handed over while the backend reads nothing: the
/// broker's 8 MiB window and the frame waiting on it, plus the transport
/// between them (the client's four-request queue and the frame its pump
/// holds, the frame tonic is encoding, the HTTP/2 stream window and tonic's
/// decode buffer). It is a fixed size, a fraction of the object, and below
/// the 16 frames (64 MiB) a frame-count queue with no byte window would take
/// on its own before the transport.
const PRESSURE_IN_FLIGHT_BOUND: usize =
    crate::write_body::WRITE_STREAM_WINDOW_BYTES + 10 * PRESSURE_FRAME;

const _: () = assert!(PRESSURE_IN_FLIGHT_BOUND < 16 * PRESSURE_FRAME);

/// Wait until `counter` has moved and then stops moving, and return its
/// value. A counter still at zero has not started, so it never settles.
async fn settled(counter: &AtomicUsize) -> usize {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut last = counter.load(Ordering::SeqCst);
    let mut stable_since = tokio::time::Instant::now();
    loop {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let now = counter.load(Ordering::SeqCst);
        if now != last {
            last = now;
            stable_since = tokio::time::Instant::now();
        } else if now > 0 && stable_since.elapsed() >= Duration::from_millis(500) {
            return now;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "client body pulls never settled"
        );
    }
}

/// A client that sends faster than the plugin reads is held back, not
/// buffered: while the backend reads nothing, the client hands over a fixed
/// window of a 128 MiB body. Once the backend reads, the whole body streams
/// and the write completes with every byte.
#[tokio::test(flavor = "multi_thread")]
async fn broker_grpc_write_back_pressures_a_client_faster_than_the_plugin() {
    let recorder = Arc::new(StreamingRecorder::new());
    let gate = Arc::new(ReadGate::default());
    let release = OpenOnDrop(gate.clone());
    let factory = Arc::new(GatedStreamLayerFactory {
        inner: RecordingStreamLayerFactory::new(recorder.clone()),
        gate: gate.clone(),
    });
    let broker_stack = BrokerStackFixture::new()
        .extra_factory(LoadedLayerFactory::Backend(factory))
        .connection(recording_stream_connection_request("rec://root/"))
        .build_stack()
        .await;
    let broker = Arc::new(Broker::new(broker_stack));
    let server =
        spawn_broker_grpc_tcp_listener(broker.clone(), "127.0.0.1:0".parse().unwrap()).unwrap();
    let client = broker_client_stack(&server.endpoint_url()).await;

    let pulled = Arc::new(AtomicUsize::new(0));
    let counted = pulled.clone();
    let body = BodyStream::from_iter((0..PRESSURE_FRAMES).map(move |frame| {
        counted.fetch_add(PRESSURE_FRAME, Ordering::SeqCst);
        Ok(vec![frame as u8; PRESSURE_FRAME])
    }));
    let writer = client.clone();
    let write = tokio::spawn(async move {
        ovstorage::ext::LayerExt::write(
            &*writer,
            Url::parse("rec://root/large").unwrap(),
            Body::Stream(body),
            WriteOptions::default(),
            None,
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(30), gate.entered.notified())
        .await
        .expect("the write must reach the backend before measuring client pulls");
    let in_flight = settled(&pulled).await;
    assert!(
        recorder.observations().is_empty(),
        "the gated backend must not have read any chunk yet"
    );
    assert!(
        in_flight > crate::write_body::WRITE_STREAM_THRESHOLD,
        "the write must have reached the streaming path, pulled {in_flight}"
    );
    assert!(
        in_flight <= PRESSURE_IN_FLIGHT_BOUND,
        "a stalled plugin must hold the client back: it handed over {in_flight} of \
         {PRESSURE_TOTAL} bytes, bound {PRESSURE_IN_FLIGHT_BOUND}"
    );

    drop(release);
    let result = tokio::time::timeout(Duration::from_secs(60), write)
        .await
        .expect("the write completes once the plugin reads")
        .unwrap()
        .expect("client write through broker gRPC");
    assert_eq!(result.info.size, Some(PRESSURE_TOTAL as u64));
    assert_eq!(pulled.load(Ordering::SeqCst), PRESSURE_TOTAL);
    let observed: usize = recorder.observations().iter().map(|c| c.size).sum();
    assert_eq!(
        observed, PRESSURE_TOTAL,
        "the backend must see every byte the client sent"
    );

    shutdown_test_server(server).await;
}
